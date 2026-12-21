# Shield Mesh runbook (v1)

Tenant-only endpoint and agent immunity. Architecture authority:
`docs/design/immunity-mesh.md`. Plan: `docs/superpowers/plans/2026-12-20-shield-mesh-v1.md`.

## Safety model (read first)

- The mesh is **not a tier**. It can only `escalate` or `observe` on top of Tier 1;
  it can never `allow`, and never weakens an existing `deny`/`contain`.
- Local enforcement does not depend on the mesh. A mesh outage leaves sensors,
  policy and containment running.
- Bundle consumption is fail-closed: an invalid, expired, stale or tampered bundle
  is rejected and the last verified bundle (or none) stays active.
- v1 promotes `observe`/`escalate` rules only. `contain` promotion is refused until
  measured false-positive rates exist.
- Sharing is tenant-only. `global_anonymized` is reserved vocabulary and rejected
  server-side.

## Keys

| Key | Purpose | v1 status |
|---|---|---|
| Device/reporter key | Signs antibodies | Ed25519; public key registered in the mesh's trusted reporter map |
| Mesh bundle signer | Signs Immunity Bundles | Ed25519; `key_id` defaults to `mesh-root-1` |
| Policy signer | Signs policy bundles | Separate trust domain (unchanged) |
| Release signer | Signs releases | Separate trust domain (unchanged) |

The bundle signer must **not** reuse the policy or release keys. Signer custody
(HSM/offline root) is `[PLANNED]`; v1 uses an operator-held key.

### Signer keyring and rotation

Bundle verification accepts either the flat `--trusted-key KEY_ID=BASE64_PUBKEY`
mapping or a JSON keyring. Point at it with `--keyring` or
`SHIELD_MESH_KEYRING=/etc/shield/mesh-keyring.json`.

Key states:

- `active` — authorized to sign; trusted to verify.
- `next` — staged successor; trusted to verify during the overlap, not yet the
  signing key.
- `retired` — withdrawn (rotation complete or suspected compromise). Never
  trusted in the present, whatever its window says. This is the revocation path.

Each entry may also carry `not_before` / `not_after`. An entry is trusted only
when its state is `active` or `next` **and** the reference time is inside that
window. Historical verification checks a bundle at its signed `created_at`;
**acceptance** (fetch/install, and `shield mesh verify --require-current-key`)
additionally requires the key to be trusted at verification time. Undated
material is checked at verification time. Expiry is evaluated at the relevant
reference time. A retired key can still audit-verify old material dated inside
its window, but is never accepted now. Unknown key ids and malformed keyrings
fail closed.

```json
{
  "schema": "shield.mesh_keyring/v1",
  "keys": [
    {"key_id": "mesh-root-1", "public_key": "<base64>", "state": "active",
     "not_before": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z"},
    {"key_id": "mesh-root-2", "public_key": "<base64>", "state": "next",
     "not_before": "2026-12-01T00:00:00Z"}
  ]
}
```

Rotation procedure:

1. Add the successor as `next` (with a `not_before` at or before the planned
   switch) while the old key stays `active`. Both verify during the overlap.
2. Distribute the keyring to every endpoint and the backend.
3. Switch the signer to the new key id. Keep the old key non-retired until every
   endpoint has the new keyring and old bundles have expired.
4. Mark the old key `retired` once nothing valid depends on it. If a key is
   suspected compromised, retire it immediately: its bundles are rejected even
   inside the overlap.

Inspect states with the helper:

```bash
shield mesh keyring --keyring /etc/shield/mesh-keyring.json
# or, with SHIELD_MESH_KEYRING exported:
shield mesh keyring
```

It prints each key id with its declared state, effective state
(`active`/`next`/`retired`/`expired`/`not_yet_valid`) and validity window.

## Endpoint operations

All commands are `shield mesh ...`.

```bash
# Inspect the local cache
shield mesh status --bundle-dir ~/.config/shield/mesh --tenant-id tenant-a
shield mesh list   --bundle-dir ~/.config/shield/mesh --tenant-id tenant-a

# Verify a bundle file before trusting it
shield mesh verify --bundle bundle.json \
  --trusted-key mesh-root-1=<base64-ed25519-public-key>
# ...or against a rotating keyring (also reads $SHIELD_MESH_KEYRING):
shield mesh verify --bundle bundle.json --keyring /etc/shield/mesh-keyring.json

# Fetch, verify and atomically install the latest tenant bundle
shield mesh fetch \
  --backend-url https://shield.example \
  --tenant-id tenant-a --device-id dev-a --device-token "$SHIELD_DEVICE_TOKEN" \
  --bundle-dir ~/.config/shield/mesh \
  --trusted-key mesh-root-1=<base64-ed25519-public-key>

# Roll back one step (swap current/previous)
shield mesh rollback --bundle-dir ~/.config/shield/mesh --tenant-id tenant-a

# Contribute a signed antibody; spools durably if the mesh is unreachable
shield mesh contribute \
  --backend-url https://shield.example \
  --tenant-id tenant-a --device-id dev-a --device-token "$SHIELD_DEVICE_TOKEN" \
  --antibody antibody.json --outbox /var/lib/shield/mesh-outbox.jsonl
```

Cache layout is `<bundle-dir>/<tenant>/current.json` and `previous.json`, mode
0600 in a 0700 directory. Swaps are `os.replace`, so a crash never leaves a torn
bundle.

## Backend operator API

Device-credential routes: `POST /api/shield/mesh/antibodies`,
`GET /api/shield/mesh/bundles/latest?tenant_id=&device_id=`.
Operator routes: `GET /api/shield/mesh/status?tenant_id=`,
`GET /api/shield/mesh/queue?tenant_id=`, `POST /api/shield/mesh/promote`.

```bash
curl -s -H "Authorization: Bearer $ADMIN" \
  "https://shield.example/api/shield/mesh/queue?tenant_id=tenant-a"

curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"tenant_id":"tenant-a","descriptor_hash":"<hash>","approved_by":"operator@example"}' \
  "https://shield.example/api/shield/mesh/promote"
```

Promotion requires quorum (default: 3 independent reporters, weighted sum ≥ 2.0)
within the 30-day decay window. Advisory-only (Tier 2) evidence additionally
requires `approved_by`.

## Distribution and rollback

`POST /api/shield/mesh/promote` promotes a candidate and compiles the next bundle
(version monotonic per tenant). Endpoints fetch it with `shield mesh fetch`.

Rollback procedure:

1. `shield mesh list` to see current and previous.
2. `shield mesh rollback`.
3. Re-run `shield mesh status` and confirm the version.
4. Investigate the rejected bundle offline with `shield mesh verify`.

Never delete `current.json` to "reset" a device: use rollback, or fetch a known-good
bundle.

## Retraction

Retract from the console (**Immunity Mesh → Bundle Versions → Retract rule**) or directly:

```bash
curl -s -X POST -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' \
  -d '{"tenant_id":"tenant-a","rule_id":"mesh-r-...","approved_by":"operator@example"}' \
  "https://shield.example/api/shield/mesh/retract"
```

A retraction publishes a new signed bundle immediately. If it removed the last
active rule, the new bundle is a signed tombstone with zero rules; endpoints accept
it because an empty rule set is a valid revocation state, and its version still
supersedes the old bundle.

## Outage behavior

| Failure | Behavior |
|---|---|
| Mesh API unreachable | Contributions spool to the bounded outbox; cached bundle keeps working |
| Bundle invalid/expired | Rejected; last good bundle stays active |
| No bundle ever | Local cascade runs unchanged |
| Outbox full | Oldest entries dropped, counted and logged (never silent) |

## Retention and pruning

Defaults: antibodies 90 days, bundles 1 year after supersession, audit 1 year.
Prune through `MeshStore.prune(antibody_before_iso=..., audit_before_iso=..., replay_before_iso=...)`
on the backend host's schedule. No raw content is stored, so pruning is for
volume and privacy minimization, not content purge.

## Herd simulation (acceptance)

```bash
python scripts/herd_sim.py --json
```

Expected v1 acceptance report on a healthy checkout:

- `bundle_verified: true`
- `promoted_rules == scenarios`
- `fresh_device_detected == scenarios`, `fresh_device_missed: 0`
- `benign_false_positives: 0`
- `poisoning_rejected: 1`
- `descriptor_stability: 1.0`
- `edr_contained: true`

The herd is explicitly synthetic (hand-built fixtures plus the dev generator);
it measures the loop, not real-world detection quality.

## Clustering settings

Corroboration groups antibodies by a **behavior hash** over behavior fields only
(`behavior_class`, capabilities, target classes, lineage shape, flow, agent, taint). The
privacy salt and SLM confidence are excluded: they differ per endpoint and used to
fragment the herd.

| Setting | Values | Default |
|---|---|---|
| `SHIELD_MESH_CLUSTERING` | `exact`, `fuzzy`, `adaptive` | `exact` |
| `SHIELD_MESH_FUZZY_THRESHOLD` | (0, 1] | `0.85` |
| `SHIELD_MESH_ADAPTIVE_FLOOR` | (0, 1] | `0.80` |
| `SHIELD_MESH_ADAPTIVE_CEILING` | (0, 1] | `0.95` |

- `exact` groups identical behavior projections. Reporters are deduplicated, so one
  endpoint filing several variants never inflates quorum.
- `fuzzy` widens the cluster to descriptors whose weighted-token similarity is at least
  the threshold. Similarity is always 0 across behavior classes.
- `adaptive` picks the threshold per query from the observed similarity upper quartile,
  clamped to `[floor, ceiling]`. The bounds, not the observed pool, are the security
  parameter: a shaped pool cannot push the threshold below the floor.
- A rule promoted from a `fuzzy`/`adaptive` cluster requires `approved_by`, even with
  strong evidence.

## Limitations (`[PLANNED]`)

- Cross-tenant/global sharing and differential privacy.
- macOS/Windows mesh coverage.
- Signer key custody (HSM/offline root); rotation itself is keyring-based.
- UI promotion queue (CLI/API only today).

## Do not

- Do not reuse policy or release signing keys for the mesh.
- Do not enable `contain` promotions without measured false-positive data.
- Do not contribute antibodies with `local_only` consent or raw telemetry.
- Do not treat a mesh match as a Tier 3 verdict or an AIS input.
