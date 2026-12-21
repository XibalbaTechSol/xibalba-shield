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
| Mesh bundle signer | Signs tenant Immunity Bundles | Ed25519; `key_id` defaults to `mesh-root-1` |
| Global bundle signer | Signs cross-tenant global Immunity Bundles | Dedicated `mesh-global-1`; `SHIELD_MESH_GLOBAL_KEYRING`; sharing still blocked |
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

### Global trust root (cross-tenant bundles)

Global bundles use a **separate** root, never the tenant mesh key:

- Key id namespace: `mesh-global-*` (recommended `mesh-global-1`). Any other id is
  a tenant key. This namespace is the explicit domain marker in the bundle's
  signature block.
- Keyring: its own file, read from `SHIELD_MESH_GLOBAL_KEYRING` (not
  `SHIELD_MESH_KEYRING`), same `shield.mesh_keyring/v1` JSON schema. A keyring
  mixes domains only by mistake: a global file listing `mesh-root-*` (or the
  reverse) is rejected as malformed.
- Validity: every global key must declare `not_before`/`not_after`, spanning one
  year at most. Rotate exactly like the tenant keyring -- add the successor as
  `next` for the overlap, switch the signer, then `retire` the old entry.
- Fail-closed: with no global keyring configured, global bundle verification
  refuses (`no global mesh keyring is configured`). It never falls back to tenant
  keys. Acceptance requires a current non-retired key; historical audit of an old
  global bundle still uses its signed `created_at`.

Cross-tenant sharing is implemented behind the gates in
`docs/design/cross-tenant-privacy-review.md` (`shield/backend/global_sharing.py`)
and stays **off by default**: an operator must enable it
(`SHIELD_MESH_GLOBAL_SHARING`) and allowlist each tenant
(`SHIELD_MESH_GLOBAL_TENANTS`) after a tenant admin opts in. This root satisfies
the trust-domain gate; key custody and each tenant's legal basis are still
operator actions.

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

Cache layout is `<bundle-dir>/<tenant>/current.json` and `previous.json`. On POSIX
the files are 0600 in a 0700 directory; on Windows the inherited ACL applies and
mode hardening is best-effort (see Platform coverage below). Swaps are fsync'd
`os.replace`, so a crash never leaves a torn bundle. The contribution outbox uses
the same atomic writer.

## Backend operator API

Device-credential routes: `POST /api/shield/mesh/antibodies`,
`GET /api/shield/mesh/bundles/latest?tenant_id=&device_id=`.
Operator routes: `GET /api/shield/mesh/status?tenant_id=`,
`GET /api/shield/mesh/queue?tenant_id=`, `POST /api/shield/mesh/promote`,
`POST /api/shield/mesh/retract`.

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

## Storage backend (SQLite default, PostgreSQL)

`MeshStore` runs on SQLite by default (the backend's normal state file) and on
PostgreSQL when configured. Only the mesh tables move; the rest of the backend
keeps its SQLite file.

| Setting | Purpose | Default |
|---|---|---|
| `SHIELD_MESH_POSTGRES_URL` | `postgres://`/`postgresql://` DSN for the mesh store | unset (SQLite) |

It is intentionally **not** `DATABASE_URL`: that variable points at the Supabase
snapshot the backend restores/checkpoints its SQLite state from, and mesh tables
must not land there. `psycopg[binary]` is already a base dependency
(`pyproject.toml`), so no extra install is needed. Tables are unqualified, so they
live in the connection's `search_path` (normally `public`). `MeshStore.init_schema()`
creates every table/index and applies the same in-place migrations as SQLite
(`information_schema` replaces `PRAGMA table_info`). JSON documents and ISO
timestamps stay `TEXT` on both backends so reads and aggregates behave identically.

Run the shared contract suite locally against a disposable server:

```bash
docker run --rm -d --name shield-mesh-pg \
  -e POSTGRES_USER=shield -e POSTGRES_PASSWORD=shield -e POSTGRES_DB=shield \
  -p 5432:5432 postgres:16
export SHIELD_TEST_POSTGRES_DSN=postgresql://shield:shield@127.0.0.1:5432/shield
.venv/bin/python -m pytest -q tests/test_mesh_store_contract.py

# Without the DSN the same module runs SQLite and skips PostgreSQL cleanly.
.venv/bin/python -m pytest -q tests/test_mesh_store_contract.py
```

Each PostgreSQL test creates a uniquely named throwaway schema and drops it on
teardown, so runs never collide. CI runs the same module in the
`mesh-postgres-tests` job (a `postgres:16` service container) only when mesh or
backend files change.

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

Defaults: antibodies 90 days, bundles 1 year after supersession, audit 1 year,
DP budget windows 90 days, automatic-promotion metrics 90 days. Prune through
`MeshStore.prune(antibody_before_iso=..., audit_before_iso=..., replay_before_iso=..., privacy_before_iso=..., metrics_before_iso=...)`
on the backend host's schedule. No raw content is stored, so pruning is for
volume and privacy minimization, not content purge. `privacy_before_iso` and
`metrics_before_iso` are optional for compatibility but should be set: those
tables otherwise grow one row per tenant per window or behavior cluster.

## Automatic promotion (shadow-first, default off)

`MeshControlPlane.evaluate_auto_promotion(tenant_id=...)` evaluates candidates
under `AutoPromotionPolicy`. The operator API is unchanged. Defaults are
conservative; enable shadow first and read the metrics before `enforce`.

| Setting | Values | Default |
|---|---|---|
| `SHIELD_MESH_AUTO_PROMOTE` | `off` / `shadow` / `enforce` | `off` |
| `SHIELD_MESH_AUTO_PROMOTE_MIN_PRECISION` | `[0, 1]` | `0.95` |
| `SHIELD_MESH_AUTO_PROMOTE_MAX_FP_RATE` | `[0, 1]` | `0.05` |
| `SHIELD_MESH_AUTO_PROMOTE_MIN_SAMPLES` | `>= 1` | `5` |
| `SHIELD_MESH_AUTO_PROMOTE_ACTION` | `observe` / `escalate` (`contain` is always refused) | `escalate` |
| `SHIELD_MESH_AUTO_PROMOTE_SEVERITY` | bundle severity | `medium` |
| `SHIELD_MESH_AUTO_PROMOTE_CONFIDENCE` | `[0, 1]` | `0.7` |
| `SHIELD_MESH_AUTO_PROMOTE_KILL_SWITCH` | truthy | off |

Modes:

- `off` -- nothing is measured, audited or promoted.
- `shadow` -- measures candidates, writes `mesh_promotion_metrics` and an
  `auto_promote_shadow` audit row saying what *would* be promoted. It never
  promotes.
- `enforce` -- promotes only when every threshold passes (`auto_promote_promoted`),
  and retracts an automatic rule whose precision/FP regresses
  (`auto_promote_rolled_back`).

The gate reuses the existing corroboration quorum, then requires: an exact
cluster (never `fuzzy`/`adaptive`), strong evidence (never advisory-only), a
current signer key (keypair present and, with a keyring, an entry trusted now),
at least `min_samples` labeled observations, estimated precision at or above the
floor, and a false-positive rate at or below the ceiling. `contain` is refused
outright.

Estimator: one stored antibody is one observation in the decay window;
`malicious` = true positive, `benign` = false positive, `suspicious` = excluded.
`samples = TP + FP`, `precision = TP / samples`, `FP rate = FP / samples`. These
are reporter-declared labels, **not** verified outcomes -- the store has no
closed-loop ground truth. Treat precision as label agreement, not proven
accuracy, and keep an operator in the loop.

Inspect and roll back:

```bash
# Metrics rows are tenant-scoped; query them through the backend store or SQL.
sqlite3 /var/lib/shield/shield.sqlite3 \
  "SELECT behavior_hash, samples, true_positive, false_positive, precision, updated_at
   FROM mesh_promotion_metrics WHERE tenant_id='tenant-a';"
```

- Kill switch: set `SHIELD_MESH_AUTO_PROMOTE_KILL_SWITCH=1` and restart, or call
  `MeshControlPlane.disable_auto_promotion()` in-process. It forces `off`.
- Per-rule rollback: `rollback_auto_promotion(tenant_id, rule_id, reason)` retracts
  only rules approved by `automatic:*`; then compile the next bundle. Operator
  rules are refused there and use the normal retract route instead.
- A regression is also rolled back automatically on the next evaluation of that
  cluster; volume loss alone is not treated as a regression.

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

## Platform coverage

The mesh runtime is portable Python and runs on Linux, macOS and Windows:

| Part | Linux | macOS | Windows |
|---|---|---|---|
| Backend control plane + SQLite store | yes | yes | yes |
| Backend mesh store on PostgreSQL | yes | yes | yes |
| `shield mesh` client, bundle cache, outbox | yes | yes | yes |
| Descriptor compiler and policy overlay | yes | yes | yes |
| MCP / agent runtime event source | yes | yes | yes |
| eBPF/BTF/`/proc` sensors, kernel containment, EDR response | yes | no | no |

CI runs `tests/test_mesh_store.py`, `tests/test_immunity_bundle.py`,
`tests/test_mesh_client.py` and `tests/test_mesh_policy_precedence.py` on all three
OSes (`.github/workflows/ci.yml`, job `mesh-cross-platform`); the full suite still
runs on Linux. The PostgreSQL parity contract
(`tests/test_mesh_store_contract.py`) runs in the path-filtered
`mesh-postgres-tests` job against a `postgres:16` service container.

Filesystem differences are handled in one place, `shield/immunity/fsutil.py`:

- Writes are temp-file + fsync + `os.replace`, atomic on POSIX and on Windows within
  one volume. A Windows sharing violation is retried briefly.
- 0600/0700 modes are applied on POSIX only. Windows has no mode bits and some
  filesystems reject chmod; there the inherited ACL applies and the write still
  succeeds. Nothing about Linux behavior changed.
- Paths use `pathlib`; tenant ids containing `/` or `\` are rejected, so the cache
  cannot escape its root on any platform.

On macOS/Windows the mesh can be served, fetched, cached, verified and matched, but
sensor-level visibility and containment still require Linux.

## Differential privacy settings

Published aggregates -- `BundleProvenance.reporter_count` and the operator
status/queue summaries -- are Laplace-noised (sensitivity 1, scale `1/epsilon`).
The corroboration and promotion gate is **not** noised: quorum always reads the
true counts.

| Setting | Values | Default |
|---|---|---|
| `SHIELD_MESH_DP_EPSILON` | > 0 | `0.5` |
| `SHIELD_MESH_DP_BUDGET` | > 0 | `1.0` |
| `SHIELD_MESH_DP_WINDOW_SECONDS` | >= 1 | `3600` |

- Each published aggregate spends `SHIELD_MESH_DP_EPSILON` from the tenant's
  budget for the current window. When the budget is exhausted, the count is
  suppressed (`null`) -- never published raw.
- Counts below k-min (5), and noised values that fall below it, are suppressed.
- Suppression is visible in the output: `privacy.suppressed_fields` in
  `/api/shield/mesh/status`, `privacy` per candidate in
  `/api/shield/mesh/queue`, and `provenance.suppressed` in a bundle.
- A smaller epsilon means more noise and fewer usable counts; a larger budget
  means more publications per window. Both trade privacy for utility.

## Limitations (`[PLANNED]`)

- Cross-tenant/global sharing is implemented but disabled by default; key
  custody and per-tenant legal basis are operator actions.
- macOS/Windows sensors and EDR response (the mesh runtime itself is covered).
- UI promotion queue (CLI/API only today).

## Do not

- Do not reuse policy or release signing keys for the mesh.
- Do not enable `contain` promotions without measured false-positive data.
- Do not turn on automatic `enforce` before a shadow period has accumulated
  enough samples, and do not treat its estimated precision as ground truth.
- Do not contribute antibodies with `local_only` consent or raw telemetry.
- Do not treat a mesh match as a Tier 3 verdict or an AIS input.
