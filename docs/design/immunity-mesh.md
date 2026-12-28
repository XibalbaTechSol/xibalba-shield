# Shield Mesh: Endpoint and Agent Immunity

Status: design, Phase 0 (v1)
Plan: `docs/superpowers/plans/2026-12-20-shield-mesh-v1.md`
Schema: `shield/schemas/antibody.py`

## 1. Summary

Shield Mesh is the network-effect layer around Shield's existing Hybrid Cascading
Architecture (A2A). Each endpoint compiles a local detection into a content-free,
signed **Behavior Antibody**. Independently corroborated antibodies are compiled into a
signed **Immunity Bundle** that other endpoints consume as Tier 1 facts and Tier 2
exemplars.

The mesh is knowledge distribution, not a decision tier. Local enforcement never
depends on it, and no mesh artifact can widen a base-policy allow.

v1 is tenant-only, covers the Linux sensor path and the MCP agent runtime, and uses
the current Qwen2.5-0.5B SLM with no training. The mesh control plane, HTTP client,
bundle cache/outbox, descriptor compiler and policy overlay are portable Python and
are tested on Linux, macOS and Windows; only the sensor and EDR tiers remain
Linux-bound (see §15).

## 2. Goals and non-goals

Goals:

- Propagate a confirmed malicious behavior from the endpoint that saw it to endpoints
  that did not, without sharing raw telemetry.
- Preserve T1/T2/T3 semantics and local containment during mesh outage.
- Make every distributed rule explainable and retractable (provenance, signature,
  version, rollback).
- Resist poisoning and sybil contribution before a rule reaches the herd.
- Attribute agent behavior (MCP tool, model class, taint) rather than only process
  behavior.

Non-goals for v1:

- Model training or weight changes.
- Cross-tenant sharing as a default. The gates are implemented (§7.1) but sharing is
  off unless an operator enables it and a tenant opts in; `global_anonymized` is still
  reserved vocabulary and is rejected at antibody intake.
- macOS/Windows sensor and EDR coverage (the portable mesh runtime is covered; see §15).
- Automatic promotion as unattended authority. Automatic promotion exists but is
  shadow-first and default-off (§4.8): it only ever promotes `observe`/`escalate`
  from exact clusters with a current signer key, and never `contain`. Behavior-hash
  clustering is a setting (`exact` by default; `fuzzy`/`adaptive` opt-in, with
  operator approval required for promotion from a widened cluster). Differential
  privacy for published counts is implemented (§6.1).
- Replacing EDR connectors, MDM posture, or the Integrity BCC path.

## 3. Position in the cascade (binding invariants)

The mesh is **not Tier 4**. Every mesh feature names the tier it informs.

| Layer | Invariant |
|---|---|
| Tier 1 (OPA/Rego) | Hot path and only inline enforcement authority. Accepted bundle facts are installed as OPA data under `data.shield.mesh.bundles.<bundle_id>` and matched by the `shield.mesh.overlay` Rego package; the base policy pack stays hash-pinned and untouched. Base-policy precedence is unchanged; a mesh rule can add `escalate`/`log_only`, never `allow`. |
| Tier 2 (SLM) | Protocol unchanged (`evaluate(event, ctx) -> PolicyDecision`). `DescriptorSlmBackend` is another `build_slm_backend()` option; its verdict is advisory. Verified bundle rules can be rendered as capped, class-only herd hints in the descriptor prompt (`--mesh-bundle-dir`), labeled as data and never as instructions. |
| Tier 3 (cloud/A2A) | Envelope, `release`/`confirm`/`uncertain` vocabulary, shadow default, caps and kill switches unchanged. The mesh may annotate an escalation with herd context; it cannot bypass Tier 3 controls. |
| Router | `EventRouter.handle()` order unchanged: containment first, then best-effort export. Descriptor compilation runs after containment. |
| Decision schema | No new `tier` values and no renamed fields. Antibodies reference `invocation_id`/`event_ref` and the decision trail. |
| Distribution | Bundle verification fails closed to the last good bundle or none. It never blocks Tier 1. Mesh signing is a separate trust domain from policy and release signing. |
| SLM authority | The SLM may compile a descriptor, give an advisory verdict, and fill the review queue. It may not be the sole source of a herd-wide `contain`, promote an antibody, or override an explicit Tier 1 allow/deny. |

Invariant test (Phase 3): mesh-enabled and mesh-disabled runs must yield identical
Tier 1 decisions for events outside the mesh namespace.

## 4. Components and data flow

```
Endpoint node                         Mesh control plane                  Endpoint
- sensors / agent hooks               - intake + signature verify          - bundle cache
- local cascade T1 -> T2 -> T3        - dedupe / cluster                   - local matcher
- action broker / containment         - corroboration quorum               - T1 facts
- behavior compiler (SLM)             - reputation / anti-poisoning        - T2 exemplars
- consent filter                      - bundle compiler + signer           - hot reload
- evidence ledger                    - transparency log
```

1. A sensor or agent hook emits a `NormalizedEvent`.
2. The local cascade decides; containment happens first when required.
3. After containment, the compiler produces a `BehaviorDescriptor` from the event and
   decision trail (T1 action/rule/tier, T2 advisory, agent context, taint).
4. The consent filter applies the tenant scope, keys identifiers, and drops the
   antibody when scope is `local_only`.
5. The antibody is signed with the device key and contributed best-effort through a
   spool.
6. The mesh verifies, dedupes by descriptor hash, projects each antibody onto a
   behavior hash (behavior fields only: no privacy salt, no SLM evidence), and
   increments corroboration per behavior cluster. Clustering is a setting: `exact`
   (default) groups identical behavior projections; `fuzzy` and `adaptive` widen a
   cluster by bounded descriptor similarity, and any rule promoted from a widened
   cluster requires operator approval.
7. At quorum, the bundle compiler emits and signs an `ImmunityBundle`.
8. Endpoints fetch, verify, hot-reload, and match future events.
9. Operator confirmations and Tier 3 adjudications feed back as labels.

### 4.7 Control-plane API (v1)

Implemented in `shield/backend/api.py` on top of `shield/backend/mesh.py` and
`mesh_store.py`.

| Method | Route | Credential | Purpose |
|---|---|---|---|
| POST | `/api/shield/mesh/antibodies` | device | Contribute one signed antibody; 201 stored, 200 duplicate, 409 replay, 429 rate-limited, 400 invalid |
| GET | `/api/shield/mesh/bundles/latest` | device | Fetch the tenant's latest signed bundle (404 when none) |
| GET | `/api/shield/mesh/status` | operator | Counts of antibodies, reporters, promotions, bundles |
| GET | `/api/shield/mesh/queue` | operator | Promotion candidates with reporter count, weight, sources and eligibility |
| POST | `/api/shield/mesh/promote` | operator | Promote an eligible cluster and compile the next signed bundle |
| POST | `/api/shield/mesh/retract` | operator | Retract an active rule and publish the next signed bundle (a zero-rule tombstone is valid) |

Intake order is signature → rate limit → nonce → store, so an invalid antibody
never burns a nonce and a replay is always reported. Promotion requires quorum
(3 independent reporters and weighted ≥ 2.0 by default), refuses `contain` in v1,
and requires operator approval when the only evidence is Tier 2 advisory.

### 4.8 Automatic promotion (shadow-first, default-off)

`MeshControlPlane.evaluate_auto_promotion()` is an opt-in path over the same
candidates and the same quorum; the operator routes are unchanged. The policy is
`AutoPromotionPolicy` (`shield/backend/mesh.py`), env-backed:

| Setting | Values | Default |
|---|---|---|
| `SHIELD_MESH_AUTO_PROMOTE` | `off` / `shadow` / `enforce` | `off` |
| `SHIELD_MESH_AUTO_PROMOTE_MIN_PRECISION` | `[0, 1]` | `0.95` |
| `SHIELD_MESH_AUTO_PROMOTE_MAX_FP_RATE` | `[0, 1]` | `0.05` |
| `SHIELD_MESH_AUTO_PROMOTE_MIN_SAMPLES` | `>= 1` | `5` |
| `SHIELD_MESH_AUTO_PROMOTE_ACTION` | `observe` / `escalate` / `contain` (`contain` always refused) | `escalate` |
| `SHIELD_MESH_AUTO_PROMOTE_SEVERITY` | bundle severity | `medium` |
| `SHIELD_MESH_AUTO_PROMOTE_CONFIDENCE` | `[0, 1]` | `0.7` |
| `SHIELD_MESH_AUTO_PROMOTE_KILL_SWITCH` | truthy | off |

Modes:

- `off` -- no reads beyond the candidate list, no metrics, no audit, no promotion.
- `shadow` -- computes metrics, upserts the metrics row and appends an
  `auto_promote_shadow` audit row describing what *would* be promoted. It never
  writes to `mesh_promotions`.
- `enforce` -- promotes only when every gate passes, appends
  `auto_promote_promoted`, and retracts an existing automatic rule when its
  measured precision/FP regresses (`auto_promote_rolled_back`).

The gate reuses the existing corroboration quorum (independent reporters and
weighted count) and then refuses, in order: `action=contain`; widened
(`fuzzy`/`adaptive`) clusters; advisory-only evidence (no `tier1`/`tier3`/`operator`
source); a signer key that is absent, or whose keyring entry is retired/expired at
evaluation time; observation volume below `min_samples`; estimated precision below
`min_precision`; false-positive rate above `max_fp_rate`.

**Metrics and estimator.** `mesh_promotion_metrics` stores one row per tenant and
behavior hash: `samples`, `true_positive`, `false_positive`, `precision`,
`updated_at`. The estimator is a labeled-count estimator over the decay window:
one stored antibody is one observation, `label=malicious` is a true positive,
`label=benign` is a false positive, `label=suspicious` is unlabeled and excluded;
therefore `samples = TP + FP`, `precision = TP / samples` and the derived
false-positive rate is `FP / samples`. It reads only the tenant's own stored rows.

**Limitation, stated deliberately.** These labels are what reporters asserted at
contribution time, not verified post-deployment outcomes: the store has no
closed-loop ground-truth signal. The estimate measures label agreement within a
cluster, not validated accuracy, and unanimous malicious labels score 1.0 by
construction. That is why the default is off, enforcement requires a minimum
sample, and the operator retraction path stays authoritative. No synthetic
outcome signal is invented to fill the gap.

Kill switch and rollback: `MeshControlPlane.disable_auto_promotion()` (or the env
kill switch) forces `effective_mode = off`. `rollback_auto_promotion(tenant_id,
rule_id, reason)` retracts only rules whose approver starts with `automatic:`;
operator promotions are refused and remain retractable through the existing
`retract` route. Metrics rows are pruned by `updated_at` through
`MeshStore.prune(metrics_before_iso=...)`.

### 4.9 Storage backends (SQLite default, PostgreSQL)

`MeshStore` (`shield/backend/mesh_store.py`) keeps SQLite as the default and only
behavioral change is the addition of a dialect seam: the SQL is authored once with
`?` placeholders and SQLite idioms, and `PostgresMeshDialect` renders it for
PostgreSQL (`%s` placeholders, `INSERT ... ON CONFLICT DO NOTHING`,
`GROUP_CONCAT` → `STRING_AGG`, `INTEGER PRIMARY KEY AUTOINCREMENT` →
`BIGINT GENERATED ALWAYS AS IDENTITY`, and `information_schema` instead of
`PRAGMA table_info` for in-place migrations). The same `init_schema` DDL runs on
both backends, so every table, index and migration exists in both, including the
behavior-projection columns, `mesh_privacy_budget` and `mesh_promotion_metrics`.

Backend selection follows `create_a2a_gateway`: `create_mesh_store(postgres_dsn=...)`
returns a PostgreSQL-backed store for a `postgres://`/`postgresql://` DSN and
otherwise keeps the SQLite connection. `ShieldStore` reads `SHIELD_MESH_POSTGRES_URL`
to override just the mesh store; unset (the default) leaves it on the SQLite
connection. That variable is deliberately separate from `DATABASE_URL`, which the
backend uses to checkpoint the SQLite state snapshot to Supabase.

Type choices are deliberate rather than incidental:

- JSON payload columns stay `TEXT` (not `JSONB`). Read code already does
  `json.loads`, and the control plane aggregates with `MIN(descriptor_json)` and
  `GROUP_CONCAT`; `JSONB` would change both read semantics and which aggregates
  exist.
- Timestamps stay ISO-8601 `TEXT` (not `TIMESTAMPTZ`). Range predicates and
  `ORDER BY` rely on lexicographic ISO ordering, matching the SQLite path exactly.
  `a2a_postgres.py` uses epoch doubles for its own tables; the mesh keeps its
  existing representation instead of migrating it.

Every query remains tenant-scoped on both backends.

## 5. Data contracts

Canonical dataclasses live in `shield/schemas/antibody.py`; this section is the intent,
the module is the authority.

- **BehaviorDescriptor** (`shield.antibody/v1`) describes classes only:
  `behavior_class`, `capabilities`, `target_classes`, `lineage_shape`, `flow`,
  `agent`, `taint`, `slm.confidence`, `privacy`.
- **Antibody** wraps a descriptor with `label`, `evidence_sources`
  (`tier1`/`tier2_advisory`/`tier3`/`operator`/`edr`), a `decision` summary,
  `reporter_id` pseudonym, `tenant_ref`, `consent_scope`, `created_at`, `nonce`, and
  `signature`.
- **ImmunityBundle** (`shield.immunity_bundle/v1`) carries `bundle_id`, monotonic
  `version`, `created_at`/`expires_at`, typed `rules` with `provenance`, and a
  `signature` block.

Serialization uses the ecosystem's SDK JCS (`xibalba.canonical-json.v2` via
`shield/canonical.py`). IDs are SHA-256 over canonical bytes.

`from_dict()` rejects unknown keys at every level, so a payload cannot smuggle a
forbidden field past the typed schema. `find_forbidden_content()` is the second line of
defence and runs on every shareable object.

### 5.1 Unified ontology alignment

`shield/immunity/ontology.py` projects mesh records onto the shared Xibalba
ontology (`xb:` v0.8, owned by `xibalba-ontology`). Shield **mints no new `xb:`
terms**; mesh-specific vocabulary (behavior classes, capability classes, bundle
rules) is first-class in the ontology (`ontology/immunity.ttl`) since v0.8,
projected via the canonical `xibalba_ontology.adapters` (`antibody_to_graph`,
`bundle_to_graph`). Shield's schema remains the content-free source.

| Mesh concept | Unified-ontology term(s) | Notes |
|---|---|---|
| Endpoint agent | `xb:Agent` (a `xb:Subject`) + `xb:activeIdentity` → `xb:Identity` | The DID belongs to the credential (`xb:identityDid`), mirrored by `xb:currentDid`. |
| Tenant | `xb:Tenant` at `xbi:tenant/<tenant_id>` | Same IRI shape as `build_fleet_snapshot.py`. |
| Host | `xb:Host` via `xb:runsOn` | |
| Agent↔tenant association | `xb:FleetMembership` (`memberAgent`, `memberOf`, `registrationState`, `observedOn`) | Fleet projection remains the authority. |
| DID trust model | `xb:didClass` `DidClassSubject` / `DidClassKey` | A legacy key pointer is never silently promoted to a subject. Legacy `SubjectId`/`LegacyKeyId` labels are normalized at the reader boundary, never emitted. |
| Membership evidence | `xb:assertedBy` (evidence source) + `xb:observedOn` (UI surface) | The two are deliberately distinct. |
| Account administration | `xb:Account` → `xb:represents` → `xb:Principal`; `xb:AccountMembership` → `xb:membershipTenant` + `xb:membershipRole` | Exposed as `account_scope` on `/api/shield/auth/me`; an account is not a tenant or an agent. |
| Harness / role | `xb:harness` + `xb:agentRole` | Display classification derived from producer labels; grants nothing. |
| Instance identity | `xb:runsOn` + `xb:deploymentScope` + `xb:handle` | `instance_label` is `handle@host` (or `handle@shared-cloud`); a handle alone never identifies an agent. |
| Shared-cloud reasoning scope | union of `xb:FleetMembership` | `reasoning_scope` is the derived tenant/host set a `SharedCloud` reasoner serves. |
| Identity conflict | functional `xb:runsOn` | One DID claiming two hosts is flagged (`identity_conflict`), never silently merged. |

These projections use existing v0.8 terms only. Shield does not mint `xb:` terms;
when the shared model needs a new one, it changes in `xibalba-ontology` first.
| Antibody record | `xb:EpisodicMemory` | `xb:ownedBy` tenant; `prov:wasAttributedTo` reporter. |
| Label warrant | `xb:epistemicClass` `EpistemicObservation` / `EpistemicInference` | SLM-only evidence is an inference. |
| Shareability | `xb:visibilityScope` `VisibilityPrivate` / `VisibilityTenant` / `VisibilityShared` | Maps `local_only` / `tenant_shared` / reserved global. |
| Time | `xb:BitemporalInterval` (`txFrom` = received, `validFrom` = created) | |
| Rule action | `xb:ActionClass` `Read` / `Escalate` / `Execute` | `observe` / `escalate` / `contain`. |
| Rule severity | `xb:ControlZone` `GreenZone` / `YellowZone` / `RedZone` | |

The reporter is a keyed pseudonym: the mesh-side record never asserts an agent DID,
so the DID binding stays on the endpoint. Identity reuse also means the mesh does
not invent a second agent taxonomy -- `agent.kind` is an internal Shield *role*,
while the ontology actor class is always derived by `actor_class_for_agent_kind`.

### 5.2 Mesh-informed Tier 3 context

When a mesh rule matches, the router may attach a `MeshContext` to the escalation
envelope (`EscalationRequest.mesh_context` in `shield/schemas/events.py`). It is
`None` whenever the mesh is disabled or no rule matched. The block is content-free:
it carries classes and counts already present in the verified bundle, never event
telemetry, identifiers or free text.

| Field | Meaning |
|---|---|
| `bundle_id` | Canonical id of the accepted bundle the rule came from (absent for a bare rule). |
| `rule_id` | The matched `mesh-r-...` rule. |
| `behavior_class` | The rule's declared behavior class, if any. |
| `reporter_count` / `tenant_count` / `sources` | Corroboration summary from the rule's typed provenance. |
| `cluster_mode` | `exact` (descriptor-hash clustering, v1 OPA path), `fuzzy` (opt-in token similarity), or `unknown`. |
| `bundle_retracted` / `bundle_expired` | Whether the source bundle is no longer authoritative or is past `expires_at`. |

`MeshOpaPolicy.context_for()` builds it from the installed bundle document and the
typed rule; `mesh_context_for_rule()` builds a reduced block from a bare
`BundleRule`. `build_evidence()` forwards it through the same fixed-key allowlist
as the rest of the evidence, and drops the block entirely if it ever trips the
raw-content scanner.

Authority invariants (test-enforced in `tests/test_mesh_tier3_context.py`):

- The context is annotation only. It is never an input to `Tier3Consumer`, so it
  cannot change release/confirm authority, the action cap, the kill switch, process
  identity checks, or the `shadow`/`enforce` mode.
- It cannot change the local `PolicyDecision`: the mesh overlay still only
  escalates/observes, and the context is attached after that decision is made.
- A broken mesh provider or context builder annotates nothing and leaves the
  Tier-1 decision intact.

### 5.3 EDR-sourced evidence

`shield/edr/evidence.py` adapts a vendor EDR verdict into a class-only
`EdrEvidence` record with `source="edr"`. The adapter keeps only vocabulary the
mesh already publishes (`behavior_class`, `capabilities`, `target_classes`,
`label`, normalized `severity`, clamped `confidence`) and drops every vendor
content field. Unknown labels fail towards `suspicious`, never `benign`; unknown
behavior classes become `unknown_activity`. Verdicts are tenant-scoped and an
adapter call for another tenant raises instead of moving evidence across the
boundary.

`edr` is a machine observation, so it maps to `xb:EpistemicObservation` -- no new
`xb:` term is introduced. It is deliberately *not* in the mesh control plane's
strong-evidence set: an EDR-sourced promotion still requires operator approval.
Only an operator can decide that a given vendor's verdict is trustworthy enough
to promote a herd-wide rule.

## 6. Privacy boundary

What may never leave an endpoint in a descriptor or antibody (test-enforced):

- Raw command lines or argv.
- File paths, file names, file contents, or file hashes.
- IP addresses, domains, URLs, DNS queries.
- Prompts, model output, completions, retrieved context.
- Usernames, environment variables.

What is shared instead: behavior class, capability set, target class, abstract lineage
shape, flow class, agent/tool/model class, taint source/sink class, and a confidence.

Identifiers are keyed per tenant. `privacy.salt_id` is an opaque reference, never a
secret, and `privacy.k_min` must be at least 5 for `tenant_shared` antibodies.

Residual risk: a sufficiently unique combination of classes can still fingerprint a
niche workflow. v1 mitigates with a minimum k and class-only vocabulary.

### 6.1 Differential privacy for published counts

An exact aggregate over a handful of contributors can still single one out. Every
count the mesh publishes outside the control plane -- `BundleProvenance.reporter_count`
and the operator status/queue summaries -- therefore passes through
`shield/immunity/privacy.py`:

- **Mechanism:** Laplace for integer counts. Sensitivity is 1 (one contributor moves
  a count by one), so the published value is `round(count + Lap(1/epsilon))`. This is
  pure epsilon-DP (no delta).
- **Budget:** each publication spends `epsilon` from a per-tenant, per-window ledger
  (`mesh_privacy_budget` in `MeshStore`, charged with one atomic upsert). Repeated
  publication composes by adding epsilon. Defaults: `epsilon = 0.5` per query and a
  budget of `1.0` per 3600 s window; both are settings (§ runbook).
- **Suppression is fail-closed:** the marker is `null` -- for bundle provenance,
  `reporter_count = 0` with `suppressed: true` and mechanism `suppressed`. A count is
  suppressed when the true count is below k-min (5), when the budget is exhausted, or
  when the noised value falls below k-min. The raw count is never published, and a
  suppression marker reveals only that the count was small or the budget was spent.
- **Metadata:** provenance records `privacy_mechanism` (`laplace`/`suppressed`),
  `privacy_epsilon` and `suppressed`; status metadata records the mechanism, epsilon
  per query, budget, spend so far and the window. Bundles signed before these fields
  existed still verify unchanged: defaults are omitted from canonical serialization.
- **The gate is never noised:** corroboration and promotion read the true independent
  reporter count and weighted evidence. A noised value can neither grant nor block
  quorum, and eligibility in the queue is computed from the true counts.

DP bounds what published counts reveal; it does not address fingerprinting from a
unique descriptor combination (§14).

## 7. Trust and consent

- **Consent scopes:** `local_only` (default; nothing leaves), `tenant_shared` (v1
  server accepts this), `global_anonymized` (reserved; server rejects in v1).
- **Tenant isolation:** every stored row and bundle query is tenant-scoped.
- **Identity:** device/agent DIDs from enrollment; requests are signed. Reuse the
  `shield/a2a/envelope.py` and `replay.py` patterns where they fit instead of inventing
  a new crypto format.
- **Key domains:** mesh bundle signing is separate from policy signing
  (`shield/config/signing.py`) and release signing (`shield/release/`), each with its
  own trust root. Within the mesh the tenant signer (`SHIELD_MESH_KEYRING`,
  `mesh-root-*`) and the cross-tenant global signer (`SHIELD_MESH_GLOBAL_KEYRING`,
  `mesh-global-*`) are separate roots too: a global bundle is refused under the
  tenant keyring and a tenant bundle under the global one, and an unconfigured
  global keyring refuses instead of falling back to tenant keys (see §9).
- **Retraction:** a tenant can withdraw an antibody; derived bundles expire and are
  superseded.

### 7.1 Cross-tenant sharing (gated, off by default)

`shield/backend/global_sharing.py` aggregates rules across tenants only when every
gate passes; otherwise it refuses. The answers behind these gates are recorded in
`docs/design/cross-tenant-privacy-review.md`.

- **Consent:** opt-in per tenant, default off, withdrawable. A tenant admin enables it
  (`set_global_sharing`, `approved_by` required); stored consent is re-checked when an
  aggregate is compiled, so withdrawal takes effect immediately. This is tenant-level
  consent -- the antibody scope `global_anonymized` remains rejected at intake.
- **k-anonymity and poisoning floors:** at least 3 distinct tenants, 10 distinct
  reporters and k >= 5 subjects (`GlobalSharingPolicy`). One or two tenants can never
  produce a global rule.
- **Differential privacy:** published counts are Laplace-noised and charged to every
  contributing tenant's epsilon budget; any tenant without budget suppresses the
  aggregate. As with §6.1, the promotion gate itself is not noised.
- **Tenant stripping:** a global rule keeps class-only match criteria, a synthetic
  antibody id and a behavior-derived rule id. No tenant id, salt, DID or reporter id
  is copied in; `assert_tenant_stripped` and a re-identification test enforce it.
- **Conservative merge:** capabilities and targets are the union of the contributors
  (never broader than any one), while action, severity and confidence are the minimum
  across tenants. If tenants disagree on a scalar criterion, the behavior is not
  shared.
- **Trust domain:** global bundles are signed and verified only in the
  `mesh-global-` namespace with a separate global keyring (§9); a tenant key never
  verifies a global bundle.
- **Expiry and retraction:** global bundles have a 90-day TTL; withdrawal compiles a
  superseding version, and an empty bundle is the tombstone.
- **Visibility:** aggregate-only. A tenant sees its participation count and epsilon
  spend, never which peer received what.

Enabling sharing is an operator action: it needs global key custody and a per-tenant
legal basis (allowlist plus BAA or data-sharing addendum).

## 8. Threat model

| # | Threat | Impact | v1 control | Test |
|---|---|---|---|---|
| T1 | Poisoned antibody from one endpoint | False rule for the herd | Corroboration quorum (≥3 independent device keys), Tier 1 evidence or operator approval, observe/escalate before contain | `test_mesh_corroboration.py` |
| T2 | Sybil reporters | Fake quorum | Reporter identity from enrollment, per-key rate limits, trust weights, tenant scoping | `test_mesh_api.py` |
| T3 | Replay of a valid antibody | Inflated corroboration | Nonce + replay store, timestamp window | `test_mesh_api.py` |
| T4 | Descriptor inference / re-identification | Privacy loss | Class-only fields, forbidden-content scanner, k-anonymity, tenant salts, Laplace-noised published counts with a per-tenant epsilon budget | `test_antibody_schema.py`, `test_mesh_privacy.py` |
| T5 | Cross-tenant read or bundle leak | Tenant data exposure | Tenant-scoped queries, signed tenant-bound bundles | `test_mesh_store.py` |
| T6 | Bundle forgery / tampering | Arbitrary herd rule | Signature over canonical bytes, pinned trust root, fail closed | `test_immunity_bundle.py` |
| T7 | Bundle downgrade / rollback attack | Reintroduce bad rule | Monotonic version, expiry, last-good cache, explicit rollback path | `test_immunity_bundle.py` |
| T8 | Compromised endpoint key | Malicious contribution | Trust weighting, quorum diversity, revocation, operator gate | `test_mesh_corroboration.py` |
| T9 | SLM prompt injection shapes the descriptor | Misleading antibody | Descriptor is advisory; deterministic T1 evidence required; confidence threshold → escalate | `test_immunity_descriptor.py` |
| T10 | Mesh DoS / spool exhaustion | Telemetry loss | Bounded spool, backpressure, best-effort contribution, local enforcement unaffected | `test_mesh_client.py` |
| T11 | Supply-chain compromise of mesh signer | Herd-wide compromise | Separate key domain, offline root, signed bundle audit log | release runbook |
| T12 | Insider at the mesh operator | Silent promotion | Append-only audit log, quorum, operator approval, BCC anchoring option | `test_mesh_store.py` |
| T13 | Automatic promotion from a poisoned label sample | Herd-wide false rule without an operator | Shadow-first default-off, existing quorum, minimum volume, precision/FP floors, exact-cluster-only, current signer key, kill switch, full audit, per-rule rollback | `test_mesh_auto_promotion.py` |

Threats T2, T8, T11 and T12 are only partially mitigated in v1 and are recorded as
open risks. T13 is bounded by measurement, not by ground truth (see §14.7).

## 9. Cryptographic design

- Signing primitives come from `integrity_sdk.did` / `integrity_sdk.crypto.suites`
  (Ed25519 default, hybrid suites supported by the ecosystem). No new primitive is
  invented in this repo.
- Canonicalization is SDK JCS (`xibalba.canonical-json.v2`), shared with policy,
  release, and A2A envelopes.
- Antibody signature covers the canonical antibody body excluding `signature`.
  Bundle signature covers the canonical bundle body excluding `signature`.
- Verification is a total function that returns a result value, never raises on
  untrusted input (matching `shield/a2a/envelope.py`).
- Mesh bundle signer trust is a **keyring**, not a single pinned key. Entries are
  `active` (signs and verifies), `next` (staged successor, verifies only) or
  `retired` (withdrawn; never trusted in the present), each with an optional validity window.
  Overlap is simply two non-retired entries whose windows both contain the
  reference time, so no separate overlap field exists.
- Verification has two modes. Historical verification evaluates a dated bundle
  at its signed `created_at` (undated material at verification time) and applies
  the keyring's validity window only. Acceptance -- `BundleCache.install`,
  fetch, anything admitting a bundle into the herd -- additionally requires the
  key to be trusted at verification time, so a retired or expired key cannot
  mint a backdated bundle. Both modes fail closed on unknown, expired or
  not-yet-valid keys. A flat `{key_id: public_key}` mapping remains accepted for
  backward compatibility (see `shield/immunity/keyring.py`).
- The trust domain is carried by the key-id namespace: a key id starting with
  `mesh-global-` is the global root, every other id is tenant. This is the
  explicit domain marker in a signed bundle's signature block, bound to the
  signature because verification resolves that id to a public key and checks the
  signature against it. A global keyring contains only global ids and a tenant
  keyring only tenant ids; mixing them is rejected as a configuration error.
  Global keys declare a validity window of at most one year, with rotation overlap
  expressed as a second `next` entry rather than a longer window. The global root is fail-closed:
  with no global keyring configured, global bundle verification refuses and never
  consults tenant keys.
- The keyring is Shield-internal vocabulary. It mints no new `xb:` term; the
  ontology projection in §5.1 is unchanged.
- Phase 0 defines shapes only; actual signing and verification land in Phases 2-3.

## 10. Failure posture

- Local enforcement: fail-open with respect to the mesh. A mesh outage never stops
  sensors, policy, or containment.
- Bundle consumption: fail-closed. An invalid, expired, or downgraded bundle is
  rejected and the last verified bundle (or none) stays active.
- Contribution: best-effort with a bounded spool; drops are counted, never silent.
- Descriptor compilation: failure yields no antibody, never a partial/raw payload.
- Mesh intake: reject malformed or content-bearing payloads; never coerce.

## 11. Retention

- Antibodies: 90 days rolling; antibodies promoted into a live bundle persist as long
  as that bundle's provenance requires.
- Bundles: 1 year after supersession, to support rollback and incident review.
- Audit records: 1 year.
- Tenant-configurable, with no raw content ever stored.

## 12. Observability

Counters: contributed, rejected (schema/signature/replay/rate), deduped, corroborated,
promoted, bundle served, bundle rejected, bundle rolled back. Gauges: pending review
queue, spool depth, last bundle version per endpoint. No descriptor values in metrics
labels.

## 13. Security review checklist

- [ ] Threat model covers poisoning, leakage, replay, tenant escape, bundle forgery.
- [ ] Mesh signing key is a distinct trust domain.
- [ ] Antibody payloads contain no raw content (test-enforced).
- [ ] Replay protection and rate limits on intake.
- [ ] Tenant scoping on every query and bundle.
- [ ] Fail-closed bundle verification; fail-open local enforcement.
- [ ] Consent explicit, default off, retractable.
- [ ] No credentials or customer data in logs, tests, or docs.
- [ ] Maintainer review for identity/crypto/protocol changes.

## 14. Open risks

1. Corroboration across a single tenant is weaker than cross-tenant quorum; a
   compromised tenant fleet can still shape its own bundles. Operator approval is the
   v1 backstop.
2. Class-only descriptors reduce but do not eliminate fingerprinting.
3. Zero-shot SLM descriptor quality is unmeasured until Phase 1 fixtures run.
4. The mesh signer is a high-value key; its operational custody is not yet specified.
5. Exact-match rules may be too narrow to catch variants. Behavior clustering
   (`exact`/`fuzzy`/`adaptive`) mitigates this, but a widened cluster is only
   promotable with operator approval, and an adaptive threshold is bounded by an
   operator-set floor precisely because a pool can be shaped.
6. DP uses basic sequential composition: the budget bounds total epsilon, not the
   tighter accounting that advanced composition or RDP would give. A suppression
   marker itself reveals that a count is below k-min or the budget is spent -- a
   bounded, documented leak. Noised values are not exact: consumers must not use
   them for promotion or capacity decisions.
7. Automatic promotion's precision is estimated from reporter-declared antibody
   labels. There is no verified outcome signal in the store, so a colluding or
   systematically mistaken reporter set can look precise. The defaults (off,
   shadow first, minimum volume, 95% precision, 5% FP) and the rollback path bound
   the blast radius; they do not replace ground-truth feedback.

## 15. Platform coverage

The mesh splits into a portable runtime and platform-bound observation. Everything
below the sensor boundary is plain Python with no POSIX-only call, and CI runs the
fast mesh/immunity unit tests on all three GitHub runners (`.github/workflows/ci.yml`,
`mesh-cross-platform`).

| Layer | Modules | Linux | macOS | Windows |
|---|---|---|---|---|
| Control plane | `shield/backend/mesh.py`, `mesh_store.py` (SQLite default, PostgreSQL) | yes | yes | yes |
| Client + outbox | `shield/immunity/client.py` | yes | yes | yes |
| Bundle cache | `shield/immunity/bundle.py` (`BundleCache`) | yes | yes | yes |
| Descriptor compiler | `shield/immunity/descriptor.py` | yes | yes | yes |
| Policy overlay | `shield/immunity/policy.py`, `opa.py` (OPA is external) | yes | yes | yes |
| MCP / agent runtime hooks | `shield/mcp_proxy.py`, `shield/agent_core/` | yes | yes | yes |
| Sensors (eBPF, BTF, `/proc`, netlink) | `shield/sensors/` | yes | no | no |
| EDR response (process kill, signals) | `shield/edr/` | yes | no | no |

The filesystem contract is the only platform difference in the portable half, and
`shield/immunity/fsutil.py` is the single place it is handled:

- **Atomicity.** Writes go to a `mkstemp` file in the target's own directory, are
  `fsync`ed, then `os.replace`d. That is atomic on POSIX and on Windows within one
  volume (`MoveFileEx` with `MOVEFILE_REPLACE_EXISTING`). Windows can raise a sharing
  violation while a reader holds the target open, so the replace is retried briefly;
  POSIX keeps the single attempt.
- **Permissions.** POSIX files are 0600 in a 0700 directory. Windows has no mode
  bits, so `os.chmod` is skipped and the inherited ACL applies; a filesystem that
  rejects chmod (some SMB/FAT mounts) is treated the same way. Hardening is
  best-effort and never fails a bundle install or outbox append. Linux behavior is
  unchanged.
- **Paths.** `pathlib.Path` everywhere; tenant ids are rejected if they contain
  either separator, so the cache layout cannot escape its root on any platform.
  `os.replace` swaps the directory entry, so a symlinked cache file is replaced, not
  written through.

What still needs Linux: real sensor capture (eBPF/BTF/`/proc`/netlink), kernel-level
containment and EDR response, and root-requiring integration tests. On macOS and
Windows the mesh can be served, fetched, cached, verified and matched, but the
events it matches come from the MCP/agent runtime rather than those sensors.
