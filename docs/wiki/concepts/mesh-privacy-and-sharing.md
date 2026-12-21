---
title: Mesh Privacy and Sharing
acronyms: [DP, DID]
created: 2026-12-21
updated: 2026-12-21
type: concept
tags: [compliance, infrastructure]
confidence: high
source_files:
  - shield/immunity/privacy.py
  - shield/immunity/consent.py
  - shield/immunity/keyring.py
  - shield/immunity/bundle.py
  - shield/backend/global_sharing.py
  - shield/backend/mesh.py
  - docs/design/immunity-mesh.md
  - docs/design/cross-tenant-privacy-review.md
---

## Table of contents

- [Overview](#overview)
- [Differential privacy for published counts](#differential-privacy-for-published-counts)
- [Consent scopes](#consent-scopes)
- [Cross-tenant sharing](#cross-tenant-sharing)
- [Trust domains and keyrings](#trust-domains-and-keyrings)
- [Related pages](#related-pages)

## Overview

The mesh shares behavior classes, never raw telemetry. Descriptors and antibodies
never carry raw command lines, paths, file hashes, IPs, domains, prompts, model
output, usernames or environment variables (test-enforced). What is shared instead:
behavior class, capability set, target class, abstract lineage shape, flow class,
agent/tool/model class, taint source/sink class, and a confidence.

Residual risk remains: a sufficiently unique combination of classes can fingerprint a
niche workflow. k-minimums, class-only vocabulary and differential privacy reduce it;
they do not eliminate it.

## Differential privacy for published counts

Every count the mesh publishes outside the control plane -- `BundleProvenance.reporter_count`
and the operator status/queue summaries -- passes through `shield/immunity/privacy.py`:

- `laplace_noise(*, epsilon, rng, sensitivity=1.0)` gives pure epsilon-DP for integer
  counts: `round(count + Lap(1/epsilon))`.
- `PrivacyAccountant` charges a per-tenant, per-window budget (`mesh_privacy_budget`
  in the [Mesh Store](../entities/mesh-store.md), one atomic upsert). Repeated
  publication composes by adding epsilon. Defaults: `epsilon = 0.5` per query,
  budget `1.0` per 3600 s (`SHIELD_MESH_DP_EPSILON`, `SHIELD_MESH_DP_BUDGET`,
  `SHIELD_MESH_DP_WINDOW_SECONDS`).
- Suppression is fail-closed: the marker is `null` -- a count below k-min (5), an
  exhausted budget, or a noised value below k-min is published as suppressed, never
  raw. A suppression marker reveals only that the count was small or the budget was
  spent.
- Metadata: provenance records `privacy_mechanism` (`laplace`/`suppressed`),
  `privacy_epsilon` and `suppressed`; status metadata records mechanism, epsilon per
  query, budget, spend and window.
- **The gate is never noised:** corroboration and promotion read the true independent
  reporter count and weighted evidence. A noised value can neither grant nor block
  quorum.

Accounting is basic sequential composition, not RDP or advanced composition.

## Consent scopes

`shield/immunity/consent.py` defines the antibody scopes:

- `local_only` -- default; nothing leaves the endpoint.
- `tenant_shared` -- the only non-local scope the v1 server accepts.
- `global_anonymized` -- reserved vocabulary; still rejected at antibody intake.

Cross-tenant aggregation therefore runs on **tenant-level consent** (a tenant admin
opting in), not on a `global_anonymized` antibody scope. The reasoning is recorded
in `docs/design/cross-tenant-privacy-review.md`.

## Cross-tenant sharing

`shield/backend/global_sharing.py` is implemented but **off by default**:
`SHIELD_MESH_GLOBAL_SHARING` must be enabled and tenants allowlisted in
`SHIELD_MESH_GLOBAL_TENANTS`, after a tenant admin opts in
(`MeshControlPlane.set_global_sharing(tenant_id=..., enabled=..., approved_by=...)`).
Stored consent is re-checked when an aggregate is compiled, so withdrawal takes
effect immediately.

| Gate | Constant / function | Value |
|---|---|---|
| Minimum distinct tenants | `GLOBAL_MIN_TENANTS` | 3 |
| Minimum distinct reporters | `GLOBAL_MIN_REPORTERS` | 10 |
| Minimum subjects | `MIN_K_ANONYMITY` | 5 |
| Epsilon per tenant | `GLOBAL_EPSILON_PER_TENANT` | 0.5 |
| Epsilon budget | `GLOBAL_EPSILON_BUDGET` | 1.0 |
| Budget window | `GLOBAL_WINDOW_SECONDS` | 3600 s |
| Bundle TTL | `GLOBAL_TTL_DAYS` | 90 days |

- **Poisoning:** one or two tenants can never reach a global rule; reporters are
  counted once.
- **DP:** published counts are noised and charged to every contributing tenant; any
  tenant without budget suppresses the aggregate.
- **Tenant stripping:** `assert_tenant_stripped()` plus a re-identification test. A
  global rule keeps class-only match criteria, a synthetic antibody id and a
  behavior-derived rule id -- no tenant id, salt, DID or reporter id.
- **Conservative merge:** capabilities and targets are the union of contributors
  (never broader than any one), while action, severity and confidence are the
  minimum. Contradictory scalar criteria are not shared at all.
- **Expiry and retraction:** a global bundle is a full snapshot with a 90-day TTL; a
  withdrawal compiles a superseding version, and an empty bundle is the tombstone.
- **Visibility:** aggregate-only -- a tenant sees its participation count and epsilon
  spend, never which peer received what.

Enabling it in practice is an operator action: global key custody plus a per-tenant
legal basis (allowlist and BAA or data-sharing addendum).

## Trust domains and keyrings

Mesh signing is separate from policy signing (`shield/config/signing.py`) and release
signing (`shield/release/`). Within the mesh:

- Tenant signer: `SHIELD_MESH_KEYRING`, key ids `mesh-root-*`.
- Global signer: `SHIELD_MESH_GLOBAL_KEYRING`, key ids `mesh-global-*`.

`MeshKeyring` (`shield/immunity/keyring.py`) supports key states (`active`, `next`,
`retired`) and rotation with an overlap. Historical verification uses the bundle's
signed `created_at`, while acceptance also requires the key to be live now. A global
bundle is refused under the tenant keyring and vice versa; an unconfigured global
keyring refuses rather than falling back to tenant keys.

## Related pages

- [Immunity Mesh](immunity-mesh.md) -- the mesh mechanism itself.
- [Mesh Store](../entities/mesh-store.md) -- where the budget ledger and consent live.
- [Backend Control Plane](backend-control-plane.md) -- the backend serving these gates.
- [Integrity Exporter](integrity-exporter.md) -- the separate evidence-export path.
