---
title: Immunity Mesh
acronyms: [SLM, OPA, EDR, DP]
created: 2026-12-21
updated: 2026-12-21
type: concept
tags: [enforcement, infrastructure, slm]
confidence: high
source_files:
  - shield/backend/mesh.py
  - shield/immunity/bundle.py
  - shield/immunity/client.py
  - shield/immunity/descriptor.py
  - shield/immunity/policy.py
  - shield/immunity/rego/mesh_overlay.rego
  - shield/agent_core/router.py
  - shield/agent_core/slm_backend.py
  - shield/schemas/antibody.py
  - docs/design/immunity-mesh.md
  - docs/runbooks/shield-mesh.md
---

## Table of contents

- [Overview](#overview)
- [Position in the cascade](#position-in-the-cascade)
- [Data flow](#data-flow)
- [Control-plane API](#control-plane-api)
- [Corroboration, clustering and promotion](#corroboration-clustering-and-promotion)
- [Automatic promotion](#automatic-promotion)
- [Platform coverage](#platform-coverage)
- [What is not built](#what-is-not-built)
- [Related pages](#related-pages)

## Overview

The Immunity Mesh ("Shield Mesh") is the network-effect layer around the
[SLM cascade](slm-cascade-tiers.md). An endpoint compiles a local detection into a
content-free, signed **Behavior Antibody**; the mesh control plane corroborates
antibodies from independent reporters and compiles a signed **Immunity Bundle** that
other endpoints consume as Tier 1 facts and Tier 2 exemplars.

The mesh is knowledge distribution, not a decision tier: local enforcement never
depends on it, and no mesh artifact can widen a base-policy allow. v1 is tenant-only
by default, covers the Linux sensor path and the MCP agent runtime, and uses the
current descriptor SLM with no training. The design is
`docs/design/immunity-mesh.md`; operator procedure is
`docs/runbooks/shield-mesh.md`. Privacy, consent and cross-tenant sharing are in
[Mesh Privacy and Sharing](mesh-privacy-and-sharing.md); storage is
[Mesh Store](../entities/mesh-store.md).

## Position in the cascade

The mesh is **not Tier 4**. Every mesh feature names the tier it informs.

| Layer | What the mesh may do |
|---|---|
| Tier 1 (OPA/Rego) | Accepted bundle facts are installed as OPA data under `data.shield.mesh.bundles.<bundle_id>` and matched by `shield.mesh.overlay`. A rule can add `escalate`/`log_only`, never `allow`. |
| Tier 2 (SLM) | Verified bundle rules render as capped, class-only herd hints in the descriptor prompt. The verdict stays advisory. |
| Tier 3 (cloud/A2A) | May annotate an escalation with herd context. Cannot bypass Tier 3 controls. |
| Router | `EventRouter.handle()` ordering is unchanged except for the overlay step after Tier 1; see [Event Router](event-router.md). |

## Data flow

1. A sensor or agent hook emits a `NormalizedEvent`; the local cascade decides and
   containment happens first.
2. The descriptor compiler produces a `BehaviorDescriptor` from the event and the
   decision trail.
3. The consent filter applies the tenant scope and drops the antibody when scope is
   `local_only`.
4. The antibody is signed with the device key and contributed best-effort through a
   durable outbox (`MeshOutbox`).
5. `MeshControlPlane.contribute()` verifies, dedupes and projects the antibody onto a
   **behavior hash** (behavior fields only -- no privacy salt, no SLM evidence), then
   increments corroboration per behavior cluster.
6. At quorum the bundle compiler emits and signs an `ImmunityBundle`.
7. Endpoints fetch, verify and hot-reload; `BundleCache` keeps `current` and
   `previous` for rollback, and the OPA overlay matches future events.

## Control-plane API

Implemented in `shield/backend/api.py` over `shield/backend/mesh.py` and
`mesh_store.py`.

| Method | Route | Credential | Purpose |
|---|---|---|---|
| POST | `/api/shield/mesh/antibodies` | device | Contribute one signed antibody |
| GET | `/api/shield/mesh/bundles/latest` | device | Fetch the tenant's latest signed bundle |
| GET | `/api/shield/mesh/status` | operator | Counts and privacy metadata |
| GET | `/api/shield/mesh/queue` | operator | Promotion candidates with eligibility |
| POST | `/api/shield/mesh/promote` | operator | Promote a cluster, compile the next bundle |
| POST | `/api/shield/mesh/retract` | operator | Retract a rule; a zero-rule tombstone is valid |

Intake order is signature -> rate limit -> nonce -> store, so an invalid antibody
never burns a nonce.

## Corroboration, clustering and promotion

`MeshControlPlane` defaults (`shield/backend/mesh.py`):

- `corroboration_min_reporters = 3` independent reporters and
  `corroboration_min_weight = 2.0` weighted evidence, with `decay_days = 30`.
- Clustering is a setting: `exact` (default) groups identical behavior projections;
  `fuzzy` and `adaptive` widen a cluster by bounded descriptor similarity. An
  adaptive threshold is bounded by an operator-set floor and ceiling, and reporters
  are deduplicated across variants so clustering cannot inflate quorum.
- Promotion from a widened cluster, and EDR-only promotion, require operator
  approval. v1 refuses to promote `contain`.
- Retraction publishes a superseding bundle; a zero-rule tombstone is valid.

## Automatic promotion

`AutoPromotionPolicy` is shadow-first and default off. `evaluate_auto_promotion()`
only ever promotes `observe`/`escalate` from an exact cluster with a current signer
key, measured precision and false-positive floors, minimum volume and a kill switch.
It never promotes `contain`, never a widened cluster, never advisory-only evidence,
and never an untrusted signer. Every decision is audited and rollback is per rule.
Its precision is estimated from reporter-declared labels, not verified outcomes.

## Platform coverage

The mesh splits into a portable runtime and platform-bound observation:

| Layer | Linux | macOS | Windows |
|---|---|---|---|
| Control plane, client/outbox, bundle cache, descriptor compiler, policy overlay, MCP hooks | yes | yes | yes |
| Sensors (eBPF, BTF, `/proc`, netlink) and EDR response | yes | no | no |

CI runs the fast mesh/immunity unit tests on all three GitHub runners
(`mesh-cross-platform` in `.github/workflows/ci.yml`). The filesystem contract is
handled in one place, `shield/immunity/fsutil.py`.

## What is not built

- Cross-tenant sharing enabled in practice (needs key custody and legal basis).
- macOS/Windows sensors and EDR response.
- A UI promotion queue (CLI/API only).
- Advanced DP accounting (RDP/advanced composition); accounting is basic
  sequential composition.
- Model training from mesh data.

## Related pages

- [SLM Cascade Tiers](slm-cascade-tiers.md) -- the T1/T2/T3 architecture the mesh informs.
- [Policy Engine](policy-engine.md) -- Tier 1 OPA evaluation where bundle facts land.
- [Event Router](event-router.md) -- handle ordering the mesh must not change.
- [Mesh Privacy and Sharing](mesh-privacy-and-sharing.md) -- DP, consent, cross-tenant gates, trust roots.
- [Mesh Store](../entities/mesh-store.md) -- tables and SQLite/PostgreSQL backends.
- [Backend Control Plane](backend-control-plane.md) -- the backend hosting the mesh API.
- [EDR Response Governance](edr-response-governance.md) -- EDR evidence that feeds the mesh.
