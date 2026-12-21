---
title: Mesh Store
created: 2026-12-21
updated: 2026-12-21
type: entity
tags: [infrastructure, compliance]
confidence: high
source_files:
  - shield/backend/mesh_store.py
  - shield/backend/store.py
  - shield/backend/mesh.py
  - shield/backend/global_sharing.py
---

## Table of contents

- [Overview](#overview)
- [Tables](#tables)
- [Backends](#backends)
- [Related pages](#related-pages)

## Overview

`MeshStore` (`shield/backend/mesh_store.py`) is the durable state of the
[Immunity Mesh](../concepts/immunity-mesh.md): contributed antibodies, reporter
reputation, replay protection, promotion records, compiled bundles, audit records,
cross-tenant consent and bundles, the differential-privacy budget ledger and
automatic-promotion metrics. `BackendStore` wires it into the backend as
`mesh` / `mesh_control` (`shield/backend/store.py`).

## Tables

| Table | Holds |
|---|---|
| `mesh_reporters` | reporter identity, weight and contribution state |
| `mesh_antibodies` | verified antibodies, deduped by descriptor hash |
| `mesh_replays` | nonce/timestamp replay guard |
| `mesh_promotions` | promoted clusters and their rule ids |
| `mesh_bundles` | compiled, signed bundle versions |
| `mesh_audit` | append-only operator and automatic-promotion actions |
| `mesh_global_consent` | per-tenant opt-in for cross-tenant sharing |
| `mesh_global_bundles` | cross-tenant bundles and tombstones |
| `mesh_privacy_budget` | per-tenant epsilon spend per window |
| `mesh_promotion_metrics` | measured precision / false-positive samples |

## Backends

- **SQLite** is the default, using the backend's normal state file.
- **PostgreSQL** is used when `SHIELD_MESH_POSTGRES_URL` is set. It is deliberately
  not `DATABASE_URL`: that variable points at the Supabase snapshot the backend
  restores/checkpoints its SQLite state from, and mesh tables must not land there.
- One SQL source with per-backend rendering (`MeshDialect`,
  `SqliteMeshDialect`/`PostgresMeshDialect`) keeps semantics identical. JSON documents
  and ISO timestamps stay `TEXT` on both backends. `init_schema()` creates every
  table/index and applies the same in-place migrations as SQLite.
- The shared contract suite runs against both; the PostgreSQL job in CI is
  path-filtered (`SHIELD_TEST_POSTGRES_DSN` enables it locally).

## Related pages

- [Immunity Mesh](../concepts/immunity-mesh.md) -- the mechanism that owns this state.
- [Mesh Privacy and Sharing](../concepts/mesh-privacy-and-sharing.md) -- the consent and budget tables.
- [Backend Control Plane](../concepts/backend-control-plane.md) -- the backend that hosts the store.
