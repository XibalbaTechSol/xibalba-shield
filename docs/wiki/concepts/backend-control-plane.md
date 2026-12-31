---
title: Backend Control Plane
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure, compliance]
confidence: high
source_files:
  - shield/backend/api.py
  - shield/backend/store.py
  - shield/backend/mesh.py
  - shield/backend/mesh_store.py
  - shield/backend/global_sharing.py
  - shield/backend/supabase_persistence.py
  - render.yaml
  - Caddyfile
---

# Backend Control Plane

The hosted/operator half of Shield: a stdlib-only Python HTTP server
(`shield/backend/api.py`, `shield-backend` entrypoint) with per-route authorization
(no default-deny middleware — every route opts in), serving the operator console
(`ui/` build, or a built-in fallback console) and the device/cloud APIs.

## Table of contents

- [Topology](#topology)
- [Route families](#route-families)
- [Honest limitations](#honest-limitations)

## Topology

- **Ports differ by deployment**: backend default 8765; systemd unit 8435 loopback;
  Caddy TLS-internal :8444 proxying `/api/*` to 8765; Render uses `$PORT` on 0.0.0.0;
  pairing loopback 8436; local cockpit 8788; OPA sidecar 8181. Check the deployment
  you are actually running before trusting any single number.
- **SQLite is the system of record** (one WAL file, ~35 tables: tenants/accounts/
  sessions, devices/bindings/pairing, policies/history, decisions/metrics/outcomes,
  settings/network change requests, transaction and response ledgers, usage, billing,
  remediation, Sentry store). The Shield Mesh store adds its own tables (antibodies,
  reporters, bundles, promotions, privacy budget) and can move alone to PostgreSQL via
  `SHIELD_MESH_POSTGRES_URL` — deliberately not `DATABASE_URL` — without moving the
  rest of the backend. See [Immunity Mesh](immunity-mesh.md).
- **Render pilot durability**: whole-SQLite snapshot to Supabase Postgres every 30s and
  on SIGTERM, with instance-owner compare-and-swap; without `DATABASE_URL`, state is
  ephemeral. Single-instance by design — replay guards, rate limits, and A2A long-poll
  state are in-process. **Live since 2026-12-31** on the new Render workspace
  (`xibalba-shield-i9o1.onrender.com`): `DATABASE_URL` is set, the first boot restored
  the existing `shield.system_state` snapshot (2026-12-08: 7 tenants, 6 accounts,
  151 sessions, 5 devices, 2,820 decisions), and a manual restart verified
  cross-session restore (the new instance re-claimed ownership and re-checkpointed
  the identical snapshot). Render free has no persistent disks, so this bridge is
  what makes backend state survive spin-down/restart/redeploy.
- **Dockerfile is the endpoint agent** (`shield run`), not the backend, and needs a
  sibling `integrity-core` checkout in the build context.

## Route families

Public (health, install scripts, agent card, auth entry), operator (dashboard, devices,
agents, settings, OPA studio, response ledger/approvals, commissioning, detection
quality, billing, mesh status/queue/promote/retract), device-credential
(policy/settings/entitlement fetch, usage and telemetry ingest, mesh antibody
contribution and bundle fetch, remediation claim/complete, A2A inbox), and
signature-authenticated (Stripe webhook, signed policy push). Auth paths are documented in
[UI Authentication & Pairing](ui-auth-and-pairing.md); money paths in
[Billing, Metering & Entitlement](billing-and-metering.md).

## Honest limitations

Some console data is mock-seeded or fabricated when empty (agent roster fallback,
hybrid fleet seeding, several `INITIAL_*` UI views), the OPA evaluate endpoint is a
stub, and demo seeding exists behind a global-admin token. The backend is a pilot
control plane, not yet a hardened multi-tenant SaaS. Local enforcement never depends
on it: the [gate daemon](guardrail-hooks.md) and sensor loop run on-device.

Related: [A2A Security Mesh](agent0-architecture.md), [Device App](device-app.md),
[CLI & Deployment](cli-and-deployment.md).
