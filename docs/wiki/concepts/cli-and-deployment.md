---
title: CLI & Deployment
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure]
confidence: high
source_files:
  - shield/cli.py
  - pyproject.toml
  - packaging/systemd/xibalba-shield-backend.service
  - render.yaml
  - Dockerfile
---

# CLI & Deployment

## Table of contents

- [Entrypoints](#entrypoints)
- [Deployment shapes](#deployment-shapes)

## Entrypoints

`shield` (endpoint agent + gate), `shield-backend` (control plane),
`shield-cortex-outbox` (memory delivery). The `shield` CLI has 25 subcommands —
`status, inventory, remediation, events, codex-analyze, validate, fetch-policy,
preflight, resume, verify-log, siem-export, policy-history, policy-rollback,
sign-policy, sign-pack, run, local-run, pair, install, cockpit, mcp-proxy,
gate-daemon, usage-report, entitlement-fetch, mesh` (`mesh` has seven
subcommands: status/list/rollback/verify/fetch/keyring/contribute) — despite a stale
module docstring claiming four. Global `--log-path` (default `~/.xibalba-shield/decisions.jsonl`) must
precede the subcommand.

Key defaults: `shield run` requires `--sensor`, enforces by default, expects OPA at
127.0.0.1:8181, exporter and containment on unless disabled (only process freeze is
effective without readiness proofs), SLM/Tier-3 off. `shield gate-daemon` enforces by
default over a Unix socket, receipts opt-in. `shield local-run` is a one-event demo
with an ephemeral-signed built-in pack, exporter and containment disabled.

## Deployment shapes

- **Render pilot**: single free-tier web service; build clones integrity-core at a
  pinned SHA and builds `ui/`; SQLite snapshot durability to Supabase (see
  [Backend Control Plane](backend-control-plane.md)).
- **systemd**: endpoint agent (dedicated user, ambient caps, root eBPF helper split),
  backend on 8435 loopback, cortex-outbox, hermes-analyst, codex worker, red-team
  timers. Several units hard-code the operator's username/paths.
- **launchd**: macOS plist + run script; sensor defaults to `dev`.
- **Dockerfile**: endpoint agent image, requires sibling integrity-core checkout.
- **Caddy**: TLS-internal :8444 fronting backend + Cortex API + SPA.

`scripts/` holds ~68 install/provisioning, policy-gate, red-team/burn-in, root
verification, and release scripts — operationally powerful, operator-machine-shaped,
and not a supported installer surface yet.

Related: [Enforcement Pipeline](../architecture/enforcement-pipeline.md),
[Guardrail Hooks](guardrail-hooks.md).
