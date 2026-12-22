---
title: Device App & Local Cockpit
created: 2026-12-13
updated: 2026-12-22
type: concept
tags: [infrastructure, containment]
confidence: high
source_files:
  - device-app/device-core/src/lib.rs
  - device-app/src-tauri/src/main.rs
  - device-app/src/bridge.js
  - device-app/src/SettingsModal.jsx
  - shield/local_api.py
---

# Device App & Local Cockpit

> **Architecture correction (2026-12-13):** earlier versions presented one operator
> machine's snapshot (hostname, addresses, decision counts, "<1ms" and confinement
> claims) as product facts. Several of those strings are hard-coded fallbacks in the
> code, not measurements. This page separates what is measured from what is displayed.

## Table of contents

- [Two transports, one UI](#two-transports-one-ui)
- [Operator settings](#operator-settings)
- [What is real](#what-is-real)
- [What is displayed, not enforced (via shield cockpit wiring)](#what-is-displayed-not-enforced-via-shield-cockpit-wiring)

## Two transports, one UI

- **Tauri shell** (`device-app/src-tauri`): tray app, hide-on-close, exactly two IPC
  commands — `device_overview` and `resume_process`. Resume spawns `shield resume` as
  argv; the shell never signals processes itself. The shell's own header notes it was
  not compiled/tested in the sandbox where it was written.
- **Loopback cockpit** (`shield/local_api.py`, `shield cockpit`, 127.0.0.1:8788): the
  rich UI. Per-boot bearer token; most `/local/*` routes require it, but `GET /` embeds
  the token in served HTML and probe/agent-card routes are unauthenticated. The React
  app's richer bridge methods (kill switches, HITL, quarantine, air-gap, audit export,
  cloud enroll/sync) exist only on this transport — under Tauri they are undefined.

## Operator settings

The cockpit topbar has a **Settings** gear (`device-app/src/SettingsModal.jsx`) that
consolidates the loopback bridge's configuration calls in one dialog:

- **Protection**: enforcement mode `enforce` / `observe` / `quarantine`. Quarantine
  requires a second confirming click.
- **Network & containment**: air-gap toggle, Tier 3 autonomous-release kill switch,
  remote A2A command kill switch.
- **Cloud uplink**: tenant and gateway display, tenant enrollment (opens the enroll
  dialog), gateway sync, and signed audit export.
- **Endpoint**: device ID, endpoint DID with copy, transport, loopback port, source.

Every control is wired to a real bridge method (`setProtectionMode`, `setAirGapped`,
`setKillSwitch`, `enrollCloudTenant`, `syncCloudGateway`, `exportAuditBundle`), but read
the next section before treating their effect as enforcement: on the loopback cockpit
these are in-memory state flags, and enroll/sync do not contact the cloud.

## What is real

- `device-core` (Rust): bounded decision-log tail reading, frozen-process derivation
  from containment outcomes, `/proc/<pid>/stat` state checks, validated resume-command
  construction, `/proc` network/resource/port telemetry.
- Local API: real `/proc` process state, listening sockets, host posture sampling,
  agent-process scanning, signed audit bundle export.

## What is displayed, not enforced (via `shield cockpit` wiring)

In-memory cockpit state with no action broker wired in means: frozen-process resume
returns `no_action_broker`; kill-switch toggles are no-ops; network block only records
a destination set; quarantine / egress profile / air-gap / protection mode are state
flags. Some posture fields and agent roster entries are hard-coded, and cloud sync /
enroll responses are fabricated locally without contacting the cloud. Device-core also
has hard-coded fallback identity/network values and unconditional posture strings when
real data is missing, and on macOS a merely-alive process can be reported as stopped.

Treat the cockpit as a local observability surface under development, not as proof of
enforcement. Enforcement lives in the [gate daemon](guardrail-hooks.md) and
[Action Broker](action-broker.md) paths.

Related: [Local Cockpit & MCP Proxy](local-cockpit-mcp-proxy.md),
[UI Authentication & Pairing](ui-auth-and-pairing.md).
