---
title: Enforcement Pipeline
acronyms: [OPA, DID, BCC]
created: 2026-08-12
updated: 2026-12-13
type: architecture
tags: [enforcement, containment]
confidence: high
source_files:
  - shield/agent_core/router.py
  - shield/policy_engine/engine.py
  - shield/agent_core/action_broker.py
  - shield/integrity_exporter/exporter.py
  - shield/agent_core/eventlog.py
---

## Table of contents

- [Overview](#overview)
- [Step by step](#step-by-step)
- [Related pages](#related-pages)

## Overview

This is the single place that ties [Event Router](../concepts/event-router.md),
[Policy Engine](../concepts/policy-engine.md), [Action Broker](../concepts/action-broker.md), and
[Integrity Exporter](../concepts/integrity-exporter.md) together end to end — one normalized
event, in, to one logged, exported `PolicyDecision`, out. Tier 1 evaluates a signed
policy pack installed into a local OPA at engine construction (see
[Policy Engine](../concepts/policy-engine.md) for pack resolution). The gate-daemon
tool-call path is separate and bypasses this pipeline entirely — see
[Guardrail Hooks](../concepts/guardrail-hooks.md).

```mermaid
flowchart TD
    Sensor["Sensor<br/>(dev / Linux eBPF / privileged helper;<br/>Windows partial, macOS stub)"] --> Router["EventRouter.handle()"]
    Router --> Tier1["Tier 1: Policy Engine<br/>(delegates to local OPA sidecar)"]
    Tier1 --> Mesh["Mesh overlay (optional)<br/>herd rule: escalate/observe only,<br/>never allow or weaken deny"]
    Mesh -->|"action = escalate<br/>AND slm_backend configured"| Tier2["Tier 2: SLM backend<br/>(off by default)"]
    Tier2 --> Decision["PolicyDecision"]
    Mesh -->|"action != escalate<br/>OR no slm_backend"| Decision

    Decision -->|"action = contain"| Broker["Action Broker<br/>process freeze by default;<br/>kill/cgroup/network readiness-gated"]
    Decision -->|"AgentEvent only"| Hooks["Guardrail hooks<br/>(only if an agent runtime supplied them —<br/>empty for shield run)"]

    Broker --> Export
    Hooks --> Export

    subgraph Export["Two independent, best-effort export paths"]
        direction LR
        OTel["OTel span<br/>(always attempted)"]
        Exporter["Integrity Exporter<br/>(if configured):<br/>DID + signed BCC commitment<br/>+ raw telemetry"]
    end

    Export --> Log["Event Log<br/>local JSONL, optional HMAC hash-chain"]
```

## Step by step

1. **Sensor.** A `Sensor` implementation ([Sensor Model](../concepts/sensor-model.md)) yields a
   `NormalizedEvent` — synthetic from `DevModeSensor`, or a real Linux eBPF observation for
   process-exec/file-write/TCP-connect (loader docstring: live-verified on kernel
   7.0.0-30-generic; not a broad distro matrix), or via the privileged-helper socket.
2. **`EventRouter.handle()`.** Coordinates everything below; owns no policy logic itself.
3. **Tier 1 — Policy Engine.** Always runs first. Delegates the actual match to a local OPA
   sidecar; no-match behavior comes from the pack manifest per event class. No pack or
   OPA failure fails closed to `deny` (severity is the event's own, not forced high).
   A deterministic local risk gate can then harden allow/log_only to escalate/contain.
4. **Mesh overlay (optional).** Accepted Immunity Bundle rules match the event and can raise
   the decision to `escalate`/`log_only`; they never allow or weaken a deny/contain. See
   [Immunity Mesh](../concepts/immunity-mesh.md).
5. **Tier 2 — SLM backend (optional).** Only re-evaluates events whose post-overlay decision is
   `escalate`, and only if a backend was selected (`--slm-backend simulated|local|descriptor`;
   `none` is the default). See [SLM Cascade Tiers](../concepts/slm-cascade-tiers.md).
6. **Decision normalization.** Any unresolved `escalate` is rewritten to `contain`;
   observe mode rewrites deny/contain to `log_only` (would-action kept in evidence).
   A plain `deny` has no OS effect.
7. **Action Broker, if `contain`.** Freezes the event PID if present (agent events have
   none and record a failed outcome). Only process freeze is effective by default;
   kill/cgroup/network responders require explicit enablement plus readiness proofs.
   Containment is before export/logging, but OPA (and optional Tier-2) already ran.
8. **Tier-3 / Jev (optional).** Tier-3 adjudication dispatches asynchronously
   post-containment (shadow by default) and its evidence may carry content-free mesh context;
   Jev shadow analysis never mutates the decision.
9. **Guardrail hooks, `AgentEvent` only, if supplied.** Empty by default for `shield run` — see
   [Guardrail Hooks](../concepts/guardrail-hooks.md) for why that's intentional.
10. **Export — two independent, best-effort paths**, merged into one `ExportStatus`: an OTel span
   that always fires, and — when configured — the Integrity Exporter's real signed BCC
   commitment and raw telemetry submission.
11. **Event Log and sinks.** The decision is appended to local JSONL (optional HMAC
   chain), then decision sink, Cortex memory, and Hermes publisher run best-effort.

## Related pages

- [Event Router](../concepts/event-router.md) — the exact code and ordering behind this diagram
- [Policy Engine](../concepts/policy-engine.md) — Tier 1 in detail, and its OPA-delegation caveat
- [Action Broker](../concepts/action-broker.md) — the containment step
- [Integrity Exporter](../concepts/integrity-exporter.md) — the signed-commitment export path
- [Compliance Evidence Trail](../queries/compliance-evidence-trail.md) — what the output of this
  pipeline is and isn't sufficient for as an audit artifact
