---
title: Procfs Network Sensor
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [sensors]
confidence: high
source_files:
  - shield/sensors/network.py
  - shield/agent_core/network_blocker.py
  - shield/local_api.py
---

# Procfs Network Sensor

> **Architecture correction (2026-12-13):** this sensor was previously described as
> zero-mock, router-integrated, with iptables rules and SIGKILL escalation. None of
> that matches the code.

## Table of contents

- [What it is](#what-it-is)
- [Limitations, verified in code](#limitations-verified-in-code)
- [Direct containment helper](#direct-containment-helper)

## What it is

`ProcNetTcpSensor` (alias `RealLinuxNetworkSensor`, `shield/sensors/network.py`) parses
`/proc/net/tcp{,6}`, decodes hex addresses, resolves socket inodes to PIDs via
`/proc/<pid>/fd`, and assigns severity by suspicious destination port. Direction is
heuristic.

## Limitations, verified in code

- It is **not** a `shield run` sensor choice and is not routed through `EventRouter`
  by CLI wiring. In-tree uses are listening-port snapshots in the local cockpit and
  library embedding.
- `poll()` re-emits the same sockets every interval with no deduplication.
- If `/proc/net/tcp` is absent it silently falls back to a mock sensor; if no flows are
  found it fabricates a loopback flow. It is therefore not zero-mock.
- No OPA/network-policy correlation, domain correlation, or unregistered-socket logic
  exists in the sensor.

## Direct containment helper

`execute_containment_action()` can append an nftables rule (destination IP/protocol/port
only, into a pre-created `inet xibalba_shield output` chain; no source match, dedupe,
expiry, or removal) or send SIGTERM. It does not escalate to SIGKILL, writes no
containment hash, and bypasses the [Action Broker](action-broker.md) protected-process
guard and readiness gates. Prefer the broker path; this helper is legacy surface.

The production sensor path is eBPF — see [Sensor Model](sensor-model.md) and
[Enforcement Pipeline](../architecture/enforcement-pipeline.md).
