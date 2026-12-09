# Xibalba Shield Implementation Plan & Roadmap

## Overview

This document serves as the single authoritative implementation plan and roadmap for Xibalba Shield (`xibalba-shield`), unifying historical readiness roadmaps and tracking completed phases through to upcoming milestones.

---

## Completed Milestones

### Phase 1: Core Topological Gate & Action Broker [MERGED]
- [x] Canonical hash-bound `ResponseIntent` pipeline with SHA-256 intent verification.
- [x] Vendor-neutral `EndpointProvider` abstraction (CrowdStrike Falcon, SentinelOne, Defender, and standalone OS).
- [x] Deterministic policy evaluation (`allow`, `escalate`, `deny`) via Open Policy Agent (OPA) Rego engines.
- [x] Cryptographic action ledger with signed receipts spooled to `integrity_exporter`.

### Phase 2: Hybrid Split-Plane A2A Architecture [MERGED - PRs #129–#134]
- [x] **Cryptographic Envelopes (PR #129)**: Signed `integrity.a2a/v1` envelopes supporting Ed25519 and post-quantum `hybrid-ed25519-ml-dsa-65`, with durable nonce replay store and `/.well-known/agent.json`.
- [x] **Cloud/Edge Transports (PR #130)**: Device-dials-out Cloud A2A Gateway long-poll inbox and Edge A2A outbox/client wired to `ActionBroker`.
- [x] **Local Loopback API (PR #131)**: Small Local Console loopback API (`shield/local_api.py`) and dual-transport device-app bridge.
- [x] **Native Storage & MCP Proxy (PR #132)**: Native Supabase Postgres A2A Gateway (`shield/backend/a2a_postgres.py`) and stdio MCP security proxy (`shield/mcp_proxy.py`).
- [x] **Unified UI Surfaces (PR #133)**: Tauri Desktop and Local Loopback web UI with Device Protection, Quarantine controls, and Malicious Tasks log.
- [x] **CLI Cockpit & E2E Verification (PR #134)**: `shield cockpit` and `shield mcp-proxy` CLI commands with 5-layer PQ-hybrid E2E test suite.

### Phase 3: Host Telemetry & Device Protection Platform [MERGED - PRs #135–#138]
- [x] **Traffic & Flow Blocking (PR #135)**: Per-agent network monitoring and 1-click nftables flow containment.
- [x] **Device Posture & Egress Profiles (PR #136)**: Shadow AI detection, protected path enforcement, Sentry secret-leak vault, and native OS notifications.
- [x] **Kernel Socket Monitoring (PR #137)**: Live `/proc/net/tcp` socket monitor and interactive SVG telemetry graphs.
- [x] **CPU/RAM Telemetry (PR #138)**: Zero-mock system resource metrics across Rust device-core and Python local API.
- [x] **Auth0 Unification (PR #141)**: Enterprise SSO configured on `dev-xibalba-solutions` tenant with multi-audience JWT verification.

---

## Active & Upcoming Roadmap

### Phase 4: Tier 3 Rule Promotion & Institutional Policies [IN PROGRESS]
- [ ] Automated promotion of validated agent containment policies to on-chain `PolicyRegistry.sol` via `integrity-core`.
- [ ] Enhanced BAA compliance verification packets for healthcare institutions (HIPAA §164.308 / §164.312).

### Phase 5: eBPF Kernel Probe Integration [PLANNED]
- [ ] Native eBPF programs for zero-overhead socket interception and process execution blocking in Linux environments.
- [ ] Windows Filtering Platform (WFP) driver integration for parity on Windows host deployments.
