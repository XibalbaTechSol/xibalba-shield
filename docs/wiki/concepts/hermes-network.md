---
title: Hermes Analyst & Network Control Plane
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure, enforcement]
confidence: high
source_files:
  - shield/hermes_contract.py
  - shield/hermes_transport.py
  - shield/hermes_analyst.py
  - shield/network_policy_engine.py
  - shield/network_adapters.py
  - shield/transaction_gateway.py
---

# Hermes Analyst & Network Control Plane

## Table of contents

- [Hermes (advisory only, never command)](#hermes-advisory-only-never-command)
- [Network control plane (policy without an actuator)](#network-control-plane-policy-without-an-actuator)
- [Transaction gateway](#transaction-gateway)
- [Vulnerability advisories (not inference advisories)](#vulnerability-advisories-not-inference-advisories)

## Hermes (advisory only, never command)

- `hermes_contract.py`: allowlisted, redacted event schema; secret/email/home-path
  shaped content is rejected.
- `hermes_transport.py`: bounded HMAC spool (64KB payload / 16MB spool). The transport
  cannot request enforcement.
- `hermes_analyst.py`: toolless model advisory over the spool. Preflight must pass or
  analysis is disabled; materiality/dedupe/budget defaults apply; shadow mode has no
  notify target by default. Telemetry never becomes command.
- `hermes_network_consumer.py`: analysis-only network telemetry consumer; forbidden
  control keys are rejected.
- `cortex_outbox_worker.py` (`shield-cortex-outbox`): durable delivery loop to
  Super-Cortex memory; exits if Cortex env is unset. This — not A2A — is the memory
  delivery path.

## Network control plane (policy without an actuator)

`network_policy_engine.py` (deterministic rules) → `network_policy.py` (authorization
gate, evaluates only) → `network_approval.py` (one-time intent-bound SQLite approvals)
→ `network_adapters.py` (injected-adapter boundary). There is **no** shell/SSH/router/
firewall/DNS/NAC execution in this repo: only an injected authenticated transport
adapter and a test-only disposable memory adapter. Dry-run is preview. Production
network enforcement requires an external adapter that does not exist here yet.

## Transaction gateway

`transaction_gateway.py` is a non-custodial allowlist policy (chain/contract/selector/
value/token/slippage) returning allow/deny/escalate with `execution="not_broadcast"`
always. `transaction_simulator.py` does read-only `eth_call`/`eth_estimateGas`
simulation. Nothing broadcasts transactions.

## Vulnerability advisories (not inference advisories)

`shield/advisories.py` verifies signed vulnerability advisories, rejects stale ones,
matches version ranges against inventory, and builds remediation plans — deterministic
and local. Do not confuse with [Advisory Inference](advisory-inference.md).

Related: [A2A Security Mesh](agent0-architecture.md), [Backend Control Plane](backend-control-plane.md).
