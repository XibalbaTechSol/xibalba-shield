---
title: A2A Security Mesh (formerly Agent0)
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [enforcement, compliance]
confidence: high
source_files:
  - shield/a2a/envelope.py
  - shield/a2a/client.py
  - shield/a2a/schemas.py
  - shield/backend/a2a_gateway.py
  - shield/backend/a2a_postgres.py
---

# A2A Security Mesh (formerly Agent0)

> **Architecture correction (2026-12-13):** earlier versions of this page described an
> ERC-8004 token roster, mutual DID handshake presenting token IDs, and wallet-confinement
> fields. None of that exists in `shield/a2a/`. Token/passport data that remains in the
> codebase is backend console fixture/presentation data, not a registry Shield queries.
> This page now documents the A2A protocol that is actually implemented.

## Table of contents

- [What A2A is in code](#what-a2a-is-in-code)
- [What A2A is not](#what-a2a-is-not)

## What A2A is in code

A device-dials-out signed-envelope protocol between an enrolled device and the Shield
backend. The device needs no inbound listener (`inbound_required: False` in its agent card).

- **Envelopes** (`shield/a2a/envelope.py`): `integrity.a2a/v1`, canonicalization
  `xibalba.canonical-json.v2` (SDK JCS via `shield/canonical.py`), TTL default 300s / max
  3600s, 60s clock skew, fail-closed verification that never raises on untrusted input.
  Sender DID must match the signing keypair's `did:integrity:<fingerprint>`. Crypto agility
  via SDK suites: `ed25519` default, ML-DSA and hybrid suites supported, no downgrade.
- **Task types** (`shield/a2a/schemas.py`): seven typed, fail-closed-validated tasks —
  escalation, adjudication, HITL request/decision, command, policy sync, talk. Remote
  commands are limited to `contain | resume | set_mode`.
- **Edge client** (`shield/a2a/client.py`): durable SQLite outbox (10k cap), outbound HTTPS,
  long-poll `GET /api/a2a/inbox`, pinned cloud key, recipient/TTL/nonce-replay checks
  (`shield/a2a/replay.py`), receipt-before-actuation for commands. Cloud unreachable means
  the outbox retains messages; local enforcement is unaffected.
- **Agent card** (`shield/a2a/agent_card.py`): `/.well-known/agent.json`
  (`xibalba.a2a.agent-card.v1`) with suite negotiation.
- **Cloud gateway** (`shield/backend/a2a_gateway.py`): `POST /api/a2a/messages`,
  `GET /api/a2a/inbox` (long-poll), `POST /api/a2a/ack`, operator `POST /api/a2a/dispatch`
  (503 without a configured signing key). Per-device and per-fleet command rate caps.
  Storage is native Postgres when `SHIELD_A2A_POSTGRES_URL` is set, otherwise in-memory
  SQLite — queue and replay state are lost on restart in that configuration.

## What A2A is not

- No on-chain registry lookup, token roster, or wallet confinement in the protocol.
- No Super-Cortex ingestion in the A2A client; memory delivery is the separate Cortex
  outbox / Hermes path (see [Hermes & Network Control Plane](hermes-network.md)).
- Console "agent passport" views are presentation data, not protocol state.

Related: [Backend Control Plane](backend-control-plane.md),
[Guardrail Hooks](guardrail-hooks.md), [Ecosystem Role](../architecture/ecosystem-role.md).
