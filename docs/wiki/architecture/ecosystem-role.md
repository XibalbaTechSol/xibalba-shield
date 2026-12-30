---
title: Ecosystem Role & Four-Repository Topology
acronyms: [AIS, BCC, DID, EDR, MCP]
created: 2026-08-12
updated: 2026-12-13
type: architecture
tags: [infrastructure, topology]
confidence: high
source_files:
  - README.md
---

# Ecosystem Role & Four-Repository Topology

## Table of contents

- [Overview](#overview)
- [How Shield Connects](#how-shield-connects)
- [Repository Boundaries](#repository-boundaries)
- [Cloud Deployment](#cloud-deployment)

## Overview

Xibalba Shield is the **Cryptographic Topology & Response Governance Layer** in a four-repository ecosystem architected around a unified physical principle: **logic is geometric graph traversal, and compliance is the native reward function.**

| Repository | Role | Paradigm & Function | Live Deployment |
|---|---|---|---|
| **`xibalba-shield`** (This Repo) | **🛡️ Cryptographic Topology & Response Governance** | Local policy enforcement, process containment, and response governance above one EDR connector (CrowdStrike, not yet live-tenant exercised; plus a labeled simulated provider — no Defender connector exists) and AI-agent runtimes. *"The EDR detects and acts; Shield proves who authorized it."* Produces tamper-evident audit ledgers and compliance evidence packets. Shield is not a HIPAA product by itself; regulated deployments require separate operational and contractual controls (see `SPECIFICATION.md`). | Cloud Console: [`https://xibalba-shield.onrender.com`](https://xibalba-shield.onrender.com) |
| **`integrity-core`** | **🦴 The Physics Engine & AI Agent Control Layer** | Implements the Autonomous Integrity Score (AIS) as the deterministic reinforcement learning reward function ($R_{\text{total}} = R_{\text{task}} + \lambda \cdot \text{AIS}$). Governs on-chain DIDs, Policy Packs, Behavioral Commitment Chains (BCC), Merkle state anchors, and cryptographic state verification. | Oracle: [`https://integrity-oracle-7klo.onrender.com`](https://integrity-oracle-7klo.onrender.com) |
| **`super-cortex`** | **🧠 The Navigational Engine** | Neuro-symbolic knowledge graph and active inference engine. Provenance-aware graph memory MCP server for agent runtimes (details in that repo; not verified from Shield code). | Pilot: [`https://cortex-managed-pilot.onrender.com`](https://cortex-managed-pilot.onrender.com) |
| **`integrity-console`** | **👁️ The Universal Verifiable Operator Window** | Unified operator presentation layer. Visualizes agent graph navigation trajectories, multi-agent DID credentials, AIS score distributions, real-time response approval queues, and cryptographic Merkle verification. | Operator Window: [`https://integrity-console-test-d8q0.onrender.com`](https://integrity-console-test-d8q0.onrender.com) |

The flagship regulated-industry pilot built on this ecosystem is **Personal Care Agency OS**, a Wisconsin Medicaid personal-care pilot (private; not publicly readable). Shield carries its governed-agent vertical and `nurse-rachel-wi-medicaid` pack (literal identifier) — see [Personal Care Agency OS](../concepts/personal-care-agency-os.md).

---

## How Shield Connects

- **Inbound, from Agents:** Autonomous agents submit hash-bound response intents (`contain_host`, `kill_process`, `rtr_command`). Shield evaluates deterministic tenant policy, routing high-impact operations into the **Approval Queue** for human/two-person sign-off.
- **Inbound, from EDRs:** The CrowdStrike connector reads alerts/hosts; Shield governs response intents rather than duplicating EDR detection. No Defender connector exists.
- **Outbound, to Endpoint Responders:** Only upon atomic consume of a cryptographically valid `ExecutionAuthorization` does Shield dispatch containment/remediation commands via the `EndpointProvider` connector interface.
- **Outbound, to Integrity Protocol:** Decisions are appended to the local JSONL log (optional HMAC chain); the exporter submits signed BCC commitments best-effort and spools failures for replay.
- **Outbound, to Integrity Console:** Surfaces real-time approval queues, tamper-evident action ledgers, and auditor-ready compliance bundles.

```mermaid
flowchart LR
    Agent["🤖 AI Agent / SOAR"] -->|"Response intent<br/>(hash-bound)"| Shield["🛡️ xibalba-shield<br/>(Response Gateway)"]
    EDR["🏢 Enterprise EDR<br/>(CrowdStrike; simulated)"] <-->|"Telemetry &<br/>gated execution"| Shield
    Shield -->|"Signed action receipts &<br/>audit packets"| Core["🦴 integrity-core<br/>(AIS Physics Engine)"]
    Cortex["🧠 super-cortex<br/>(Navigational Engine)"] -->|"Session Merkle roots"| Core
    Core -->|"AIS, identity, evidence"| Console["👁️ integrity-console<br/>(Operator Window)"]
```

---

## Repository Boundaries

Shield consumes `integrity-sdk` as a one-way dependency, the same way any third-party agent runtime would — no privileged API, no special-cased access. `integrity-core` has zero dependency back onto this repository in either direction. That boundary is the entire reason the split exists: a kernel-sensor bug in Shield must never be able to affect AIS computation or Merkle conventions in the parent protocol.

---

## Cloud Deployment

The Shield cloud console is hosted on Render for pilots. Hosting is not a production-readiness claim: `docs/PRODUCTION_READINESS_PLAN.md` records that Shield is not yet production-ready (root-resistant operation, verified TCP enforcement, signed packaging/updates, durable evidence delivery, and adversarial validation remain incomplete), with a controlled Linux pilot as the near-term target.
- **Cloud Console:** [`https://xibalba-shield.onrender.com`](https://xibalba-shield.onrender.com)
- **Health Check:** `/api/shield/health`
- **Device Pairing:** custom pairing flow, not RFC 8628 (`shield pair`); see [UI Authentication & Pairing](../concepts/ui-auth-and-pairing.md) for limitations.
