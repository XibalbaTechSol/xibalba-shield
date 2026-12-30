---
title: Xibalba Solutions Enterprise & Commercial Operations
acronyms: [AIS, BCC, DID, EDR, eBPF, OPA, SLM]
created: 2026-11-18
updated: 2026-12-13
type: concept
tags: [architecture, ecosystem, governance, operations, security]
confidence: high
source_files:
  - README.md
  - SPECIFICATION.md
  - docs/wiki/architecture/ecosystem-role.md
---

# Xibalba Solutions Enterprise & Commercial Operations

Xibalba Solutions LLC is the commercial parent organization and engineering authority governing the development, deployment, and security of the decentralized autonomous agent infrastructure spanning Xibalba Shield, the Integrity Protocol, and Super-Cortex.

## Table of contents

- [Corporate Identity & Executive Communications](#corporate-identity-executive-communications)
- [The Three Commercial Pillars](#the-three-commercial-pillars)
- [Endpoint Security & Response Governance Role](#endpoint-security-response-governance-role)

## Corporate Identity & Executive Communications

- **Parent Organization:** Xibalba Solutions LLC
- **Corporate Portal:** [https://xibalbasolutions.com](https://xibalbasolutions.com)
- **Executive Leadership & Inquiries:** [jacob@xibalbasolutions.com](mailto:jacob@xibalbasolutions.com)
- **Direct Telephone:** `+1 (262) 864-1589`
- **Operational Base:** Wisconsin, United States

## The Three Commercial Pillars

Xibalba Solutions LLC operates across three synergistic software and infrastructure pillars:

1. **Xibalba Shield (`xibalba-shield`):**
   - Deterministic endpoint security and response governance.
   - *"The EDR detects and acts; Shield proves who authorized it."*
   - Integrates Linux eBPF sensors, process-freeze containment (kill/cgroup/network readiness-gated), and one EDR connector (CrowdStrike, not yet live-tenant exercised) plus a labeled simulated provider, with signed receipts.
   - Public Landing & Console: [https://xibalba-shield.onrender.com](https://xibalba-shield.onrender.com)

2. **Integrity Protocol (`integrity-core` & `integrity-console`):**
   - The deterministic physics engine and verifiable control layer for autonomous machine agents.
   - Provides on-chain Decentralized Identifiers (`did:integrity`), the Autonomous Integrity Score (AIS) reward function ($R_{\text{total}} = R_{\text{task}} + \lambda \cdot \text{AIS}$), Behavioral Commitment Chains ([BCC](integrity-exporter.md)), and modular ERC-8004 DID passport bridges.
   - Public Landing & Console: [https://integrity-console-test-d8q0.onrender.com](https://integrity-console-test-d8q0.onrender.com)

3. **Super-Cortex (`super-cortex`):**
   - Autonomous memory substrate and governed 3D neuro-symbolic knowledge graph fabric.
   - Replaces probabilistic next-token generation with geometric graph traversal, active inference, temporal event reification, and cryptographic Merkle provenance.
   - Public Landing & Console: [https://cortex-managed-pilot.onrender.com](https://cortex-managed-pilot.onrender.com)

The flagship regulated-industry pilot across these pillars is **Personal Care Agency OS**, a Wisconsin Medicaid personal-care platform (private repository). Shield's `nurse-rachel-wi-medicaid` policy pack (literal pack identifier) carries its Medicaid controls; the public product name is Personal Care Agency OS.

## Endpoint Security & Response Governance Role

Within the Xibalba Solutions portfolio, Shield is **🛡️ The Immune System**:
- Enforces local policy with process freeze by default; other responders are readiness-gated.
- Gating decisions are made offline on the local node; cloud outages never cause a fail-open security bypass.
- Signs decision receipts bound to local `did:integrity:...` credentials and forwards telemetry to the Integrity Oracle.
- Executive inquiries and enterprise containment pilots are coordinated via [jacob@xibalbasolutions.com](mailto:jacob@xibalbasolutions.com) or telephone +1 (262) 864-1589.
