# Xibalba Shield Cloud Console

The web-based control plane and operator console for **Xibalba Shield**. Hosted in production at `https://xibalba-shield.onrender.com`.

![Xibalba Shield Cloud Operator Console](../assets/shield_cloud_dashboard.png)

## Overview

The Xibalba Shield Cloud Console provides centralized visibility, operational governance, and policy distribution across fleets of autonomous AI agent endpoints. It operates in tandem with the endpoint-local Shield runtime and the native Desktop App.

### Core Capabilities

- **Operational Posture Dashboard**: Immediate visibility into fleet health, active process containments, rule decisions, and evidence export pipeline health.
- **Device Commissioning & Pairing**: RFC 8628 Device Authorization Grant workflow allowing endpoints to pair securely with organization tenants using browser-based Google OAuth.
- **Dual-Tier Closed-Loop Fleet Intelligence**: Aggregates local detection events from endpoints, runs asynchronous contextual AI analysis, and redistributes signed policy updates.
- **Evidence Assurance**: Full cryptographic audit packet verification linked to the Integrity Protocol.

---

## Architecture & Canonical Operations Modules

The Shield Cloud Console is organized around 8 canonical operational modules matching the depth of the desktop/local app while built natively for cloud fleet governance:

### 1. Command Center: Posture & Mesh (`overview`)
- **Fleet Protection Status**: Real-time headline containment, active threat counts, and zero-trust health across enrolled endpoints.
- **Runtime Health**: Live connectivity monitoring for Policy Evaluator, OPA daemon, eBPF/procfs kernel probes, and IPC bridges.
- **Agent0 Mesh Status**: Cryptographic identity states and active Base Sepolia ERC-8004 tokens for `shield.local` (#4) and `shield.cloud` (#5).
- **Quick-Access Telemetry**: Direct links into active vulnerability posture, kernel socket count, pending HITL approvals, and Rego policy health.

### 2. Vulnerability Management (`scanning` / `ScanningView.jsx`)
- **Continuous CVE/CWE Auditing**: Real-time scanner for vulnerable agent dependencies, unpinned tool manifests, and unsafe execution privileges.
- **Risk Posture Metrics**: Track Critical / High / Medium / Low exposure with CVSS scoring and severity breakdown.
- **Compliance Posture**: Direct assessment against HIPAA §164.312, SOC2 CC6.1, and NIST 800-53 security controls.
- **1-Click Auto-Fix Remediation**: Automated mitigation for CVE-2026-4421, CVE-2026-8812, and permission clampdowns.

### 3. Topological Knowledge Graph (`graph` / `KnowledgeGraphView.jsx`)
- **Interactive Blast Radius Canvas**: Full-featured SVG graph visualizer (41+ nodes and edges) with pan, zoom, and fit-to-screen controls.
- **Multi-Tier Entity Filtering**: Toggle visibility across Agents, Tools, Datastores, Sockets, and External APIs.
- **Blast Radius Analysis**: Trace upstream permissions and downstream execution blast radius from compromised nodes.
- **Slide-Out Entity Inspector**: Deep-dive into entity DIDs, process PIDs, risk scores, active policies, and connection topologies.

### 4. Operations: Network Security & Packet Sentinel (`network` / `NetworkSecurityView.jsx`)
- **Linux Procfs Socket Prober**: Kernel `/proc/net/tcp` socket inspection with inode-to-PID mapping across `/proc/<pid>/fd`.
- **Live Agent Flow Monitor**: Real-time flow table with source PID, destination IP, port, and security posture.
- **1-Click nftables Drops**: Instant deterministic network containment (`nft add rule inet filter input...`).
- **Egress Profiles & Air-Gap Switch**: Enforce strict destination allowlists and engage immediate hardware-level network isolation.

### 5. Governance: Policy Studio & OPA Rego IDE (`policies` / `OpaStudioView.jsx`)
- **Interactive Rego IDE**: Full code editor with syntax checks, package header validation, and line numbering.
- **Simulator Testbench**: In-browser regex/wasm evaluation testbench (<1ms execution) allowing instant dry-run testing of inputs against Rego rules before deployment.
- **Curated Policy Templates**: Out-of-the-box profiles for SMB, Professional Services, Regulated (HIPAA), and Custom packs.
- **Zero-Downtime Hot Deploy**: Pushes updated Rego rules directly to live OPA instances via `PUT {opa_url}/v1/policies/{policy_id}.rego`, with instant hash validation and automated rollback capabilities.

### 6. Security: Incident Response & Containment (`response` / `ResponseCenterView.jsx`)
- **Frozen Process Triage**: Real-time view of processes halted via kernel `SIGSTOP` by Shield sensors, complete with `SIGCONT` resume and `SIGKILL` termination controls.
- **Pending Human-in-the-Loop (HITL) Queue**: Human authorization queue for high-impact actions (e.g., $14,280 ForwardHealth batch claim submission or root privilege escalation).
- **Execution Ledgers & Audit Hashes**: Cryptographic decision hashes, timestamps, and operator audit trail.

### 7. Identity: Agent Fleet & Identity Roster (`agents` / `AgentFleetView.jsx`)
- **Active Agent Roster**: Enrolled agent inventory with runtime status, model endpoints, and assigned capabilities.
- **Cryptographic Trust Tiers**: Base Sepolia ERC-8004 attestation status, DID resolution, and verifiable credentials.
- **Shadow AI Discovery**: Real-time detection of unapproved rogue agent runtimes operating within the host perimeter.
- **Sentry Secret Vault**: Live vault tracking sanitized API keys, PHI/PII redaction events, and canary traps.

### 8. System: System, Commissioning & Assurance (`settings` / `CommissioningView.jsx`)
- **Node & Operator Identity**: Tenant switching, admin token minting, and alert delivery configuration.
- **RFC 8628 Commissioning Ladder**: Device Authorization Grant ladder for terminal-to-cloud device pairing.
- **SIEM & Connectors**: Export pipelines to enterprise SIEM/SOAR platforms (Splunk, Elastic, Datadog).
- **Assurance & Audit Evidence**: Cryptographic audit bundle generation verifiable against the Integrity Protocol.

### 6. Public Product Surface & Landing Page (`Landing.jsx`)
- **Aerospace-Grade Visuals**: High-density cyber-minimalist design language aligned with Super-Cortex, utilizing dark monochrome surfaces, gold accenting (`#d4af37`), and ultra-fine monospace typography (`JetBrains Mono`).
- **Independent Linux Host Defense & Integrity Loop**: Communicates Shield's standalone sovereign defense capabilities on local Linux hosts alongside its role as the physical plant execution enforcer in the Integrity closed loop.
- **Proof-Gated Containment & Operational Assurance**: Merged, cohesive architecture presenting microsecond local sensing, Ed25519 hash-chain audit receipts, surgically scoped PID/cgroup containments, and reversible fail-closed mitigations.
- **Dual-Layer Protection Boundary**: Visualizes the two distinct enforcement domains—Layer 1 Semantic Agent Intent Gating (OPA pre-action argument validation) and Layer 2 Kernel Execution Enforcing (eBPF CO-RE & procfs post-action reality checks)—bridged by cryptographic invocation nonces.
- **Balanced 3-Column Footer**: Compact, 124px height-balanced footer featuring brand mission, streamlined platform navigation, and direct enterprise contact information.

### 7. Unified 2-Column Authentication & Device Pairing (`SignIn.jsx`, `DevicePair.jsx`)
- **Canonical 2-Column Architecture**: Brand story and cryptographic guarantees on the left (`.auth-story`), and streamlined interaction card on the right (`.auth-form`).
- **Side-by-Side SSO Grid**: Google and GitHub SSO buttons arranged in a responsive 2-column grid (`.auth-sso-grid`), with fallback email authentication.
- **Hardware-Isolated Endpoint Pairing**: `DevicePair.jsx` leverages the same 2-column layout for pairing code entry and device authorization, enforcing Industry dark theme tokens without vertical overflow.
- **Zero-Scroll Reachability**: Sized compactly to ensure submit action buttons are directly reachable on standard and compact viewports without vertical scrolling.

---

## Authentication & Device Pairing Flow

1. **Local CLI Initiation**: An operator runs `shield pair --backend-url https://xibalba-shield.onrender.com` on the endpoint.
2. **RFC 8628 Code Generation**: The endpoint requests a pairing code (e.g. `SHLD-226Z`) and starts a loopback listener on `http://127.0.0.1:8436`.
3. **Browser Authorization**: The operator signs in via Google OAuth on the Cloud Console and clicks *Authorize & Pair Device*.
4. **Loopback Callback**: The browser communicates with `http://127.0.0.1:8436/callback` to transfer the tenant authorization token.
5. **Local Confinement**: The endpoint saves configuration to `~/.shield/device.json` and locks down the private key under POSIX `0600` permissions.

---

## Development & Build

```bash
# Install dependencies
npm install

# Start Vite local development server
npm run dev

# Lint with Oxlint
npm run lint

# Build production bundle for static hosting
npm run build

# Preview production build locally
npm run preview
```

---

## Directory Structure

```
ui/
├── src/
│   ├── components/
│   │   ├── Dashboard.jsx            # Console layout, topbar, subnav & routing
│   │   ├── Overview.jsx             # Command Center: operational posture & mesh
│   │   ├── ScanningView.jsx         # Continuous vulnerability management & CVEs
│   │   ├── KnowledgeGraphView.jsx   # Topological knowledge graph & blast radius
│   │   ├── NetworkSecurityView.jsx  # Procfs socket monitor & nftables sentinel
│   │   ├── OpaStudioView.jsx        # Policy Pack Studio, Rego editor & simulator
│   │   ├── ResponseCenterView.jsx   # Incident response & frozen process triage
│   │   ├── AgentFleetView.jsx       # Agent roster, trust tiers & Sentry vault
│   │   ├── CommissioningView.jsx    # Device commissioning ladder & pairing
│   │   ├── ContainmentView.jsx      # Process containment & freeze status
│   │   ├── NetworkView.jsx          # Network sensor telemetry visualization
│   │   ├── EventStreamView.jsx      # Live decision audit stream
│   │   ├── Landing.jsx              # Public product landing page
│   │   ├── SignIn.jsx               # Authentication & 1-click Operator Console
│   │   └── DevicePair.jsx           # Hardware-isolated endpoint pairing
│   ├── App.jsx                      # Session routing & OAuth callback handler
│   ├── api.js                       # Shield Cloud API client
│   └── storage.js                   # Session management utilities
├── public/                          # Static branding assets & favicon
└── index.html                       # Root HTML document
```

---

## Operator Console 1-Click Launch (Dev & Admin)

For local development and testing, `SignIn.jsx` provides a **Launch Operator Console (1-Click Dev / Admin)** shortcut. This bypasses external Supabase OAuth redirects and provisions an operator session authenticated against `/api/shield/auth/login` (`operator@xibalba.io`, role `tenant_admin`).

---

## Browser Validation Artifacts

All operational surfaces have been validated live in Chromium via Chrome DevTools MCP. Validation screenshots are captured in `/home/xibalba/Pictures/`:

1. `shield_01_signin.png` — Two-column cyber-minimalist authentication card with 1-click dev launcher.
2. `shield_02_overview.png` — Command Center overview with fleet containment counters and quick-access navigation cards.
3. `shield_03_scanning.png` — Continuous vulnerability manager with CVSS risk breakdown and 1-click Auto-Fix remediation.
4. `shield_04_knowledge_graph.png` — Topological knowledge graph with 41 interactive nodes and multi-tier filtering.
5. `shield_04_knowledge_graph_inspector.png` — Topological knowledge graph with slide-out entity inspector drawer.
6. `shield_05_network_security.png` — Network Security Sentinel with active flows, protocol filtering, and nftables drop actions.
7. `shield_05_kernel_sockets.png` — Real Linux `/proc/net/tcp` socket inspector with inode-to-PID resolution.
8. `shield_06_opa_studio.png` — OPA Rego Studio with live syntax validation and dry-run wasm simulation testbench.
9. `shield_07_response_center.png` — Incident Containment Center with frozen process triage (`SIGSTOP`) and financial claim HITL queue.
10. `shield_08_agent_fleet.png` — Agent Fleet Roster with Base Sepolia ERC-8004 tokens, DID credentials, and Sentry secret vault.
