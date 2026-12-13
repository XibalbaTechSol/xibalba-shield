# Xibalba Shield Cloud Console

The web-based control plane and operator console for **Xibalba Shield**. Hosted as a pilot at `https://xibalba-shield.onrender.com` — not a production-ready deployment claim. Demo/simulated console data is opt-in only and visibly labeled; production builds default to honest empty states. Pricing shown in billing surfaces is suggested, not decided, and live Stripe billing is deferred (see `../docs/wiki/concepts/billing-and-metering.md`).

![Xibalba Shield Cloud Operator Console](../assets/shield_cloud_dashboard.png)

## Overview

The Xibalba Shield Cloud Console provides centralized visibility, operational governance, and policy distribution across fleets of autonomous AI agent endpoints. It operates in tandem with the endpoint-local Shield runtime and the native Desktop App.

### Core Capabilities

- **Operational Posture Dashboard**: Immediate visibility into fleet health, active process containments, rule decisions, and evidence export pipeline health.
- **Device Pairing**: Shield's custom pairing flow (not a standards-based device-authorization grant): the device posts a pairing request, an operator approves it in the console, and the device polls status or receives a loopback callback. Operator sign-in supports local password, Auth0, Supabase, and direct Google OIDC paths converging on one session. See `../docs/wiki/concepts/ui-auth-and-pairing.md`.
- **Dual-Tier Closed-Loop Fleet Intelligence**: Aggregates local detection events from endpoints, runs asynchronous contextual AI analysis, and redistributes signed policy updates.
- **Evidence Assurance**: Full cryptographic audit packet verification linked to the Integrity Protocol.

---

## Architecture & Canonical Operations Modules

The Shield Cloud Console is organized around 8 canonical operational modules matching the depth of the desktop/local app while built natively for cloud fleet governance:

### 1. Command Center: Posture & Mesh (`overview`)
- **Fleet Protection Status**: Headline containment and threat counts from backend data (demo data labeled where simulated).
- **Runtime Health**: Live connectivity monitoring for Policy Evaluator, OPA daemon, eBPF/procfs kernel probes, and IPC bridges.
- **A2A Mesh Status**: Signed-envelope agent messaging state. Passport/token-style presentation data, where shown, is fixture/presentation data — not a registry Shield queries; there is no on-chain token roster in the protocol.
- **Quick-Access Telemetry**: Direct links into active vulnerability posture, kernel socket count, pending HITL approvals, and Rego policy health.

### 2. Vulnerability Management (`scanning` / `ScanningView.jsx`)
- **Vulnerability Views**: Advisory/finding views whose contents depend on configured data sources.
- **Risk Posture Metrics**: Track Critical / High / Medium / Low exposure with CVSS scoring and severity breakdown.
- **Compliance Posture**: Posture display mapped to control frameworks; not itself a compliance certification or HIPAA product claim.
- **Remediation Actions**: Operator-triggered mitigations where a backend/device path exists; simulated outcomes are labeled.

### 3. Topological Knowledge Graph (`graph` / `KnowledgeGraphView.jsx`)
- **Graph Canvas**: SVG graph visualizer with pan/zoom; node counts reflect loaded data, not a fixed product fact.
- **Multi-Tier Entity Filtering**: Toggle visibility across Agents, Tools, Datastores, Sockets, and External APIs.
- **Blast Radius Analysis**: Trace upstream permissions and downstream execution blast radius from compromised nodes.
- **Slide-Out Entity Inspector**: Deep-dive into entity DIDs, process PIDs, risk scores, active policies, and connection topologies.

### 4. Operations: Network Security & Packet Sentinel (`network` / `NetworkSecurityView.jsx`)
- **Linux Procfs Socket Prober**: Kernel `/proc/net/tcp` socket inspection with inode-to-PID mapping across `/proc/<pid>/fd`.
- **Flow Monitor**: Flow table from available backend/device telemetry.
- **Network Actions**: Containment actions where wired to a device/backend path; a console click alone does not prove a kernel rule was installed.
- **Egress Profiles & Air-Gap Switch**: Enforce strict destination allowlists and engage immediate hardware-level network isolation.

### 5. Governance: Policy Studio & OPA Rego IDE (`policies` / `OpaStudioView.jsx`)
- **Interactive Rego IDE**: Full code editor with syntax checks, package header validation, and line numbering.
- **Simulator Testbench**: In-browser dry-run testing of inputs against Rego rules. Policy Studio edits backend Rego only; it does not edit or distribute signed device packs.
- **Curated Policy Templates**: Out-of-the-box profiles for SMB, Professional Services, Regulated (HIPAA), and Custom packs.
- **Studio Deploy**: Can PUT Rego to the backend-configured OPA; that affects devices only if a device queries that same OPA, which would bypass pack signing — see the wiki Policy Studio page.

### 6. Security: Incident Response & Containment (`response` / `ResponseCenterView.jsx`)
- **Frozen Process Triage**: Real-time view of processes halted via kernel `SIGSTOP` by Shield sensors, complete with `SIGCONT` resume and `SIGKILL` termination controls.
- **Pending Human-in-the-Loop (HITL) Queue**: Human authorization queue for high-impact actions (for example, a Personal Care Agency OS batch-claim submission in the pilot vertical, or root privilege escalation).
- **Execution Ledgers & Audit Hashes**: Cryptographic decision hashes, timestamps, and operator audit trail.

### 7. Identity: Agent Fleet & Identity Roster (`agents` / `AgentFleetView.jsx`)
- **Active Agent Roster**: Enrolled agent inventory with runtime status, model endpoints, and assigned capabilities.
- **Identity State**: Enrolled-device identity and DID-bound credentials as held by the backend. Passport-style views are presentation data, not protocol state.
- **Shadow AI Discovery**: Real-time detection of unapproved rogue agent runtimes operating within the host perimeter.
- **Sentry Secret Vault**: Live vault tracking sanitized API keys, PHI/PII redaction events, and canary traps.

### 8. System: System, Commissioning & Assurance (`settings` / `CommissioningView.jsx`)
- **Node & Operator Identity**: Tenant switching, admin token minting, and alert delivery configuration.
- **Commissioning Ladder**: Evidence per rung from observe to autonomous; missing measurements read "Not measured", never zero. Pairing itself is the custom flow described below.
- **SIEM Export**: JSONL normalization and generic webhook export adapters (see root README); no vendor-specific SIEM connector is claimed.
- **Assurance & Audit Evidence**: Cryptographic audit bundle generation verifiable against the Integrity Protocol.

### 6. Public Product Surface & Landing Page (`Landing.jsx`)
- **Aerospace-Grade Visuals**: High-density cyber-minimalist design language aligned with Super-Cortex, utilizing dark monochrome surfaces, gold accenting (`#d4af37`), and ultra-fine monospace typography (`JetBrains Mono`).
- **Independent Linux Host Defense & Integrity Loop**: Communicates Shield's standalone sovereign defense capabilities on local Linux hosts alongside its role as the physical plant execution enforcer in the Integrity closed loop.
- **Containment & Evidence**: Local sensing, signed hash-chain receipts, and PID/cgroup containment, stated with the limitations in the wiki.
- **Dual-Layer Protection Boundary**: Visualizes the two distinct enforcement domains—Layer 1 Semantic Agent Intent Gating (OPA pre-action argument validation) and Layer 2 Kernel Execution Enforcing (eBPF CO-RE & procfs post-action reality checks)—bridged by cryptographic invocation nonces.
- **Balanced 3-Column Footer**: Compact, 124px height-balanced footer featuring brand mission, streamlined platform navigation, and direct enterprise contact information.

### 7. Unified 2-Column Authentication & Device Pairing (`SignIn.jsx`, `DevicePair.jsx`)
- **Canonical 2-Column Architecture**: Brand story and cryptographic guarantees on the left (`.auth-story`), and streamlined interaction card on the right (`.auth-form`).
- **Side-by-Side SSO Grid**: Google and GitHub SSO buttons arranged in a responsive 2-column grid (`.auth-sso-grid`), with fallback email authentication.
- **Hardware-Isolated Endpoint Pairing**: `DevicePair.jsx` leverages the same 2-column layout for pairing code entry and device authorization, enforcing Industry dark theme tokens without vertical overflow.
- **Zero-Scroll Reachability**: Sized compactly to ensure submit action buttons are directly reachable on standard and compact viewports without vertical scrolling.

---

## Authentication & Device Pairing Flow

Operator authentication has four paths converging on one session (local password, Auth0, Supabase, direct Google OIDC when configured). There are no default accounts and no one-click operator login; demo mode, when explicitly enabled, is labeled simulated data only.

Device pairing is a custom flow, not a standards-based device-authorization grant:

1. The device generates/loads an Ed25519 key and posts a pairing request to the backend.
2. An operator approves the request in the console.
3. The device polls pairing status or receives a loopback callback on `http://127.0.0.1:8436`.
4. On redemption the device writes its device config (0600), including its device credential and pinned entitlement keys. Treat pairing codes as secrets and pair only on trusted networks.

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
│   │   ├── ScanningView.jsx         # Vulnerability/advisory views
│   │   ├── KnowledgeGraphView.jsx   # Topological knowledge graph & blast radius
│   │   ├── NetworkSecurityView.jsx  # Network/socket views
│   │   ├── OpaStudioView.jsx        # Policy Pack Studio, Rego editor & simulator
│   │   ├── ResponseCenterView.jsx   # Incident response & frozen process triage
│   │   ├── AgentFleetView.jsx       # Agent roster & Sentry surfaces
│   │   ├── CommissioningView.jsx    # Commissioning ladder (evidence per rung)
│   │   ├── ContainmentView.jsx      # Process containment & freeze status
│   │   ├── NetworkView.jsx          # Network sensor telemetry visualization
│   │   ├── EventStreamView.jsx      # Live decision audit stream
│   │   ├── Landing.jsx              # Public product landing page
│   │   ├── SignIn.jsx               # Authentication (no default accounts / one-click login)
│   │   └── DevicePair.jsx           # Hardware-isolated endpoint pairing
│   ├── App.jsx                      # Session routing & OAuth callback handler
│   ├── api.js                       # Shield Cloud API client
│   └── storage.js                   # Session management utilities
├── public/                          # Static branding assets & favicon
└── index.html                       # Root HTML document
```

---

## Authentication Notes

There are no hard-coded default accounts and no one-click operator-console launch. Operators sign in through the configured auth paths above; route authorization is default-deny. For local development, create an account through the normal signup flow or configure an identity provider — do not reintroduce shared/default credentials.

Demo/simulated data is opt-in only and must remain visibly labeled wherever it renders.
