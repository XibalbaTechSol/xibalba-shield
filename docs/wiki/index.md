# Xibalba Shield Wiki

Xibalba Shield provides cryptographic topology, boundary gating, and verifiable response governance for autonomous AI agents and enterprise endpoints.

> **"The EDR detects and acts. Shield proves who authorized it, under what authority, and that the record is untampered."**

Shield is the boundary and response-governance layer: local signed-pack policy enforcement, process containment, governed EDR response (CrowdStrike connector, not yet live-tenant exercised, plus a labeled simulated provider), and signed evidence export. `integrity-core` is the trust substrate (identity, packs, receipts, AIS); `super-cortex` is governed agent memory; the operator console in this repo is `ui/` plus the device app/cockpit.

Governance/conventions live in `WIKI_SCHEMA.md`; the full catalog with one-line descriptions is `WIKI_INDEX.md`; the change history is `WIKI_LOG.md`.

**Start here** if you're new:
[Enforcement Pipeline](architecture/enforcement-pipeline.md) (the end-to-end flow) →
[Ecosystem Role](architecture/ecosystem-role.md) (the four-repository physics & navigation architecture) →
[Action Broker & Response Governance](concepts/action-broker.md) (OS-level containment & EDR response gateway) →
[Policy Engine](concepts/policy-engine.md) (Tier 1 deterministic policy & OPA) →
[Exporter Remediation](concepts/exporter-remediation.md) (bounded exporter recovery) →
[Shield Detection Quality Metrics](concepts/shield-detection-quality-metrics.md) (ADR and false-positive measurements from labeled evidence) →
[SLM Cascade Tiers](concepts/slm-cascade-tiers.md) (Tier 1 deterministic, Tier 2 measured not enforcement-grade, Tier 3 live-exercised 2026-12-10 (dated, operator-verified record) and shadow by default) →
[Immunity Mesh](concepts/immunity-mesh.md) (herd immunity: antibodies, corroboration, signed bundles; not a fourth tier).

Hosted Cloud Console (pilot): [`https://xibalba-shield.onrender.com`](https://xibalba-shield.onrender.com)

## System at a glance

```mermaid
flowchart TD
    Agent["AI agent / SOAR / MCP"] -->|"Response intent<br/>(hash-bound)"| Gateway["Response Gateway<br/>(allow / deny / escalate)"]
    EDR["Enterprise EDR<br/>(CrowdStrike; simulated)"] -->|"Telemetry & detections"| Gateway
    Kernel["Kernel sensors<br/>eBPF exec · file · TCP"] --> Core["Agent Core: EventRouter"]
    Gateway -->|"escalate"| Queue["Approval Queue<br/>(operator / two-person rule)"]
    Gateway -->|"allow / approved"| Exec["EndpointProvider<br/>(Falcon / cgroup freeze / kill)"]
    Core --> Policy["Policy Engine<br/>(deterministic OPA sidecar)"]
    Policy -->|"contain"| Broker["Action Broker<br/>SIGSTOP/freeze, local"]
    Exec --> Ledger["Response Ledger<br/>(hash-chained tamper-evident log)"]
    Broker --> Log["Local JSONL decision log"]
    Ledger --> Exporter["Integrity Exporter<br/>DID + signed BCC commitment + telemetry"]
    Log --> Exporter
    Exporter --> Backbone["integrity-core<br/>Oracle, BCC middleware, evidence, AIS reward engine"]
```

## Pages by category

### Concepts
- [A2A Security Mesh](concepts/agent0-architecture.md)
- [Backend Control Plane](concepts/backend-control-plane.md)
- [CLI & Deployment](concepts/cli-and-deployment.md)
- [EDR Response Governance](concepts/edr-response-governance.md)
- [Hermes Analyst & Network Control Plane](concepts/hermes-network.md)
- [Local Cockpit & MCP Proxy](concepts/local-cockpit-mcp-proxy.md)
- [Personal Care Agency OS](concepts/personal-care-agency-os.md)
- [Policy Studio](concepts/policy-studio-opa.md)
- [Procfs Network Sensor](concepts/procfs-network-sensor.md)
- [Sentry](concepts/sentry.md)
- [Configurable Advisory Inference](concepts/advisory-inference.md)
- [Event Router](concepts/event-router.md)
- [Policy Engine](concepts/policy-engine.md)
- [Action Broker](concepts/action-broker.md)
- [Commissioning Ladder](concepts/commissioning-ladder.md)
- [Device App](concepts/device-app.md)
- [Billing, Metering & Entitlement](concepts/billing-and-metering.md)
- [Guardrail Hooks](concepts/guardrail-hooks.md)
- [UI Authentication, OAuth SSO & Pairing](concepts/ui-auth-and-pairing.md)
- [Integrity Exporter](concepts/integrity-exporter.md)
- [Immunity Mesh](concepts/immunity-mesh.md)
- [Mesh Privacy and Sharing](concepts/mesh-privacy-and-sharing.md)
- [Shield Detection Quality Metrics](concepts/shield-detection-quality-metrics.md)
- [SLM Cascade Tiers](concepts/slm-cascade-tiers.md)
- [Sensor Model](concepts/sensor-model.md)
- [Exporter Remediation](concepts/exporter-remediation.md)
- [Xibalba Solutions Enterprise & Commercial Operations](concepts/xibalba-solutions-enterprise.md)

### Entities
- [Device Context & Agent Registry](entities/device-context.md)
- [Event Log](entities/event-log.md)
- [Mesh Store](entities/mesh-store.md)

### Architecture
- [Ecosystem Role](architecture/ecosystem-role.md)
- [Enforcement Pipeline](architecture/enforcement-pipeline.md)

### Queries
- [Compliance Evidence Trail](queries/compliance-evidence-trail.md)

## Corporate Operations & Commercial Inquiries

Xibalba Shield is governed and commercially supported by **Xibalba Solutions LLC** (Wisconsin, USA).
- Executive Leadership & Operations: Jacob S. Vickers ([jacob@xibalbasolutions.com](mailto:jacob@xibalbasolutions.com))
- Telephone Inquiries: `+1 (262) 864-1589`
- Corporate Portal: [https://xibalbasolutions.com](https://xibalbasolutions.com)
- Enterprise & Commercial Overview: [Xibalba Solutions Enterprise & Commercial Operations](concepts/xibalba-solutions-enterprise.md)
