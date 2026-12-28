# Xibalba Shield Wiki — Index

> Content catalog. Every page represents something that actually exists in the codebase right
> now — see the schema's "no aspirational content" rule. This is a focused core set covering
> Shield's actual architecture, not an exhaustive catalog — contributions adding more pages are
> welcome.
> Last updated: 2026-12-28 | Total pages: 34 (28 concepts, 3 entities, 2 architecture, 1 query)

## Acronym glossary

- [SLM](concepts/slm-cascade-tiers.md) — Small Language Model (Tier 2 of the cascade)
- [DID](concepts/integrity-exporter.md) — Decentralized Identifier
- [BCC](concepts/integrity-exporter.md) — Behavioral Commitment Chain (defined in `integrity-core`; Shield builds and submits commitments in this shape)
- [OTel](concepts/event-router.md) — OpenTelemetry
- [eBPF](concepts/sensor-model.md) — extended Berkeley Packet Filter (Linux kernel-level sensing)
- [OPA](concepts/policy-engine.md) — Open Policy Agent
- [A2A](concepts/agent0-architecture.md) — Agent-to-Agent communication over canonical RFC 8785 envelopes
- [XB](concepts/ontology.md) — shared agent vocabulary namespace (`xb:` terms, SHACL shapes, guardrail preconditions)

## Concepts

- [A2A Security Mesh](concepts/agent0-architecture.md) — device-dials-out signed envelopes, typed tasks, durable outbox, cloud gateway; no token registry in protocol
- [Procfs Network Sensor](concepts/procfs-network-sensor.md) — `/proc/net/tcp` parsing and inode-to-PID correlation; not router-wired, mock fallback, legacy direct-containment helper
- [Policy Studio](concepts/policy-studio-opa.md) — backend Rego editor, disconnected from signed-pack device enforcement
- [Configurable Advisory Inference](concepts/advisory-inference.md) — tenant-configurable Jev, local classifier, Lila JSON, and OpenAI-compatible advisory providers with deterministic enforcement authority preserved
- [Event Router](concepts/event-router.md) — `EventRouter.handle()`'s exact step ordering: Tier 1 → optional Tier 2 → containment (before any network call) → guardrail hooks → two independent export paths → event log
- [Policy Engine](concepts/policy-engine.md) — Tier 1; delegates evaluation to a local OPA sidecar with packaged, explicitly selected profile bundles
- [Action Broker](concepts/action-broker.md) — real SIGSTOP/SIGCONT/cgroup-v2 containment, SIGKILL only via explicit timeout escalation, wired into `shield run`'s live loop by default
- [Commissioning Ladder](concepts/commissioning-ladder.md) — the console view that shows, per rung from observe to autonomous, only the evidence the control plane holds; missing measurements read "Not measured", never zero
- [Device App & Local Cockpit](concepts/device-app.md) — Tauri shell (2 IPC commands) vs loopback cockpit; measured data vs displayed state flags
- [Billing, Metering & Entitlement](concepts/billing-and-metering.md) — per-device plans plus included gated decisions and overage; Stripe sandbox-proven, live billing deferred until prices/allowances are decided
- [Guardrail Hooks](concepts/guardrail-hooks.md) — the six real semantic hook points; explains why `shield run` never wires them in, and how that differs from Action Broker
- [Integrity Exporter](concepts/integrity-exporter.md) — DID + signed BCC commitment + telemetry submission; restored 2026-08-12 after a 2026-08-07 regression
- [Shield Detection Quality Metrics](concepts/shield-detection-quality-metrics.md) — Shield ADR, false-positive rate, precision, time-to-contain, and export-success metrics derived from labeled Integrity-backed evidence
- [SLM Cascade Tiers](concepts/slm-cascade-tiers.md) — the 3-tier Hybrid Cascading Architecture: Tier 1 real, Tier 2 has real inference code now wired via `--slm-backend`, Tier 3 implemented and exercised live 2026-12-10 (dated, operator-verified record, not code-verifiable), `shadow` by default
- [Immunity Mesh](concepts/immunity-mesh.md) — herd-immunity layer around the cascade: signed behavior antibodies, corroboration and clustering, signed bundles as T1 facts/T2 exemplars; not a fourth tier
- [Ontology](concepts/ontology.md) — shared `xb:` vocabulary package: identity model, immunity vocabulary, fleet snapshot/projection, guardrail stack, tag pinning
- [Mesh Privacy and Sharing](concepts/mesh-privacy-and-sharing.md) — Laplace DP on published counts with a per-tenant budget, consent scopes, gated cross-tenant sharing (3 tenants/10 reporters/k≥5), tenant vs global trust roots
- [Sensor Model](concepts/sensor-model.md) — the `Sensor` protocol, the synthetic dev sensor, Linux eBPF probes (kernel verification is a dated, operator-verified record), and Windows/macOS status
- [Exporter Remediation](concepts/exporter-remediation.md) — authenticated, bounded `retry`/`flush`/`reconnect` recovery jobs; not a remote shell
- [UI Authentication & Device Pairing](concepts/ui-auth-and-pairing.md) — four operator auth paths, device assertions, custom pairing flow and its limitations (not RFC 8628)
- [Xibalba Solutions Enterprise & Commercial Operations](concepts/xibalba-solutions-enterprise.md) — corporate authority, executive contacts, and the 3 commercial software pillars

- [Backend Control Plane](concepts/backend-control-plane.md) — stdlib HTTP backend, SQLite system of record, Render/Supabase snapshot topology, port map
- [CLI & Deployment](concepts/cli-and-deployment.md) — 24 subcommands, entrypoints, systemd/launchd/Docker/Caddy shapes
- [EDR Response Governance](concepts/edr-response-governance.md) — hash-bound intents, approvals, CrowdStrike-only connector, simulated provider
- [Hermes Analyst & Network Control Plane](concepts/hermes-network.md) — advisory-only Hermes, network policy without actuator, transaction gateway, vulnerability advisories
- [Local Cockpit & MCP Proxy](concepts/local-cockpit-mcp-proxy.md) — loopback cockpit state flags and the MCP proxy's actual (non-gate) behavior
- [Personal Care Agency OS](concepts/personal-care-agency-os.md) — governed-agent vertical + signed Wisconsin Medicaid pack, vault limitation
- [Sentry](concepts/sentry.md) — taint, canary, scrubber, Proof-of-Justification, OCSF, enclave, client SDK

## Entities

- [Device Context & Agent Registry](entities/device-context.md) — per-device identity and per-agent registration state the policy engine's evaluation context reads from
- [Event Log](entities/event-log.md) — the local JSONL decision log, optional HMAC hash-chain tamper evidence, `shield verify-log`
- [Mesh Store](entities/mesh-store.md) — mesh tables (antibodies, reporters, bundles, consent, DP budget, promotion metrics), SQLite default with PostgreSQL parity

## Architecture

- [Ecosystem Role](architecture/ecosystem-role.md) — Shield's role as 🛡️ The Immune System in the three-repository ecosystem
- [Enforcement Pipeline](architecture/enforcement-pipeline.md) — the full sensor-to-evidence flowchart tying Event Router, Policy Engine, Action Broker, and Integrity Exporter together

## Queries

- [Compliance Evidence Trail](queries/compliance-evidence-trail.md) — how a `contain`/`deny` decision becomes auditable evidence today, and what's still open (SIEM destination, OPA policy provenance, export-success dependency)

## Reference

- [index.md](index.md) — the wiki's landing/Home page
- [WIKI_SCHEMA.md](WIKI_SCHEMA.md) — page format, frontmatter, tag taxonomy
- [WIKI_LOG.md](WIKI_LOG.md) — chronological record of every wiki change, append-only
- [../archive/README.md](../archive/README.md) — historical records index; removed-architecture pages that are merely bannered (not rewritten) move there
