# Shield Mesh v1 — Endpoint & Agent Immunity Plan

Status: proposed
Date: 2026-12-20
Repo: `xibalba-shield`
Worktree: `/mnt/storage/xibalba/Projects/worktrees/xibalba-shield/immunity-mesh`
Branch: `feat/immunity-mesh`

## 1. Problem

Shield already detects and contains malicious behavior locally, but each device and
agent learns alone. The goal is a platform that collects *malicious behavior* from real
devices and real agents and improves detection across the whole network, while keeping
every device secure when the network is unavailable.

Constraints from the operator:

- Preserve the Hybrid Cascading Architecture (Tier 1 Rego → Tier 2 SLM → Tier 3 cloud).
- Iteration 1 uses the current SLM (Qwen2.5-0.5B-Instruct GGUF) with **no training**.
- v1 mesh sharing is **tenant-only**.
- First endpoint surface: **Linux sensor path + MCP agent runtime**.

## 2. Current state (grounded in the repo)

| Capability | Existing code |
|---|---|
| Canonical events (process/file/network/agent) | `shield/schemas/events.py` |
| Local cascade | `shield/policy_engine/`, `shield/agent_core/slm_backend.py`, `shield/agent_core/tier3_*`, `shield/a2a/` |
| SLM backends (no training) | `SimulatedSlmBackend`, `LocalSlmBackend`, `LogprobClassifierSlmBackend`, `build_slm_backend()` |
| Router / enforcement | `shield/agent_core/router.py`, `action_broker.py`, `network_blocker.py` |
| Agent boundary | `shield/guardrail_hooks/`, `shield/mcp_proxy.py`, `shield/sentry/` |
| Evidence / audit | `shield/integrity_exporter/`, BCC commitments, `gate_receipts.py` |
| Fleet / backend | `shield/backend/store.py`, `fleet_projection.py`, `a2a_gateway.py`, `a2a_postgres.py`, `api.py` |
| Signed distribution | `shield/config/signing.py`, `distribution.py`, `hot_reload.py` |
| EDR response | `shield/edr/provider.py`, `response_gateway.py`, `connectors/` |
| Network telemetry path | `shield/network_ingestion.py`, `network_control_plane.py`, `network_contract.py`, `hermes_transport.py` |
| Posture | `shield/inventory.py`, `network_policy_engine.py`, `backend/advisories.py`, `backend/remediation.py` |
| SLM weights | `slm_training/models/qwen2.5-0.5b-instruct-q4_k_m.gguf` |

The mesh is an additive layer around this system, not a replacement.

## 3. Prior art and extracted patterns

Live web search was unavailable in this session (HTTP 402 from the search provider), so
this is from knowledge of published architectures and should be re-validated when search
is available.

- **EDR/XDR** (CrowdStrike, SentinelOne, Defender for Endpoint): endpoint agent for
  telemetry and local prevention; buffered transport; cloud detection (signatures, IOAs,
  ML, sandbox, threat graph); versioned detection content; response actions; offline
  operation.
- **MDM/UEM** (Intune, Jamf, Kandji): enrollment, identity, inventory, compliance
  posture, configuration, patching, certificates.
- **NDR**: flow/DNS/TLS metadata, lateral movement analytics.
- **Deception**: honeypots and canary tokens for high-signal, low-FP tripwires.
- **AI agent security**: agent discovery/inventory, agent identity, runtime guardrails,
  MCP/tool mediation, prompt-injection detection, taint tracking, human approval, audit.
- **Crowd-sourced reputation** (VirusTotal, Safe Browsing, SmartScreen, Threat Graph):
  many reporters, aggregation, scoring, redistribution.

Keep: local-first enforcement, signed/versioned content, cross-fleet learning,
device+agent identity, posture alongside behavior, human-in-the-loop response.
Reject: raw telemetry leaving endpoints by default, opaque cloud-only verdicts,
single global reputation with no provenance.

## 4. Architecture: Shield Mesh

The unit of sharing is a **Behavior Antibody**: a content-free, signed descriptor of what
a process or agent tried to do, plus a verdict label and provenance. Corroborated
antibodies compile into signed **Immunity Bundles** distributed back to the fleet.

```
 DEVICE / AGENT HOST                         SHIELD MESH (backend)                DEVICE
┌─────────────────────────────┐  contribute  ┌──────────────────────────┐  fetch  ┌──────────────┐
│ sensors (eBPF/proc/net)      │ ───────────▶ │ intake + verify signature │ ──────▶ │ bundle cache │
│ agent hooks (MCP, guards)    │              │ dedupe / cluster          │         │ local matcher│
│ ┌─ local cascade ─────────┐ │              │ corroboration quorum      │         │ T1 facts     │
│ │ T1 Rego → T2 SLM → T3   │ │              │ reputation + anti-poison  │         │ T2 exemplars │
│ └─────────────────────────┘ │              │ bundle compiler + signer  │         │ hot reload   │
│ action broker / contain     │              │ transparency log          │         └──────┬───────┘
│ ┌─ Behavior Compiler ─────┐ │              └──────────────────────────┘                │
│ │ SLM → descriptor JSON  │ │                                                          ▼
│ └─────────────────────────┘ │                                                   detect/contain
│ signed evidence ledger      │
└─────────────────────────────┘
```

### 4.1 Cascade invariants (binding)

The mesh is **not Tier 4**. It is a knowledge and distribution layer that informs the
existing tiers. Every mesh feature must name which tier it informs.

| Layer | Invariant |
|---|---|
| Tier 1 (OPA/Rego) | Hot path and only inline enforcement authority. Mesh rules load as a separate signed package in their own namespace. Base-policy precedence unchanged. |
| Tier 2 (SLM) | Protocol unchanged: `evaluate(event, ctx) -> PolicyDecision`. `DescriptorSlmBackend` is another implementation in `build_slm_backend()`. |
| Tier 3 (cloud/A2A) | Envelope, verdict vocabulary, shadow default, caps and kill switches unchanged. Mesh may supply herd context; it may not bypass Tier 3 controls. |
| Router | `EventRouter.handle()` order unchanged: contain first, then best-effort export. Descriptor compilation runs after containment. |
| Decision schema | No new `tier` values, no renamed fields. Antibodies reference `invocation_id` / `event_ref` and the decision trail rather than extending `Decision`. |
| Distribution | Mesh bundle verification fails closed to the last good bundle; never blocks Tier 1. Separate key domain from policy and release signing. |

Invariant test: with the mesh enabled and disabled, Tier 1 decisions must be identical
for events outside the mesh namespace.

### 4.2 Components

1. **Endpoint node** (`shield/immunity/`): descriptor compiler, antibody builder,
   consent filter, bundle cache, bundle matcher, mesh client. Lives alongside the local
   cascade; never on the blocking path.
2. **Behavior normalization** (`shield/immunity/descriptor.py`): SLM compiles a
   `NormalizedEvent` plus decision trail into a `BehaviorDescriptor` under a strict JSON
   grammar. This is the privacy boundary.
3. **Mesh control plane** (`shield/backend/mesh.py`, `mesh_store.py`): tenant identity,
   intake, signature verification, dedupe/clustering, corroboration, reputation,
   poisoning defense, bundle compilation/signing, distribution, audit.
4. **Detection distribution** (`shield/immunity/bundle.py` + `shield/config/`): signed,
   versioned, rollback-capable bundles consumed as Tier 1 facts and Tier 2 exemplars.
5. **Operator console** (`ui/src/`): mesh feed, corroboration queue, promote/retract,
   bundle approvals, fleet posture.

### 4.3 Data flow

1. Sensor or agent hook produces a `NormalizedEvent`.
2. Local cascade decides. Containment happens first if required.
3. After containment, the compiler produces a descriptor from the event and decision
   trail (Tier 1 decision, Tier 2 advisory, agent context, taint).
4. The consent filter applies the tenant scope and strips/keys identifiers.
5. The antibody is signed with the device key and contributed (best effort; spooled).
6. The mesh verifies, dedupes, and increments corroboration.
7. At quorum, the bundle compiler emits and signs a bundle.
8. Endpoints fetch, verify, hot-reload, and match future events against it.
9. Operator confirmations and Tier 3 adjudications feed back as labels.

### 4.4 Data contracts

All under `shield/schemas/antibody.py`, versioned, canonical, no field renaming.

**BehaviorDescriptor v1 (content-free):**

```json
{
  "schema": "shield.antibody/v1",
  "behavior_class": "credential_access | exfiltration | ransomware | reverse_shell | persistence | lateral_movement | tool_abuse | prompt_injection | shadow_agent",
  "capabilities": ["read_sensitive", "network_egress", "encrypt", "spawn_shell", "modify_autostart"],
  "target_classes": ["credential_store", "ssh_keyring", "agent_memory", "browser_profile", "system_binary"],
  "lineage_shape": ["agent_runtime", "shell", "child"],
  "flow": {"direction": "outbound", "dest_class": "unknown_infra", "port_class": "nonstandard"},
  "agent": {"kind": "mcp_tool", "tool_class": "shell", "model_class": "local"},
  "taint": {"source": "untrusted_web", "sink": "tool_exec"},
  "slm": {"confidence": 0.83},
  "privacy": {"salt_id": "tenant-key-7", "k_min": 5}
}
```

Forbidden fields (enforced by test): raw cmdline, raw paths, raw IPs/domains, prompts,
model output, file contents, usernames, environment variables, raw hashes of files.

**Antibody v1:** descriptor + `label` (`malicious | suspicious | benign`),
`evidence_sources` (`tier1 | tier2_advisory | tier3 | operator`), `decision_summary`
(action, rule id, tier, policy hash), reporter pseudonym (device/agent DID derived id),
tenant scope, timestamp, nonce, signature.

**ImmunityBundle v1:**

```json
{
  "schema": "shield.immunity_bundle/v1",
  "bundle_id": "bnd-...",
  "version": 1,
  "created_at": "...",
  "expires_at": "...",
  "rules": [
    {
      "rule_id": "mesh-r-...",
      "match": {"behavior_class": "...", "capabilities_all": ["..."], "agent_kind": "..."},
      "action": "observe | escalate | contain",
      "severity": "medium",
      "confidence": 0.7,
      "provenance": {"antibody_ids": ["..."], "reporter_count": 3, "tenants": 1, "sources": ["tier1"]}
    }
  ],
  "signature": {"alg": "ed25519", "key_id": "mesh-root-1", "sig": "..."}
}
```

v1 matching is exact-field matching over descriptor fields with a minimum rule
specificity. Fuzzy matching (TLSH-style behavior hashing) is post-v1.

### 4.5 Trust and privacy model

- **Identity:** device/agent DIDs from the existing enrollment path; signed requests.
  Reuse envelope/replay patterns from `shield/a2a/envelope.py` and `replay.py` where they
  fit rather than inventing a new crypto format.
- **Consent scopes:** `local_only`, `tenant_shared`, `global_anonymized` (reserved but
  rejected by the server in v1). Default is `local_only` until an operator opts in.
- **Tenant isolation:** every antibody and bundle row carries `tenant_id`; queries are
  tenant-scoped; a cross-tenant read is a test failure.
- **Poisoning defense v1:** corroboration quorum, per-reporter rate limits, exact-hash
  dedupe, reporter trust weight, temporal decay, and an operator approval gate for any
  rule whose evidence is only `tier2_advisory`.
- **Promotion rule v1:** ≥3 independent device keys, same tenant, within 30 days, and
  (operator approval or a Tier 1-derived label). Bundle rules start as `observe` or
  `escalate`; `contain` only after measured false-positive rates in a later bundle.
- **Audit:** append-only mesh event log; optionally anchor promotions with BCC receipts.
- **Retention:** antibodies 90 days rolling (promoted ones live as long as their bundle),
  bundles 1 year after supersession, audit records 1 year. Tenant-configurable; no raw
  content is ever retained.
- **Failure posture:** local enforcement never depends on the mesh; mesh client fails
  closed (uses last verified bundle, or no bundle) and logs explicitly.

### 4.6 SLM authority split (v1)

| SLM may | SLM may not |
|---|---|
| Compile a descriptor | Be the sole source of a herd-wide `contain` |
| Return advisory verdict + confidence | Promote an antibody into a bundle |
| Populate the review queue | Override explicit Tier 1 allow/deny |

Rationale: the model is zero-shot and unproven; in a mesh its errors propagate. Local
Tier 2 containment can still occur under existing policy, but herd-wide labels need
corroboration and human or Tier 1 evidence.

## 5. v1 scope

In scope:

- Tenant-only mesh, one signing key domain.
- Linux sensor path + MCP proxy/guardrail agent context.
- Cascade coverage T1/T2 only in the v1 loop; Tier 3 remains shipping but out of the loop.
- Mesh service runs locally via `shield-backend`; operator-controlled devices may enroll.
- `DescriptorSlmBackend` on the existing GGUF; deterministic stub for CI.
- One full loop: local detection → descriptor → contribution → corroboration → signed
  bundle → fresh-device detection.
- Metrics and an operator promotion queue (CLI first, UI later).
- Documentation sync in every phase.

Out of scope:

- Any model training or weight changes.
- Cross-tenant/global sharing.
- macOS/Windows endpoints (existing code paths keep working, no mesh coverage).
- Fuzzy behavior matching, differential privacy, automatic promotion.
- EDR connector expansion.

## 6. Implementation phases

### Phase 0 — Contracts and design (M0)

Goal: freeze the data model and threat model before code.

Tasks:

- Write `docs/design/immunity-mesh.md` (architecture, invariants, privacy boundary,
  threat model: poisoning, descriptor leakage, replay, tenant escape, bundle forgery).
- Add `shield/schemas/antibody.py`: `BehaviorDescriptor`, `Antibody`, `ImmunityBundle`,
  `ConsentScope`, canonical serialization and validation.
- Define forbidden-field list and the redaction test.
- Security review note per repo AGENTS.md (identity/crypto/protocol boundary).

Files: `docs/design/immunity-mesh.md`, `shield/schemas/antibody.py`,
`tests/test_antibody_schema.py`.

Exit criteria: schema round-trips; canonical JSON stable; forbidden-field test exists;
design doc reviewed.

Docs sync: `docs/design/immunity-mesh.md` + wiki concept page stub.

### Phase 1 — Descriptor compiler (M1)

Goal: current SLM turns events into stable descriptors, zero training.

Tasks:

- Add `DescriptorSlmBackend` to `shield/agent_core/slm_backend.py` (grammar-constrained
  JSON, reusing `_resolve_default_model_path()`), plus `descriptor` in
  `build_slm_backend()`.
- Add `shield/immunity/descriptor.py`: event → prompt → descriptor, with class mapping
  helpers (process/file/network/agent fields to classes).
- Add `shield/immunity/consent.py`: scope enforcement and identifier keying.
- Deterministic stub backend for CI (explicitly labeled synthetic, mirroring
  `SimulatedSlmBackend`).
- Fixture evaluation over existing labeled data (`slm_training/data`,
  `xibalba_finetune_dataset.jsonl`): field accuracy, cross-run stability, confidence
  calibration report.

Files: `slm_backend.py`, `shield/immunity/{__init__,descriptor,consent}.py`,
`tests/test_immunity_descriptor.py`.

Exit criteria: no raw content can appear in a descriptor (property test); identical
input yields identical descriptor at temperature 0.1 across 20 runs; live SLM test skips
honestly without `llama_cpp`/GGUF.

Docs sync: SPECIFICATION §3.4 Tier 2 note, `docs/wiki/concepts/slm-cascade-tiers.md`.

### Phase 2 — Mesh control plane (M2)

Goal: antibodies can be contributed, verified, counted, and promoted.

Tasks:

- `shield/backend/mesh_store.py`: SQLite dev / Postgres prod tables (`mesh_antibodies`,
  `mesh_reporters`, `mesh_promotions`, `mesh_bundles`, `mesh_audit`), tenant-scoped.
- `shield/backend/mesh.py`: intake validation, signature verify, dedupe by descriptor
  hash, corroboration counters, trust weighting, decay, promotion eligibility.
- API routes in `shield/backend/api.py`: `POST /api/shield/mesh/antibodies`,
  `GET /api/shield/mesh/status`, `GET /api/shield/mesh/queue`,
  `POST /api/shield/mesh/promote`, `GET /api/shield/mesh/bundles/latest`.
- Bundle compiler + signer using the mesh key domain (separate trust root).
- Rate limiting, replay protection, tenant checks.

Files: `shield/backend/{mesh,mesh_store}.py`, `api.py`,
`tests/test_mesh_store.py`, `tests/test_mesh_corroboration.py`, `tests/test_mesh_api.py`.

Exit criteria: single-reporter antibody cannot promote; 3 independent reporters with
Tier 1 evidence can; cross-tenant read fails; replayed antibody rejected; signed bundle
verifies and tampered bundle is rejected.

Docs sync: backend API docs, README architecture diagram.

### Phase 3 — Distribution and consumption (M3)

Goal: endpoints use bundles inside the existing cascade.

Tasks:

- `shield/immunity/bundle.py`: verify signature/expiry/version, cache, atomic swap,
  rollback.
- `shield/immunity/client.py`: fetch/contribute over the backend API, spooled and
  best-effort, with explicit failure posture.
- Tier 1 integration: compile bundle rules to Rego facts in a `shield.mesh.<bundle_id>`
  namespace; precedence tests (base deny wins, mesh cannot allow).
- Tier 2 integration: bundle exemplars optionally added to the SLM prompt.
- `shield/cli.py`: `shield mesh status|fetch|verify|contribute|list`.
- Config keys following `shield/config` conventions.

Files: `shield/immunity/{bundle,client}.py`, `shield/cli.py`, `shield/config/`,
`tests/test_immunity_bundle.py`, `tests/test_mesh_policy_precedence.py`.

Exit criteria: mesh-on vs mesh-off Tier 1 decisions identical outside the namespace;
expired/tampered bundle rejected; rollback works; mesh outage does not affect local
containment.

Docs sync: README, CLAUDE.md architecture section, SPECIFICATION §3.4.

### Phase 4 — Virtual herd and acceptance (M4)

Goal: prove the network effect end to end.

Tasks:

- `scripts/herd_sim.py`: N virtual devices using `sensors/dev_generator.py` and
  `edr/simulated.py`, with scenario scripts (reverse shell, ransomware, exfil,
  MCP prompt injection, shadow agent). MCP scenarios use a scripted stdio JSON-RPC
  client shaped like Claude Desktop's messages, driving a minimal shell/filesystem MCP
  test server through `shield/mcp_proxy.py`.
- `tests/herd/`: e2e with a fresh device detecting a held-out scenario from a bundle.
- Metrics report: detection lift, false-positive rate, time-to-immunity, descriptor
  stability, contribution rate, poisoning rejection.
- Red-team cases: single-reporter poisoning, descriptor spoofing, replay, tenant escape,
  bundle forgery.

Files: `scripts/herd_sim.py`, `tests/herd/`.

Exit criteria (v1 acceptance):

1. Fresh Linux device contains a held-out MCP/tool-abuse scenario using only a fetched
   bundle.
2. Zero raw command lines, paths, IPs, prompts or model output in any contributed
   payload (automated scan of the spool and store).
3. Mesh outage leaves local enforcement unaffected.
4. A single poisoned reporter cannot enter a bundle.
5. Tampered bundle rejected; rollback to previous bundle succeeds.
6. Tenant A's antibodies are invisible to tenant B.
7. Tier 1 invariance test passes.
8. Full `pytest` green; live-model tests skip honestly when dependencies are absent.

Docs sync: runbook for mesh operation and bundle rollback.

### Phase 5 — Operator console (M5, after v1 loop works)

Tasks: mesh feed, corroboration queue, promote/retract, bundle versions, fleet posture
in `ui/src/`, backed by the Phase 2 API.

Exit criteria: an operator can review and promote without the CLI.

## 7. Test strategy

- Unit: schema round-trip, canonical JSON, forbidden fields, class mappers, signature
  verify/reject, dedupe, corroboration math, decay, promotion gate, bundle verify,
  matching determinism.
- Property: arbitrary events never produce raw-content fields; descriptor is stable
  under field reordering.
- Integration: mesh API with a real SQLite store; tenant isolation; replay rejection.
- E2E: virtual herd; fresh-device detection; outage behavior.
- Invariant: mesh on/off Tier 1 equivalence outside the namespace.
- Live-only: real SLM descriptor quality, skipped honestly without model weights.

All tests follow repo conventions: `tests/test_*.py`, synthetic data self-labels
`synthetic=True`, no silent mocks.

## 8. Security review checklist

- [ ] Threat model covers poisoning, leakage, replay, tenant escape, bundle forgery.
- [ ] Mesh signing key is a distinct trust domain from policy and release signing.
- [ ] Antibody payloads contain no raw content (test-enforced).
- [ ] Replay protection and rate limits on intake.
- [ ] Tenant scoping on every query and every bundle.
- [ ] Fail-closed bundle verification; fail-open local enforcement.
- [ ] Consent is explicit, default off, and retractable.
- [ ] No credentials or customer data in logs, tests, or docs.
- [ ] Maintainer review for identity/crypto/protocol changes.

## 9. Risks and mitigations

| Risk | Mitigation |
|---|---|
| SLM descriptor drift across devices | Strict grammar, fixture evaluation, exact-hash clustering, low confidence → escalate |
| Herd-scale false positives | Quorum, operator gate, observe/escalate before contain, FP metrics |
| Poisoning | Quorum, trust weights, rate limits, Tier 1 evidence requirement, audit log |
| Privacy leakage via descriptors | Class-only fields, forbidden-field tests, k-anonymity, tenant salts |
| Latency | Compile after containment, async, batch; Tier 1 stays hot path |
| Scope creep | v1 is one OS family, one agent runtime, one sharing mode |
| Docs drifting from the cascade | Documentation sync step in every phase + `wiki-sync` |

## 10. Post-v1

- SLM fine-tune on descriptors (never raw telemetry) once the descriptor dataset exists.
- Fuzzy behavior matching and differential privacy for counts.
- Cross-tenant `global_anonymized` sharing after privacy review.
- macOS/Windows coverage and EDR connector fan-out.
- Automatic promotion with measured precision thresholds.
- Mesh-informed Tier 3 context and Tier 3 label feedback at scale.

## 11. Resolved decisions

1. **Cascade coverage in v1:** Tier 1 and Tier 2 only. Tier 3 stays shipping but is not
   exercised in the v1 test loop.
2. **MCP client for the herd scenario:** a scripted stdio JSON-RPC client that mimics
   Claude Desktop's message shape, driving a minimal shell/filesystem MCP test server
   through `shield/mcp_proxy.py`. Scripted rather than GUI so the e2e is deterministic.
3. **Mesh service location:** local `shield-backend` for v1; operator-controlled devices
   may enroll against it. No hosted mesh until the tenant-only loop is proven.
4. **Retention:** antibodies 90 days rolling (promoted ones live as long as their
   bundle), bundles 1 year after supersession, audit records 1 year. Tenant-configurable,
   no raw content retained.
5. **Unified ontology:** reuse existing `xb:` v0.4 terms for identity, memory axes,
   action class and control zone; Shield mints no new `xb:` terms. Projection lives in
   `shield/immunity/ontology.py`, and mesh-specific behavior vocabulary stays
   Shield-internal until the ontology owner extends the shared model.
