"""
Canonical event shapes — spec/xibalba-shield-v1.md §5, in the parent `integrity-core` repo.

OCSF-style JSON, chosen there for SIEM/SOAR portability. These are the canonical shapes; per
that spec, a package implementing them MUST NOT rename fields — the same discipline
`docs/INTERFACE_CONTRACT.md` already applies to the BCC commitment shape in the parent repo.

Every class here is a real, tested normalization target — nothing about the schemas themselves
is `[PLANNED]`. What IS still `[PLANNED]` is the sensor that produces real instances of them
(see `shield/sensors/`).
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

# The mesh context is part of the escalation envelope, but its vocabulary is owned by
# the mesh schema module. The dependency is one-way: antibody never imports events.
from .antibody import MeshContext


# Tier 3 adjudication vocabulary. Deliberately separate from Decision.action (the in-path
# enforcement vocabulary gate_daemon.py collapses): adding "release" there would change every
# exhaustive handler. Adjudication verdicts stay out of enforcement vocabulary.
Tier3Verdict = Literal["release", "confirm", "uncertain"]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canonical_invocation_id(value: str) -> str:
    parsed = uuid.UUID(value)
    canonical = str(parsed)
    if value != canonical or parsed.int == 0:
        raise ValueError("invocation_id must be a non-nil lowercase canonical UUID")
    return canonical


@dataclass
class Activity:
    type: str
    severity: Literal["low", "medium", "high", "critical"] = "low"
    outcome: str = "success"


@dataclass
class ProcessInfo:
    pid: int
    name: str
    exe_path: str = ""
    cmdline: str = ""
    hash_sha256: str = ""
    ppid: int = 0
    parent_name: str = ""
    # Process-tree-stable identity for witness lineage (spec: shield-observation-reconciliation §Phase 0).
    # start_time: process start time in NANOSECONDS since boot (CLOCK_BOOTTIME). With pid it
    #   disambiguates pid reuse so a tree rooted at an attributed agent process is not conflated with a
    #   later unrelated process reusing that pid.
    # cgroup_id: the kernel cgroup id (u64) -- the namespace-stable tree anchor for containerized agents
    #   whose ppid chains cross a pid namespace. Preferred over the `cgroup` path for matching.
    # cgroup: the human-readable cgroup path; best-effort context, NOT the matching key.
    # 0 / "" = unknown.
    #
    # Capture quality differs BY SOURCE:
    #  - eBPF exec probe (the real sensor): start_time and cgroup_id are read RACE-FREE inside the
    #    kernel at exec (task->start_boottime, bpf_get_current_cgroup_id()), so they cannot be
    #    corrupted by pid reuse. The `cgroup` path is still enriched best-effort from /proc afterward.
    #  - Non-BPF sources (dev/windows) and the /proc fallback: best-effort, read after the fact, so a
    #    short-lived process can yield unknown or (if its pid was reused) a wrong value. The /proc path
    #    normalizes field-22 clock ticks to ns (ticks * 1e9 / CLK_TCK) so values are comparable across
    #    sources; cgroup_id there comes from the cgroup dir's inode (st_ino), 0 if unresolved.
    start_time: int = 0
    cgroup: str = ""
    cgroup_id: int = 0


@dataclass
class ProcessActivity:
    """§5.1"""

    device_id: str
    process: ProcessInfo
    activity: Activity
    tenant_id: str = ""
    time: str = field(default_factory=_now_iso)
    # Provenance: "observed" for real sensors; synthetic generators must set
    # source="simulated"/"demo" and synthetic=True so payloads self-label.
    source: str = "observed"
    synthetic: bool = False
    klass: str = field(default="process_activity", init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.klass,
            "time": self.time,
            "device_id": self.device_id,
            "source": self.source,
            "synthetic": self.synthetic,
            "tenant_id": self.tenant_id,
            "process": vars(self.process),
            "activity": vars(self.activity),
        }


@dataclass
class FileInfo:
    path: str
    name: str
    ext: str = ""
    type: str = "file"


@dataclass
class FileActivity:
    """§5.2"""

    device_id: str
    process: ProcessInfo
    file: FileInfo
    activity: Activity
    time: str = field(default_factory=_now_iso)
    source: str = "observed"
    synthetic: bool = False
    klass: str = field(default="file_activity", init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.klass,
            "time": self.time,
            "device_id": self.device_id,
            "source": self.source,
            "synthetic": self.synthetic,
            "process": {"pid": self.process.pid, "name": self.process.name},
            "file": vars(self.file),
            "activity": vars(self.activity),
        }


@dataclass
class NetworkFlowInfo:
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    protocol: str = "tcp"
    direction: Literal["inbound", "outbound"] = "outbound"


@dataclass
class DnsInfo:
    query_name: str = ""
    resolved_ips: list[str] = field(default_factory=list)


@dataclass
class NetworkFlow:
    """§5.3"""

    device_id: str
    process: ProcessInfo
    flow: NetworkFlowInfo
    activity: Activity
    dns: DnsInfo = field(default_factory=DnsInfo)
    time: str = field(default_factory=_now_iso)
    source: str = "observed"
    synthetic: bool = False
    klass: str = field(default="network_flow", init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.klass,
            "time": self.time,
            "device_id": self.device_id,
            "source": self.source,
            "synthetic": self.synthetic,
            "process": {"pid": self.process.pid, "name": self.process.name},
            "flow": vars(self.flow),
            "activity": vars(self.activity),
            "dns": vars(self.dns),
        }


@dataclass
class AgentInfo:
    agent_id: str
    name: str = ""
    type: str = "llm_tool"
    owner_user_id: str = ""
    workload_id: str = ""


@dataclass
class AgentContext:
    data_sources: list[str] = field(default_factory=list)
    tools_called: list[str] = field(default_factory=list)
    model_endpoint: str = ""


@dataclass
class AgentActivity:
    type: str
    risk_level: Literal["low", "medium", "high", "critical"] = "low"
    policy_violation: bool = False


@dataclass
class AgentEvent:
    """§5.4 — a discovered/observed AI agent or tool boundary crossing."""

    device_id: str
    agent: AgentInfo
    context: AgentContext
    activity: AgentActivity
    invocation_id: str | None = None
    time: str = field(default_factory=_now_iso)
    source: str = "observed"
    synthetic: bool = False
    klass: str = field(default="agent_event", init=False)

    def __post_init__(self) -> None:
        if self.invocation_id is not None:
            self.invocation_id = _canonical_invocation_id(self.invocation_id)

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.klass,
            "time": self.time,
            "device_id": self.device_id,
            "source": self.source,
            "synthetic": self.synthetic,
            "agent": vars(self.agent),
            "context": vars(self.context),
            "activity": vars(self.activity),
            "invocation_id": self.invocation_id,
        }


@dataclass
class EventRef:
    klass: str
    event_id: str


@dataclass
class RuleRef:
    rule_id: str
    name: str
    version: str


@dataclass
class PolicyRef:
    version: str = ""
    hash: str = ""


@dataclass
class Decision:
    action: Literal["allow", "deny", "contain", "log_only", "escalate"]
    reason: str = ""
    severity: Literal["low", "medium", "high", "critical"] = "low"
    # docs/archive/2026-08/2026-08-18-a2a-escalation-schema-proposal.md: which tier actually produced
    # this action, so an exported/audited/SIEM-consumed decision is self-describing rather
    # than requiring log correlation to reconstruct whether Tier 1 resolved it, Tier 2 revised
    # it, or Tier 2 was asked and remained unable to resolve it (see `router.py`'s handle()).
    # Default "tier1" matches existing behavior for any pre-existing Decision(...) call site
    # that doesn't set this explicitly -- Tier 1 is the first evaluator every event sees.
    # "tier3" means the decision was produced or revised by Tier 3 cloud adjudication.
    # No code sets it yet: the Tier 3 backend does not exist, so this is vocabulary only.
    tier: Literal["tier1", "tier2", "tier2_unresolved", "tier3"] = "tier1"
    confidence: float = 1.0
    risk_score: float = 0.0
    human_required: bool = False
    evidence: list[str] = field(default_factory=list)


@dataclass
class ExportStatus:
    attempted: bool = False
    event_exported: bool = False
    decision_exported: bool = False
    authorized: bool | None = None
    reason: str = ""
    verification_token: str | None = None
    batch_index: int | None = None
    agent_id: str | None = None
    nonce: int | None = None
    intended_state_hash: str | None = None
    invocation_id: str | None = None


@dataclass
class PolicyDecision:
    """§5.5 — what the Policy Engine (shield/policy_engine) produces for EVERY evaluation,
    not just denials. This is what shield/integrity_exporter turns into a signed BCC
    commitment (§4.5)."""

    device_id: str
    event_ref: EventRef
    rule: RuleRef
    decision: Decision
    invocation_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    policy: PolicyRef = field(default_factory=PolicyRef)
    export: ExportStatus = field(default_factory=ExportStatus)
    time: str = field(default_factory=_now_iso)
    source: str = "observed"
    synthetic: bool = False
    klass: str = field(default="policy_decision", init=False)

    def __post_init__(self) -> None:
        self.invocation_id = _canonical_invocation_id(self.invocation_id)

    def to_dict(self) -> dict[str, Any]:
        out = {
            "class": self.klass,
            "time": self.time,
            "device_id": self.device_id,
            "source": self.source,
            "synthetic": self.synthetic,
            "invocation_id": self.invocation_id,
            # §5.5's canonical shape names this field "class", but the Python attribute is
            # `klass` (a bare `class` attribute isn't legal) -- vars() would emit the wrong
            # wire key here, the same reason the top-level classes below map `self.klass` to
            # "class" explicitly instead of using vars() for themselves.
            "event_ref": {"class": self.event_ref.klass, "event_id": self.event_ref.event_id},
            "rule": vars(self.rule),
            "decision": vars(self.decision),
        }
        if self.policy.version or self.policy.hash:
            out["policy"] = vars(self.policy)
        if self.export.attempted or self.export.reason:
            out["export"] = vars(self.export)
        return out


@dataclass
class EnforcementOutcome:
    """What actually happened when a PolicyDecision's chosen action was carried out --
    distinct from PolicyDecision itself, which only records what was DECIDED.

    Forward-link counterpart to PolicyDecision.event_ref: keyed by the same `event_id` that
    decision already carries backward to its triggering event, so no new id scheme is needed
    to join "this decision" to "what happened when we tried to enforce it".

    Mirrors ActionBroker.contain()'s existing ActionResult (agent_core/action_broker.py) --
    that data was already being computed, just logged and discarded by router.py's
    EventRouter.handle() rather than persisted. This dataclass is the persisted shape of the
    same information, not new data collection.
    """

    event_id: str
    device_id: str
    action: str
    completed: bool
    escalated: bool = False
    error: str | None = None
    agent_id: str | None = None
    # Commissioning-ladder instrumentation (2026-11-05). Both default to None, meaning "not
    # measured", never zero -- a consumer must not treat a missing value as a fast one.
    #
    # handle_to_contain_ms: monotonic milliseconds from EventRouter.handle() entry to the
    # moment ActionBroker.contain() returned. It covers policy evaluation, any Tier-2 SLM
    # call, and the freeze itself. It is NOT sensor-event-to-freeze: event timestamps are
    # whole-second (see _now_iso), so a millisecond figure from the kernel event would be
    # fabricated. True end-to-end time-to-contain needs sub-second sensor timestamps
    # ([PLANNED]).
    handle_to_contain_ms: float | None = None
    # resumes_event_id: set only on action == "resume". Names the event_id of the earlier
    # contain outcome an operator reversed, which is what a false-freeze rate is built from.
    resumes_event_id: str | None = None
    # pid the action targeted, so a device-side tool can list what is frozen and undo it.
    pid: int | None = None
    time: str = field(default_factory=_now_iso)
    klass: str = field(default="enforcement_outcome", init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "class": self.klass,
            "time": self.time,
            "event_id": self.event_id,
            "device_id": self.device_id,
            "agent_id": self.agent_id,
            "action": self.action,
            "completed": self.completed,
            "escalated": self.escalated,
            "error": self.error,
            "handle_to_contain_ms": self.handle_to_contain_ms,
            "resumes_event_id": self.resumes_event_id,
            "pid": self.pid,
        }


@dataclass
class EscalationRequest:
    """docs/archive/2026-08/2026-08-18-a2a-escalation-schema-proposal.md — what a Tier-2-still-
    uncertain event would carry if it escalated to Tier 3. This is vocabulary only: no Tier3Backend
    exists yet, and router.py still fails closed to contain ("no Tier 3 configured"). Carries the FULL
    decision trail (Tier 1's original decision, Tier 2's revision), not just the final
    outcome — an auditor or a future cloud model needs to see what already ran and what
    each tier concluded, not just "still escalate"."""

    event: Any  # NormalizedEvent (Any to avoid a forward-reference cycle with events below)
    tier1_decision: Decision
    tier2_decision: Decision
    reason: str = ""
    time: str = field(default_factory=_now_iso)
    # Herd context from a matched immunity-bundle rule, or None when the mesh is not
    # configured. Content-free by construction (see MeshContext). It annotates the
    # escalation only: it is never an input to a cap, kill switch, verdict or mode.
    mesh_context: MeshContext | None = None


@dataclass
class EscalationResponse:
    """Mirrors PolicyDecision's decision-bearing shape closely enough that a Tier-3 backend could
    be a drop-in `evaluate()`-shaped call, the same convention `shield/agent_core/slm_backend.py`'s
    `SlmBackend` protocol already establishes for Tier 2 (`evaluate(event, ctx) -> PolicyDecision`).

    This is vocabulary only: no Tier3Backend exists yet, and router.py still fails closed to
    contain ("no Tier 3 configured").

    `verdict` is the Tier 3 adjudication outcome. It defaults to "uncertain" on purpose: a
    response that never set a verdict must fail closed and never read as "release".
    Tier 3 is designed to run after local containment, off the blocking path. Nothing here
    computes AIS; Tier 3 is not intended to approximate it."""

    decision: Decision
    reason: str = ""
    time: str = field(default_factory=_now_iso)
    verdict: Tier3Verdict = "uncertain"


# §5.6 — security-event intent_type namespace. Extends BCC Commitment.intent_type the same
# way healthcare/financial types do (protocol spec §21.2) — zero schema change required,
# the field already accepts any string.
INTENT_TYPES = {
    "shadow_agent_detected": "An unregistered agent/tool was discovered",
    "agent_contained": "An agent process was contained/terminated by policy",
    "connection_blocked": "An outbound connection was denied",
    "guardrail_denied": "An LLM/agent boundary hook denied an inference or tool call",
    "phi_access_attempt": "A PHI-bearing resource was accessed or an access was attempted",
    "device_posture_change": "A device's risk posture crossed a policy-relevant threshold",
}

NormalizedEvent = ProcessActivity | FileActivity | NetworkFlow | AgentEvent
