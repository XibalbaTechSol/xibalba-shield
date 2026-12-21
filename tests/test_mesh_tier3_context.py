"""Mesh-informed Tier 3: herd context annotates an escalation, never governs it.

The mesh context is content-free by construction (classes and counts from a verified
bundle). These tests pin three things: what it may carry, that it reaches the Tier-3
envelope only when a mesh rule matched, and that a Tier-3 backend receiving it still
obeys the same caps, kill switch and shadow/enforce mode.
"""

from __future__ import annotations

import json
import time

import pytest

from shield.agent_core.registry import AgentRegistry, DeviceContext
from shield.agent_core.router import EventRouter
from shield.agent_core.tier3_consumer import Tier3Consumer
from shield.agent_core.tier3_evidence import build_evidence
from shield.immunity.policy import MeshRuleMatch, mesh_context_for_rule
from shield.schemas.antibody import AntibodySchemaError, MeshContext, find_forbidden_content
from shield.schemas.events import (
    Activity,
    Decision,
    EscalationRequest,
    EscalationResponse,
    EventRef,
    PolicyDecision,
    ProcessActivity,
    ProcessInfo,
    RuleRef,
)
from tests.mesh_test_support import rule

MESH_CONTEXT_KEYS = {
    "bundle_id",
    "rule_id",
    "behavior_class",
    "reporter_count",
    "tenant_count",
    "sources",
    "cluster_mode",
    "bundle_retracted",
    "bundle_expired",
}


# --- fixtures ---------------------------------------------------------------------


def _event(pid: int = 42) -> ProcessActivity:
    # Deliberately content-bearing: none of it may reach the mesh context.
    return ProcessActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=pid, name="secret-proc", cmdline="curl --token hunter2"),
        activity=Activity(type="process_exec"),
    )


class _Engine:
    def __init__(self, action: str = "escalate") -> None:
        self.action = action

    def evaluate(self, event, context) -> PolicyDecision:
        return PolicyDecision(
            device_id="dev-1",
            event_ref=EventRef(klass="process_activity", event_id="evt-1"),
            rule=RuleRef(rule_id="base-rule", name="Base", version="1"),
            decision=Decision(self.action, reason="base reason", tier="tier1"),
        )


def _context(**overrides) -> MeshContext:
    values = {
        "bundle_id": "bnd-0001",
        "rule_id": "mesh-r-0001",
        "behavior_class": "reverse_shell",
        "reporter_count": 3,
        "tenant_count": 1,
        "sources": ("tier1",),
        "cluster_mode": "exact",
    }
    values.update(overrides)
    return MeshContext(**values)


def _provider(*, context: MeshContext | None = None):
    matched = rule()
    return lambda _event: MeshRuleMatch(matched, context if context is not None else _context())


def _router(*, mesh_provider=None, tier3_backend=None, tier3_sink=None, engine=None, **kwargs):
    return EventRouter(
        device=DeviceContext(device_id="dev-1", tenant_id="tenant-1", device_role="workstation"),
        registry=AgentRegistry(),
        policy_engine=engine or _Engine(),
        mesh_rule_provider=mesh_provider,
        tier3_backend=tier3_backend,
        tier3_sink=tier3_sink,
        **kwargs,
    )


class _CapturingBackend:
    def __init__(self, verdict: str = "uncertain") -> None:
        self.verdict = verdict
        self.requests: list[EscalationRequest] = []

    def adjudicate(self, request: EscalationRequest) -> EscalationResponse:
        self.requests.append(request)
        return EscalationResponse(Decision("contain", tier="tier3"), verdict=self.verdict)


class _Broker:
    def __init__(self) -> None:
        self.resumed: list[int] = []

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)

    def contain(self, pid: int):
        return type(
            "Result", (), {"action": "freeze", "method": "test", "completed": True, "escalated": False, "error": None}
        )()


def _wait_for(predicate, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return False


def _summary(decision: PolicyDecision) -> tuple:
    return (
        decision.decision.action,
        decision.decision.reason,
        decision.decision.severity,
        tuple(decision.decision.evidence),
    )


# --- the context vocabulary -------------------------------------------------------


def test_mesh_context_is_class_only_and_content_free():
    context = mesh_context_for_rule(
        rule(), bundle_id="bnd-0001", cluster_mode="exact", bundle_retracted=True, bundle_expired=True
    )
    payload = context.to_dict()
    assert set(payload) == MESH_CONTEXT_KEYS
    assert find_forbidden_content(payload) == []
    assert payload["bundle_id"] == "bnd-0001"
    assert payload["rule_id"] == "mesh-r-0001"
    assert payload["behavior_class"] == "reverse_shell"
    assert payload["reporter_count"] == 3
    assert payload["bundle_retracted"] is True and payload["bundle_expired"] is True


@pytest.mark.parametrize(
    "overrides",
    [
        {"bundle_id": "not-a-bundle"},
        {"rule_id": "not-a-rule"},
        {"behavior_name": "nope"},
        {"behavior_class": "definitely_not_a_class"},
        {"reporter_count": -1},
        {"reporter_count": True},
        {"tenant_count": "3"},
        {"sources": ("tier1", "tier1")},
        {"sources": ("http://evil.example",)},
        {"cluster_mode": "magic"},
        {"bundle_expired": "yes"},
    ],
)
def test_mesh_context_rejects_non_vocabulary_values(overrides):
    if "behavior_name" in overrides:  # not a MeshContext field at all
        with pytest.raises(TypeError):
            MeshContext(**overrides)
        return
    with pytest.raises(AntibodySchemaError):
        MeshContext(**overrides)


# --- router populates it only from the mesh path -----------------------------------


def test_router_attaches_class_only_context_to_the_tier3_request():
    backend = _CapturingBackend()
    router = _router(mesh_provider=_provider(), tier3_backend=backend)
    router.handle(_event())
    assert _wait_for(lambda: bool(backend.requests))
    request = backend.requests[0]
    assert request.mesh_context is not None
    payload = request.mesh_context.to_dict()
    assert payload["bundle_id"] == "bnd-0001"
    assert payload["cluster_mode"] == "exact"
    # No event content, no identifiers, no free text.
    blob = json.dumps(payload)
    for leak in ("secret-proc", "hunter2", "curl", "dev-1", "tenant-1", "42"):
        assert leak not in blob


def test_mesh_disabled_leaves_the_context_absent():
    backend = _CapturingBackend()
    router = _router(mesh_provider=None, tier3_backend=backend)
    router.handle(_event())
    assert _wait_for(lambda: bool(backend.requests))
    assert backend.requests[0].mesh_context is None


def test_legacy_bare_rule_provider_still_yields_context():
    backend = _CapturingBackend()
    router = _router(mesh_provider=lambda _event: rule(), tier3_backend=backend)
    router.handle(_event())
    assert _wait_for(lambda: bool(backend.requests))
    context = backend.requests[0].mesh_context
    assert context is not None
    assert context.rule_id == "mesh-r-0001"
    assert context.behavior_class == "reverse_shell"
    assert context.reporter_count == 3
    assert context.bundle_id is None  # a bare rule carries no bundle identity
    assert context.cluster_mode == "unknown"


def test_router_survives_a_provider_without_context():
    backend = _CapturingBackend()
    router = _router(mesh_provider=lambda _event: MeshRuleMatch(rule(), None), tier3_backend=backend)
    router.handle(_event())
    assert _wait_for(lambda: bool(backend.requests))
    assert backend.requests[0].mesh_context is not None


def test_a_broken_provider_annotates_nothing_and_keeps_tier1():
    def boom(_event):
        raise RuntimeError("bundle exploded")

    backend = _CapturingBackend()
    router = _router(mesh_provider=boom, tier3_backend=backend, engine=_Engine("escalate"))
    router.handle(_event())
    assert _wait_for(lambda: bool(backend.requests))
    assert backend.requests[0].mesh_context is None


# --- invariants: context never changes authority ----------------------------------


def test_mesh_context_does_not_change_the_local_decision():
    with_context = _router(mesh_provider=_provider())
    without_context = _router(mesh_provider=lambda _event: rule())
    assert _summary(with_context.handle(_event())) == _summary(without_context.handle(_event()))


def test_mesh_context_cannot_bypass_the_tier3_kill_switch(tmp_path):
    flag = tmp_path / "disable"
    flag.touch()
    broker = _Broker()
    consumer = Tier3Consumer(tmp_path / "tier3.db", mode="enforce", action_broker=broker, disabled_flag_path=flag)
    backend = _CapturingBackend(verdict="release")
    router = _router(mesh_provider=_provider(), tier3_backend=backend, tier3_sink=consumer.apply)

    router.handle(_event())
    assert _wait_for(lambda: consumer.recorded_count() == 1)
    assert backend.requests[0].mesh_context is not None
    assert broker.resumed == []


def test_mesh_context_cannot_bypass_the_tier3_action_cap(tmp_path):
    broker = _Broker()
    consumer = Tier3Consumer(
        tmp_path / "tier3.db", mode="enforce", action_broker=broker, max_actions_per_window=1
    )
    reasons: list[str] = []
    backend = _CapturingBackend(verdict="release")
    router = _router(
        mesh_provider=_provider(),
        tier3_backend=backend,
        tier3_sink=lambda response: reasons.append(consumer.apply(response).reason),
    )

    router.handle(_event())
    router.handle(_event())
    assert _wait_for(lambda: len(reasons) == 2)
    # One adjudication consumes the single action slot; the other is capped.
    assert sorted(reasons) == ["release requires verified process identity", "tier3_action_cap"]
    assert broker.resumed == []


def test_mesh_context_does_not_switch_shadow_to_enforce(tmp_path):
    broker = _Broker()
    consumer = Tier3Consumer(tmp_path / "tier3.db", mode="shadow", action_broker=broker)
    outcomes = []
    backend = _CapturingBackend(verdict="release")
    router = _router(
        mesh_provider=_provider(),
        tier3_backend=backend,
        tier3_sink=lambda response: outcomes.append(consumer.apply(response)),
    )

    router.handle(_event())
    assert _wait_for(lambda: len(outcomes) == 1)
    assert outcomes[0].applied is False
    assert broker.resumed == []


def test_mesh_context_cannot_turn_confirm_into_a_release(tmp_path):
    broker = _Broker()
    consumer = Tier3Consumer(tmp_path / "tier3.db", mode="enforce", action_broker=broker)
    backend = _CapturingBackend(verdict="confirm")
    router = _router(mesh_provider=_provider(), tier3_backend=backend, tier3_sink=consumer.apply)

    router.handle(_event())
    assert _wait_for(lambda: consumer.recorded_count() == 1)
    assert broker.resumed == []


# --- evidence boundary ------------------------------------------------------------


def _request(context: MeshContext | None) -> EscalationRequest:
    return EscalationRequest(
        event=_event(),
        tier1_decision=Decision(action="escalate", tier="tier1"),
        tier2_decision=Decision(action="escalate", tier="tier2_unresolved"),
        reason="still uncertain",
        mesh_context=context,
    )


def test_evidence_carries_mesh_context_as_an_allowlisted_block():
    evidence = build_evidence(_request(_context()))
    assert set(evidence["mesh_context"]) == MESH_CONTEXT_KEYS
    assert find_forbidden_content(evidence["mesh_context"]) == []
    assert evidence["mesh_context"]["bundle_id"] == "bnd-0001"


def test_evidence_omits_mesh_context_when_absent():
    assert "mesh_context" not in build_evidence(_request(None))


def test_evidence_drops_a_content_bearing_mesh_block():
    context = _context()

    class _Leaky:
        # Duck-typed stand-in: the builder must not trust the object's shape.
        bundle_id = "bnd-0001"
        rule_id = "mesh-r-0001"
        behavior_class = "reverse_shell"
        reporter_count = 3
        tenant_count = 1
        sources = ("tier1",)
        cluster_mode = "exact"
        bundle_retracted = False
        bundle_expired = False
        extra = "http://evil.example/path"

    assert "mesh_context" in build_evidence(_request(context))
    # An allowlist means unknown fields are omitted, not forwarded.
    evidence = build_evidence(_request(_Leaky()))
    assert "extra" not in evidence["mesh_context"]
