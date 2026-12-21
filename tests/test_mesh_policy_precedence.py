"""Phase 3 tests: mesh rules compose with the cascade and can never weaken it."""

from __future__ import annotations

from copy import deepcopy
from dataclasses import replace

import pytest

from shield.agent_core.registry import AgentRegistry, DeviceContext
from shield.agent_core.router import EventRouter
from shield.immunity.policy import bundle_facts, mesh_namespace, mesh_overlay
from shield.schemas.events import (
    Activity,
    Decision,
    EventRef,
    PolicyDecision,
    ProcessActivity,
    ProcessInfo,
    RuleRef,
)
from tests.mesh_test_support import bundle, rule


def _base(action: str = "allow", severity: str = "low") -> PolicyDecision:
    return PolicyDecision(
        device_id="dev-1",
        event_ref=EventRef(klass="process_activity", event_id="evt-1"),
        rule=RuleRef(rule_id="base-rule", name="Base", version="1"),
        decision=Decision(action=action, reason="base reason", severity=severity, tier="tier1"),
    )


@pytest.mark.parametrize("base_action", ["deny", "contain"])
def test_mesh_never_weakens_an_existing_deny_or_contain(base_action):
    out = mesh_overlay(_base(base_action), rule(action="observe", severity="critical"))
    assert out.decision.action == base_action


def test_mesh_escalates_an_allow():
    out = mesh_overlay(_base("allow"), rule(action="escalate", severity="high"))
    assert out.decision.action == "escalate"
    assert out.decision.reason.startswith("MESH_ESCALATE(")
    assert out.decision.tier == "tier1"
    assert any("mesh rule" in item for item in out.decision.evidence)


def test_mesh_observe_downgrades_only_a_would_be_allow():
    assert mesh_overlay(_base("allow"), rule(action="observe")).decision.action == "log_only"
    assert mesh_overlay(_base("escalate"), rule(action="observe")).decision.action == "escalate"
    assert mesh_overlay(_base("log_only"), rule(action="observe")).decision.action == "log_only"


def test_mesh_contain_rule_is_deferred_to_escalate():
    out = mesh_overlay(_base("allow"), rule(action="contain"))
    assert out.decision.action == "escalate"
    assert "MESH_CONTAIN_DEFERRED" in out.decision.reason


@pytest.mark.parametrize("base_action", ["allow", "log_only", "escalate"])
@pytest.mark.parametrize("rule_action", ["observe", "escalate", "contain"])
def test_mesh_never_produces_allow(base_action, rule_action):
    assert mesh_overlay(_base(base_action), rule(action=rule_action)).decision.action != "allow"


def test_mesh_raises_severity_but_never_lowers_it():
    raised = mesh_overlay(_base("allow", severity="low"), rule(severity="critical"))
    assert raised.decision.severity == "critical"
    kept = mesh_overlay(_base("allow", severity="high"), rule(severity="low"))
    assert kept.decision.severity == "high"


def test_bundle_facts_are_deterministic_and_typeless():
    immunity = bundle()
    facts = bundle_facts(immunity)
    assert facts["bundle_id"] == immunity.bundle_id
    assert facts["version"] == immunity.version
    assert set(facts["rules"]) == {rule.rule_id for rule in immunity.rules}
    assert "signature" not in facts
    assert facts == bundle_facts(immunity)


def test_mesh_namespace_sanitizes_the_bundle_id():
    renamed = replace(bundle(), bundle_id="bnd-abc.def")
    assert mesh_namespace(renamed) == "shield.mesh.bundles.bnd_abc_def"


class _Engine:
    def __init__(self, decision: PolicyDecision):
        self._decision = decision

    def evaluate(self, event, ctx):
        return deepcopy(self._decision)


def _event() -> ProcessActivity:
    return ProcessActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=1, name="proc", cmdline="nc -l 1"),
        activity=Activity(type="process_exec"),
    )


def _router(engine, provider):
    return EventRouter(
        device=DeviceContext(device_id="dev-1", tenant_id="t", device_role="workstation"),
        registry=AgentRegistry(),
        policy_engine=engine,
        mesh_rule_provider=provider,
    )


def test_router_applies_mesh_observe_rule():
    router = _router(_Engine(_base("allow")), lambda event: rule(action="observe"))
    assert router.handle(_event()).decision.action == "log_only"


def test_router_keeps_deny_despite_mesh_escalate():
    router = _router(_Engine(_base("deny")), lambda event: rule(action="escalate"))
    assert router.handle(_event()).decision.action == "deny"


def test_router_survives_a_broken_mesh_provider():
    def boom(event):
        raise RuntimeError("bundle exploded")

    router = _router(_Engine(_base("allow")), boom)
    assert router.handle(_event()).decision.action == "allow"


def test_router_without_mesh_provider_is_unchanged():
    router = _router(_Engine(_base("allow")), None)
    assert router.handle(_event()).decision.action == "allow"
