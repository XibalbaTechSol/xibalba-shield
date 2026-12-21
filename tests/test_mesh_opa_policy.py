"""Phase 3: mesh facts in OPA, matched by Rego, composed by mesh_overlay.

The pure-function tests run everywhere. The OPA-backed tests need the `opa` binary
(the same prerequisite `tests/test_opa_local.py` has) and are skipped without it.
"""

from __future__ import annotations

import shutil
import socket
import subprocess
import time
import urllib.request
from contextlib import contextmanager
from dataclasses import replace

import pytest

from shield.agent_core.registry import AgentRegistry, DeviceContext
from shield.agent_core.router import EventRouter
from shield.immunity.bundle import match_descriptor, rule_matches
from shield.immunity.opa import MeshOpaError, MeshOpaPolicy, MeshRuleProvider
from shield.immunity.policy import mesh_namespace, mesh_overlay
from shield.schemas.events import (
    Activity,
    Decision,
    EventRef,
    PolicyDecision,
    ProcessActivity,
    ProcessInfo,
    RuleRef,
)
from tests.mesh_test_support import bundle, descriptor, rule

OPA_BINARY = shutil.which("opa")
requires_opa = pytest.mark.skipif(OPA_BINARY is None, reason="opa binary not installed")


@contextmanager
def _opa_server():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    process = subprocess.Popen(
        [OPA_BINARY, "run", "--server", "--addr", f"127.0.0.1:{port}"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"opa exited early ({process.returncode})")
            try:
                with urllib.request.urlopen(url + "/health", timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise TimeoutError("opa did not become healthy")
        yield url
    finally:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


@pytest.fixture
def opa_url():
    with _opa_server() as url:
        yield url


@pytest.fixture
def policy(opa_url):
    return MeshOpaPolicy(opa_url)


# --- pure helpers -----------------------------------------------------------------------


def test_mesh_namespace_places_facts_under_the_bundles_root():
    assert mesh_namespace(bundle()) == "shield.mesh.bundles.bnd_0001"


def test_install_rejects_duplicate_bundle_ids():
    # Raised before any HTTP request, so no OPA is needed.
    policy = MeshOpaPolicy("http://127.0.0.1:1")
    with pytest.raises(ValueError, match="duplicate"):
        policy.install([bundle(), bundle()])


def test_url_must_be_http():
    with pytest.raises(ValueError):
        MeshOpaPolicy("file:///etc/passwd")


# --- real OPA ---------------------------------------------------------------------------


@requires_opa
def test_empty_install_matches_nothing(policy):
    policy.install([])
    assert policy.installed_bundle_ids == frozenset()
    assert policy.match(descriptor().to_dict()) is None


@requires_opa
@pytest.mark.parametrize(
    "match, expect",
    [
        ({"behavior_class": "reverse_shell"}, True),
        ({"behavior_class": "exfiltration"}, False),
        ({"capabilities_all": ("spawn_shell",)}, True),
        ({"capabilities_all": ("write_sensitive",)}, False),
        ({"target_classes_all": ("system_binary",)}, True),
        ({"target_classes_all": ("credential_store",)}, False),
        ({"agent_kind": "mcp_tool"}, True),
        ({"agent_kind": "browser_agent"}, False),
        ({"tool_class": "shell"}, True),
        ({"tool_class": "browser"}, False),
        ({"taint_source": "untrusted_web"}, True),
        ({"taint_source": "user_input"}, False),
        ({"taint_sink": "tool_exec"}, True),
        ({"taint_sink": "file_write"}, False),
        ({"dest_class": "unknown_infra"}, True),
        ({"dest_class": "local_resource"}, False),
    ],
)
def test_rego_matching_agrees_with_python(policy, match, expect):
    rule_value = rule(rule_id="mesh-r-aaaa", match=match)
    policy.install([bundle(rules=(rule_value,))])
    python_match = rule_matches(rule_value, descriptor())
    assert python_match is expect
    assert (policy.match(descriptor().to_dict()) is not None) is expect


@requires_opa
def test_multiple_criteria_must_all_hold(policy):
    rule_value = rule(
        rule_id="mesh-r-aaaa",
        match={"behavior_class": "reverse_shell", "agent_kind": "browser_agent"},
    )
    policy.install([bundle(rules=(rule_value,))])
    assert policy.match(descriptor().to_dict()) is None


@requires_opa
def test_overlay_prefers_severity_then_confidence(policy):
    low = rule(rule_id="mesh-r-aaaa", severity="high", confidence=0.9)
    top = rule(rule_id="mesh-r-bbbb", severity="critical", confidence=0.1)
    policy.install([bundle(rules=(low, top))])
    assert policy.match(descriptor().to_dict()).rule_id == "mesh-r-bbbb"

    policy.install([bundle(rules=(replace(top, severity="high", confidence=0.2), low))])
    assert policy.match(descriptor().to_dict()).rule_id == "mesh-r-aaaa"


@requires_opa
def test_overlay_breaks_an_exact_tie_deterministically(policy):
    second = rule(rule_id="mesh-r-bbbb")
    first = rule(rule_id="mesh-r-aaaa")
    policy.install([bundle(rules=(second, first))])
    assert policy.match(descriptor().to_dict()).rule_id == "mesh-r-aaaa"


@requires_opa
def test_install_prunes_retracted_bundles(policy):
    older = bundle(version=1, rules=(rule(rule_id="mesh-r-aaaa"),))
    newer = bundle(version=2, rules=(rule(rule_id="mesh-r-bbbb"),))
    policy.install([older, newer])
    assert policy.installed_bundle_ids == {older.bundle_id, newer.bundle_id}
    policy.install([newer])
    assert policy.installed_bundle_ids == {newer.bundle_id}
    match = policy.match(descriptor().to_dict())
    assert match.rule_id == "mesh-r-bbbb"
    assert policy.rule(match).rule_id == "mesh-r-bbbb"


@requires_opa
def test_matched_rule_still_cannot_allow(policy):
    contain = rule(rule_id="mesh-r-aaaa", action="contain", severity="critical")
    policy.install([bundle(rules=(contain,))])
    base = PolicyDecision(
        device_id="dev-1",
        event_ref=EventRef(klass="process_activity", event_id="evt-1"),
        rule=RuleRef(rule_id="base", name="Base", version="1"),
        decision=Decision(action="allow", reason="base", severity="low", tier="tier1"),
    )
    out = mesh_overlay(base, policy.rule(policy.match(descriptor().to_dict())))
    assert out.decision.action == "escalate"
    assert "MESH_CONTAIN_DEFERRED" in out.decision.reason


@requires_opa
def test_provider_returns_the_typed_rule_with_provenance(policy):
    installed = rule(rule_id="mesh-r-aaaa")
    installed_bundle = bundle(rules=(installed,))
    policy.install([installed_bundle])
    provider = MeshRuleProvider(policy, lambda _event: descriptor().to_dict())
    matched = provider(object())
    assert matched is not None and matched.rule == installed
    assert matched.rule.provenance == installed.provenance
    assert matched.context is not None and matched.context.bundle_id == installed_bundle.bundle_id


@requires_opa
def test_provider_without_a_descriptor_returns_none(policy):
    policy.install([bundle()])
    assert MeshRuleProvider(policy, lambda _event: None)(object()) is None


@requires_opa
def test_router_applies_the_opa_matched_rule(policy):
    policy.install([bundle(rules=(rule(rule_id="mesh-r-aaaa", action="observe"),))])
    provider = MeshRuleProvider(policy, lambda _event: descriptor().to_dict())

    class _Engine:
        def evaluate(self, _event, _ctx):
            return PolicyDecision(
                device_id="dev-1",
                event_ref=EventRef(klass="process_activity", event_id="evt-1"),
                rule=RuleRef(rule_id="base", name="Base", version="1"),
                decision=Decision(action="allow", reason="base", severity="low", tier="tier1"),
            )

    router = EventRouter(
        device=DeviceContext(device_id="dev-1", tenant_id="t", device_role="workstation"),
        registry=AgentRegistry(),
        policy_engine=_Engine(),
        mesh_rule_provider=provider,
    )
    event = ProcessActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=1, name="proc", cmdline="nc -l 1"),
        activity=Activity(type="process_exec"),
    )
    decision = router.handle(event)
    assert decision.decision.action == "log_only"
    assert decision.decision.reason.startswith("MESH_OBSERVE:")


@requires_opa
def test_match_fails_closed_when_opa_is_unreachable():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    policy = MeshOpaPolicy(f"http://127.0.0.1:{port}", timeout_seconds=0.5)
    with pytest.raises(MeshOpaError):
        policy.match(descriptor().to_dict())


@requires_opa
def test_parity_with_python_best_rule_selection(policy):
    """With one bundle, OPA's winner equals match_descriptor's winner (no ties)."""
    rules = (
        rule(rule_id="mesh-r-aaaa", severity="low", confidence=0.1),
        rule(rule_id="mesh-r-bbbb", severity="critical", confidence=0.2),
        rule(rule_id="mesh-r-cccc", severity="medium", confidence=0.9, match={"agent_kind": "browser_agent"}),
    )
    immunity = bundle(rules=rules)
    policy.install([immunity])
    match = policy.match(descriptor().to_dict())
    assert match.rule_id == match_descriptor(descriptor(), immunity).rule_id
