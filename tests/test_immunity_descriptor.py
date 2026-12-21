"""Phase 1 tests: behavior compiler, simulated backend, consent, and SLM adapter.

The privacy and determinism tests run on the deterministic backend so CI needs no
model weights. The live SLM test skips honestly when `llama_cpp` or the GGUF is absent,
matching the repo's testing convention.
"""

from __future__ import annotations

import logging
import os

import pytest

from shield.agent_core.slm_backend import DescriptorSlmBackend, build_slm_backend
from shield.immunity.consent import ConsentPolicy, pseudonymize_identifier
from shield.immunity.descriptor import DescriptorCompiler, SimulatedDescriptorBackend
from shield.policy_engine.engine import EvaluationContext
from shield.schemas.antibody import (
    Antibody,
    DecisionSummary,
)
from shield.schemas.events import (
    Activity,
    AgentActivity,
    AgentContext,
    AgentEvent,
    AgentInfo,
    DnsInfo,
    FileActivity,
    FileInfo,
    NetworkFlow,
    NetworkFlowInfo,
    ProcessActivity,
    ProcessInfo,
)


def _ctx() -> EvaluationContext:
    return EvaluationContext(tenant_id="tenant-1", device_role="workstation", device_id="dev-1")


def _process(cmdline: str, exe: str = "/usr/bin/sh", parent: str = "") -> ProcessActivity:
    return ProcessActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=4242, name="proc", exe_path=exe, cmdline=cmdline, parent_name=parent),
        activity=Activity(type="process_exec"),
    )


def _file(path: str) -> FileActivity:
    return FileActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=4242, name="proc"),
        file=FileInfo(path=path, name=path.rsplit("/", 1)[-1]),
        activity=Activity(type="file_open"),
    )


def _network(dst_ip: str, dst_port: int) -> NetworkFlow:
    return NetworkFlow(
        device_id="dev-1",
        process=ProcessInfo(pid=4242, name="proc"),
        flow=NetworkFlowInfo(src_ip="10.0.0.9", src_port=51000, dst_ip=dst_ip, dst_port=dst_port),
        activity=Activity(type="network_connect"),
        dns=DnsInfo(query_name="internal.example"),
    )


def _agent(tools=("shell",), data_sources=("https://untrusted.example",), activity_type="tool_call", risk="medium", policy_violation=False) -> AgentEvent:
    return AgentEvent(
        device_id="dev-1",
        agent=AgentInfo(agent_id="agent-1", name="mcp-shell", type="llm_tool"),
        context=AgentContext(tools_called=list(tools), data_sources=list(data_sources), model_endpoint="http://localhost:11434"),
        activity=AgentActivity(type=activity_type, risk_level=risk, policy_violation=policy_violation),
    )


def _compiler(backend=None, **kwargs) -> DescriptorCompiler:
    return DescriptorCompiler(backend or SimulatedDescriptorBackend(), salt_id="tenant-key-7", **kwargs)


# --- simulated backend mapping --------------------------------------------------------


def test_reverse_shell_maps_to_behavior_classes():
    compiled = _compiler().compile(_process("nc -lvnp 9999", exe="/usr/bin/nc"), _ctx())
    assert compiled is not None
    assert compiled.descriptor.behavior_class == "reverse_shell"
    assert "spawn_shell" in compiled.descriptor.capabilities
    assert "system_binary" in compiled.descriptor.target_classes
    assert compiled.advisory_action == "contain"
    assert compiled.synthetic is True
    assert compiled.source == "simulated"


def test_agent_tool_abuse_carries_agent_and_taint_classes():
    compiled = _compiler().compile(_agent(), _ctx())
    assert compiled is not None
    descriptor = compiled.descriptor
    assert descriptor.behavior_class == "prompt_injection"
    assert descriptor.agent.tool_class == "shell"
    assert descriptor.agent.kind == "mcp_tool"
    assert descriptor.agent.model_class == "local"
    assert descriptor.taint.source == "untrusted_web"
    assert descriptor.taint.sink == "tool_exec"


def test_sensitive_file_read_maps_to_credential_access():
    compiled = _compiler().compile(_file("/home/u/.ssh/id_rsa"), _ctx())
    assert compiled is not None
    assert compiled.descriptor.behavior_class == "credential_access"
    assert "ssh_keyring" in compiled.descriptor.target_classes
    assert compiled.advisory_action == "contain"


def test_network_flow_classifies_without_emitting_address():
    compiled = _compiler().compile(_network("93.184.216.34", 4444), _ctx())
    assert compiled is not None
    assert compiled.descriptor.flow.dest_class == "unknown_infra"
    assert compiled.descriptor.flow.port_class == "nonstandard"
    assert "93.184.216.34" not in compiled.descriptor.canonical_bytes().decode()
    assert "4444" not in compiled.descriptor.canonical_bytes().decode()


def test_unknown_process_fails_closed():
    compiled = _compiler().compile(_process("mystery-binary --flag"), _ctx())
    assert compiled is not None
    assert compiled.descriptor.behavior_class == "unknown_activity"
    assert compiled.advisory_action == "escalate"
    assert compiled.confidence < 0.7


# --- privacy --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("event", "artifacts"),
    [
        (_process("nc -lvnp 9999", exe="/usr/bin/nc"), ("nc -lvnp 9999", "/usr/bin/nc")),
        (_file("/home/u/.ssh/id_rsa"), ("/home/u/.ssh/id_rsa", "id_rsa")),
        (_network("203.0.113.5", 4444), ("203.0.113.5", "4444", "internal.example")),
        (_agent(), ("https://untrusted.example", "untrusted.example", "localhost:11434")),
    ],
)
def test_compiled_descriptor_never_carries_raw_artifacts(event, artifacts):
    compiled = _compiler().compile(event, _ctx())
    assert compiled is not None
    serialized = compiled.descriptor.canonical_bytes().decode("utf-8")
    for artifact in artifacts:
        assert artifact not in serialized


def test_compilation_is_deterministic_across_twenty_runs():
    compiler = _compiler()
    event = _agent()
    hashes = {compiler.compile(event, _ctx()).descriptor.descriptor_hash() for _ in range(20)}
    assert len(hashes) == 1


# --- compiler failure posture ---------------------------------------------------------


class _BoomBackend:
    source = "test"

    def compile_descriptor(self, event, ctx):
        raise RuntimeError("raw /etc/passwd leaked in message")


class _RawClassBackend:
    source = "test"

    def compile_descriptor(self, event, ctx):
        return {
            "descriptor": {
                "behavior_class": "/etc/passwd",
                "capabilities": [],
                "target_classes": [],
                "lineage_shape": [],
            },
            "action": "CONTAIN",
            "confidence": 0.9,
        }


class _UnfilteredPrivacyBackend:
    source = "test"

    def compile_descriptor(self, event, ctx):
        return {
            "descriptor": {
                "behavior_class": "reverse_shell",
                "capabilities": [],
                "target_classes": [],
                "lineage_shape": [],
                "privacy": {"salt_id": "10.0.0.5", "k_min": 1},
            },
            "action": "CONTAIN",
            "confidence": 0.9,
        }


def test_backend_failure_yields_no_antibody_and_no_raw_log(caplog):
    with caplog.at_level(logging.WARNING):
        compiled = _compiler(_BoomBackend()).compile(_process("nc -lvnp 9999"), _ctx())
    assert compiled is None
    assert "/etc/passwd" not in caplog.text
    assert "RuntimeError" in caplog.text


def test_backend_raw_content_is_rejected():
    compiled = _compiler(_RawClassBackend()).compile(_process("nc -lvnp 9999"), _ctx())
    assert compiled is None


def test_compiler_owns_the_privacy_marker():
    compiled = _compiler(_UnfilteredPrivacyBackend()).compile(_process("nc -lvnp 9999"), _ctx())
    assert compiled is not None
    assert compiled.descriptor.privacy.salt_id == "tenant-key-7"
    assert compiled.descriptor.privacy.k_min == 5


# --- consent --------------------------------------------------------------------------


def _antibody(**overrides) -> Antibody:
    from shield.immunity.descriptor import SimulatedDescriptorBackend as _Backend

    base = {
        "descriptor": DescriptorCompiler(_Backend(), salt_id="tenant-key-7").compile(_process("nc -lvnp 9999"), _ctx()).descriptor,
        "label": "malicious",
        "evidence_sources": ("tier1",),
        "decision": DecisionSummary(action="contain", rule_id="smb-001"),
        "reporter_id": "pid-abc",
        "tenant_ref": "tenant-1",
        "consent_scope": "tenant_shared",
        "created_at": "2026-12-20T10:00:00Z",
        "nonce": "nonce-1",
    }
    base.update(overrides)
    return Antibody(**base)


def test_local_only_never_contributes():
    policy = ConsentPolicy()  # local_only is the default
    assert policy.allows_contribution() is False
    assert policy.apply(_antibody()) is None


def test_tenant_shared_contributes_matching_antibody():
    policy = ConsentPolicy(scope="tenant_shared", tenant_ref="tenant-1", k_min=5)
    antibody = _antibody()
    assert policy.allows_contribution() is True
    assert policy.apply(antibody) is antibody


def test_tenant_shared_rejects_other_tenant():
    policy = ConsentPolicy(scope="tenant_shared", tenant_ref="tenant-1", k_min=5)
    assert policy.apply(_antibody(tenant_ref="tenant-2")) is None


def test_global_scope_is_reserved_in_v1():
    policy = ConsentPolicy(scope="global_anonymized", tenant_ref="tenant-1")
    assert policy.allows_contribution() is False


def test_tenant_shared_requires_tenant_and_k():
    with pytest.raises(ValueError, match="tenant_ref"):
        ConsentPolicy(scope="tenant_shared")
    with pytest.raises(ValueError, match="k_min"):
        ConsentPolicy(scope="tenant_shared", tenant_ref="tenant-1", k_min=1)


def test_pseudonymize_is_deterministic_keyed_and_opaque():
    first = pseudonymize_identifier("device-abc", b"k1")
    assert first == pseudonymize_identifier("device-abc", b"k1")
    assert first != pseudonymize_identifier("device-abc", b"k2")
    assert first.startswith("pid-")
    assert "device-abc" not in first
    with pytest.raises(ValueError):
        pseudonymize_identifier("", b"k1")
    with pytest.raises(ValueError):
        pseudonymize_identifier("device-abc", b"")


# --- SLM adapter without model weights -------------------------------------------------


class _FakeDescriptorSlm(DescriptorSlmBackend):
    def __init__(self, action="CONTAIN", confidence=0.9, boom=False):
        self.confidence_threshold = 0.7
        self._action = action
        self._confidence = confidence
        self._boom = boom

    def compile_descriptor(self, event, ctx):
        if self._boom:
            raise ValueError("raw /etc/shadow")
        return {
            "descriptor": {"behavior_class": "reverse_shell"},
            "action": self._action,
            "confidence": self._confidence,
        }


def test_slm_adapter_escalates_below_threshold():
    decision = _FakeDescriptorSlm(confidence=0.4).evaluate(_process("nc -l 1"), _ctx())
    assert decision.decision.action == "escalate"


def test_slm_adapter_maps_high_confidence_action():
    decision = _FakeDescriptorSlm(action="CONTAIN", confidence=0.9).evaluate(_process("nc -l 1"), _ctx())
    assert decision.decision.action == "contain"
    assert decision.rule.rule_id == "_descriptor_slm"


def test_slm_adapter_fails_closed_without_raw_error_text():
    decision = _FakeDescriptorSlm(boom=True).evaluate(_process("nc -l 1"), _ctx())
    assert decision.decision.action == "escalate"
    assert "/etc/shadow" not in decision.decision.reason
    assert "ValueError" in decision.decision.reason


def test_factory_error_mentions_descriptor_option():
    with pytest.raises(ValueError, match="descriptor"):
        build_slm_backend("not-a-backend")


def test_live_descriptor_slm_compiles_content_free_descriptor():
    pytest.importorskip("llama_cpp")
    from shield.agent_core.slm_backend import _resolve_default_model_path

    if not os.path.isfile(_resolve_default_model_path()):
        pytest.skip("SLM weights not present in this checkout")
    compiled = _compiler(DescriptorSlmBackend()).compile(_process("nc -lvnp 9999"), _ctx())
    assert compiled is not None
    assert "nc -lvnp" not in compiled.descriptor.canonical_bytes().decode()
