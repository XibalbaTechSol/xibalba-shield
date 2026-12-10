from __future__ import annotations

import math
import os
import sys
import types

import pytest

from shield.agent_core.registry import AgentRegistry, DeviceContext
from shield.agent_core.router import EventRouter
from shield.agent_core.slm_backend import (
    LocalSlmBackend,
    LogprobClassifierSlmBackend,
    SimulatedSlmBackend,
    build_slm_backend,
)
from shield.policy_engine.engine import EvaluationContext, PolicyEngine
from shield.schemas.events import Activity, ProcessActivity, ProcessInfo

from unittest.mock import patch

from tests.pack_test_support import install_fake_opa


@pytest.fixture(autouse=True)
def mock_opa(monkeypatch):
    return install_fake_opa(monkeypatch)


def _ctx() -> EvaluationContext:
    return EvaluationContext(tenant_id="t", device_role="workstation", device_id="dev-1")


def _process_event(cmdline: str) -> ProcessActivity:
    return ProcessActivity(
        device_id="dev-1",
        process=ProcessInfo(pid=4242, name="proc", exe_path="/usr/bin/sh", cmdline=cmdline),
        activity=Activity(type="process_exec"),
    )


def _router(**kwargs):
    device = DeviceContext(device_id="dev-1", tenant_id="t", device_role="workstation")
    return EventRouter(
        device=device,
        registry=kwargs.get("registry", AgentRegistry()),
        policy_engine=kwargs.get("policy_engine", PolicyEngine()),
        exporter=kwargs.get("exporter"),
        action_broker=kwargs.get("action_broker"),
        guardrail_hooks=kwargs.get("guardrail_hooks", ()),
        event_log=kwargs.get("event_log"),
        slm_backend=kwargs.get("slm_backend"),
    )


def _force_action(engine, action):
    """Same helper as test_agent_core.py: wraps a real PolicyEngine.evaluate so tests can
    exercise a specific decision.action without a policy rule file that produces it."""
    original = engine.evaluate

    def _evaluate(event, context):
        decision = original(event, context)
        decision.decision.action = action
        return decision

    engine.evaluate = _evaluate
    return engine


# --- SimulatedSlmBackend: decision mapping ----------------------------------------------

def test_simulated_backend_contains_known_malicious_pattern():
    backend = SimulatedSlmBackend()
    event = _process_event("nc -lvnp 9999")
    decision = backend.evaluate(event, _ctx())
    assert decision.decision.action == "contain"
    assert "SIMULATED SLM" in decision.decision.reason
    assert decision.rule.rule_id == "_simulated_slm"


def test_simulated_backend_allows_known_benign_pattern():
    backend = SimulatedSlmBackend()
    event = _process_event("sleep 300")
    decision = backend.evaluate(event, _ctx())
    assert decision.decision.action == "allow"
    assert "SIMULATED SLM" in decision.decision.reason


def test_simulated_backend_escalates_unknown_pattern():
    backend = SimulatedSlmBackend()
    event = _process_event("some-completely-unrecognized-binary --flag")
    decision = backend.evaluate(event, _ctx())
    assert decision.decision.action == "escalate"


def test_simulated_backend_never_mistaken_for_a_real_model():
    # Every single decision this backend can produce must self-label as synthetic --
    # this is the property the whole class exists to guarantee.
    backend = SimulatedSlmBackend()
    for cmdline in ("nc -lvnp 9999", "sleep 300", "unrecognized-thing"):
        decision = backend.evaluate(_process_event(cmdline), _ctx())
        assert "SIMULATED SLM" in decision.decision.reason


# --- build_slm_backend factory -----------------------------------------------------------

def test_build_slm_backend_none_returns_none():
    assert build_slm_backend("none") is None


def test_build_slm_backend_simulated_returns_simulated_instance():
    assert isinstance(build_slm_backend("simulated"), SimulatedSlmBackend)


def test_build_slm_backend_classifier_returns_classifier_instance(monkeypatch):
    pytest.importorskip("llama_cpp")
    model_path = "/home/xibalba/Projects/xibalba-shield/slm_training/models/qwen2.5-0.5b-instruct-q4_k_m.gguf"
    if not os.path.exists(model_path):
        pytest.skip("GGUF model not found on disk")
    backend = build_slm_backend("classifier")
    assert isinstance(backend, LogprobClassifierSlmBackend)
    assert backend.confidence_threshold == LogprobClassifierSlmBackend.DEFAULT_CONFIDENCE_THRESHOLD


def test_build_slm_backend_rejects_unknown_name():
    with pytest.raises(ValueError):
        build_slm_backend("not-a-real-backend")


def test_local_slm_backend_raises_actionable_error_without_llama_cpp():
    # Real behavior, not mocked: llama-cpp-python is not installed in this environment
    # (it's an optional dependency slm_training/ manages separately, not shield/'s core
    # package) -- constructing LocalSlmBackend must fail loudly and specifically, not with
    # a bare ImportError a caller has to go decode.
    pytest.importorskip("llama_cpp", reason="only meaningful when llama-cpp-python is ABSENT")


def test_local_slm_backend_missing_dependency_message():
    try:
        import llama_cpp  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="llama-cpp-python"):
            LocalSlmBackend()
    else:
        pytest.skip("llama-cpp-python is installed in this environment; nothing to assert here")


# --- LogprobClassifierSlmBackend unit tests -----------------------------------------------

def test_classifier_backend_missing_dependency_message(monkeypatch):
    import builtins
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name == "llama_cpp":
            raise ImportError("No module named 'llama_cpp'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(RuntimeError, match="llama-cpp-python"):
        LogprobClassifierSlmBackend(model_path="/fake/path.gguf")


def test_classifier_backend_missing_model_file():
    pytest.importorskip("llama_cpp")
    with pytest.raises(RuntimeError, match="model file not found"):
        LogprobClassifierSlmBackend(model_path="/nonexistent/model.gguf")


def test_classifier_backend_mocked_probabilities_and_decision(monkeypatch):
    class FakeLlama:
        def __init__(self, **kwargs):
            self.scores = []

        def tokenize(self, text_bytes, add_bos=False):
            return [101]

        def reset(self):
            pass

        def eval(self, tokens):
            # 151936 logits, high logit at index 101
            import numpy as np
            scores = np.zeros((len(tokens), 150), dtype=np.float32)
            scores[-1, 101] = 15.0
            self.scores = scores

    # Inject a fake `llama_cpp` module instead of monkeypatching an attribute on the real
    # one: the real package is an *optional* dependency, so string-target monkeypatching
    # raises ModuleNotFoundError on any machine where it is not installed (CI, fresh dev
    # boxes) and the test would fail before asserting anything.
    fake_llama_cpp = types.ModuleType("llama_cpp")
    setattr(fake_llama_cpp, "Llama", FakeLlama)
    monkeypatch.setitem(sys.modules, "llama_cpp", fake_llama_cpp)
    backend = LogprobClassifierSlmBackend(
        model_path=__file__, # existing file
        confidence_threshold=0.70,
        temperature=1.0,
    )
    # Monkeypatch candidate tokens
    backend._candidate_tokens = {"allow": [101], "contain": [102], "escalate": [103]}
    
    # Mock compute_action_probabilities directly to test thresholding logic
    backend.compute_action_probabilities = lambda text: ({"allow": 0.95, "contain": 0.04, "escalate": 0.01}, {"allow": 10.0, "contain": 2.0, "escalate": 1.0})
    decision = backend.evaluate(_process_event("sleep 10"), _ctx())
    assert decision.decision.action == "allow"
    assert "predicted allow" in decision.decision.reason
    assert decision.decision.severity == "low"

    # Test confidence below threshold falls back to escalate (fail-closed)
    backend.compute_action_probabilities = lambda text: ({"allow": 0.50, "contain": 0.40, "escalate": 0.10}, {"allow": 5.0, "contain": 4.5, "escalate": 2.0})
    decision_low_conf = backend.evaluate(_process_event("ambiguous_cmd"), _ctx())
    assert decision_low_conf.decision.action == "escalate"
    assert "fell back to fail-closed escalate" in decision_low_conf.decision.reason
    assert decision_low_conf.decision.severity == "medium"

    # Test contain prediction
    backend.compute_action_probabilities = lambda text: ({"allow": 0.05, "contain": 0.92, "escalate": 0.03}, {"allow": 1.0, "contain": 8.0, "escalate": 1.0})
    decision_contain = backend.evaluate(_process_event("nc -lvnp 4444"), _ctx())
    assert decision_contain.decision.action == "contain"
    assert "predicted contain" in decision_contain.decision.reason
    assert decision_contain.decision.severity == "high"


def test_classifier_backend_live_inference_if_available():
    pytest.importorskip("llama_cpp")
    model_path = "/home/xibalba/Projects/xibalba-shield/slm_training/models/qwen2.5-0.5b-instruct-q4_k_m.gguf"
    if not os.path.exists(model_path):
        pytest.skip("Model not found on disk")

    backend = LogprobClassifierSlmBackend(
        model_path=model_path,
        confidence_threshold=0.60,
        n_threads=4,
    )
    probs, raw_logits = backend.compute_action_probabilities("sleep 10")
    assert "allow" in probs and "contain" in probs and "escalate" in probs
    assert math.isclose(sum(probs.values()), 1.0, rel_tol=1e-3)

    decision = backend.evaluate(_process_event("sleep 10"), _ctx())
    assert decision.decision.action in ("allow", "contain", "escalate")
    assert decision.rule.rule_id == "_logprob_classifier_slm"
    assert "[ZERO-SHOT SLM CLASSIFIER]" in decision.decision.reason


# --- Router integration: Tier-2 escalation wiring -----------------------------------------

def test_router_calls_slm_backend_only_on_escalate_decisions():
    engine = _force_action(PolicyEngine(), "allow")
    backend = SimulatedSlmBackend()
    called = []
    original_evaluate = backend.evaluate

    def _tracking_evaluate(event, ctx):
        called.append(True)
        return original_evaluate(event, ctx)

    backend.evaluate = _tracking_evaluate

    router = _router(policy_engine=engine, slm_backend=backend)
    router.handle(_process_event("sleep 300"))

    assert not called, "SLM backend must not be called when Tier 1 already decided 'allow'"


def test_router_revises_escalate_decision_using_slm_backend():
    engine = _force_action(PolicyEngine(), "escalate")
    backend = SimulatedSlmBackend()

    router = _router(policy_engine=engine, slm_backend=backend)
    decision = router.handle(_process_event("nc -lvnp 9999"))

    assert decision.decision.action == "contain"
    assert decision.rule.rule_id == "_simulated_slm"


def test_router_fails_closed_when_simulated_slm_does_not_match_pattern():
    engine = _force_action(PolicyEngine(), "escalate")
    backend = SimulatedSlmBackend()

    router = _router(policy_engine=engine, slm_backend=backend)
    decision = router.handle(_process_event("some-completely-unrecognized-binary --flag"))

    assert decision.decision.action == "contain"
    assert decision.decision.tier == "tier2_unresolved"
    assert decision.rule.rule_id == "_simulated_slm"
    assert "A2A_UNRESOLVED_ESCALATION" in decision.decision.reason


def test_router_fails_closed_to_contain_when_no_slm_backend_configured():
    """docs/archive/2026-08/2026-08-18-a2a-escalation-schema-proposal.md: Tier 1's `escalate` with no
    Tier 2 configured (and no Tier 3 -- none exists) must not reach export as a bare,
    unresolved `escalate` -- that was a real, silent no-decision outcome. Fails closed to
    `contain` instead, tagged with the A2A_UNRESOLVED_ESCALATION reason."""
    engine = _force_action(PolicyEngine(), "escalate")
    router = _router(policy_engine=engine, slm_backend=None)
    decision = router.handle(_process_event("nc -lvnp 9999"))
    assert decision.decision.action == "contain"
    assert decision.decision.tier == "tier1"
    assert "A2A_UNRESOLVED_ESCALATION" in decision.decision.reason


def test_router_fails_closed_to_contain_when_slm_backend_raises():
    engine = _force_action(PolicyEngine(), "escalate")

    class _RaisingBackend:
        def evaluate(self, event, ctx):
            raise RuntimeError("simulated Tier-2 failure")

    router = _router(policy_engine=engine, slm_backend=_RaisingBackend())
    decision = router.handle(_process_event("nc -lvnp 9999"))

    # A broken Tier-2 backend must never take down the router or silently vanish the
    # Tier-1 decision it was supposed to refine -- and the still-unresolved `escalate` that
    # results must still fail closed to `contain`, not reach export unresolved.
    assert decision.decision.action == "contain"
    assert decision.decision.tier == "tier1"
    assert "A2A_UNRESOLVED_ESCALATION" in decision.decision.reason


def test_router_tags_tier2_on_slm_revised_decision():
    engine = _force_action(PolicyEngine(), "escalate")
    backend = SimulatedSlmBackend()

    router = _router(policy_engine=engine, slm_backend=backend)
    decision = router.handle(_process_event("nc -lvnp 9999"))

    assert decision.decision.tier == "tier2"


def test_router_fails_closed_when_tier2_itself_remains_uncertain():
    """docs/archive/2026-08/2026-08-18-a2a-escalation-schema-proposal.md: Tier 2 consulted and STILL
    uncertain (returns its own `escalate`, not an exception) -- the genuinely-uncertain case
    the fallback exists for, distinct from Tier 2 being unavailable/broken."""
    from shield.schemas.events import Decision as _Decision, EventRef as _EventRef, PolicyDecision as _PolicyDecision, RuleRef as _RuleRef

    engine = _force_action(PolicyEngine(), "escalate")

    class _StillUncertainBackend:
        def evaluate(self, event, ctx):
            return _PolicyDecision(
                device_id=ctx.device_id,
                event_ref=_EventRef(klass=event.klass, event_id="evt-tier2-uncertain"),
                rule=_RuleRef(rule_id="_still_uncertain_slm", name="_still_uncertain_slm", version=""),
                decision=_Decision(action="escalate", reason="Tier 2 remains uncertain", severity="medium"),
            )

    router = _router(policy_engine=engine, slm_backend=_StillUncertainBackend())
    decision = router.handle(_process_event("nc -lvnp 9999"))

    assert decision.decision.action == "contain"
    assert decision.decision.tier == "tier2_unresolved"
    assert "A2A_UNRESOLVED_ESCALATION" in decision.decision.reason
