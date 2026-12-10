"""Tests for Local Edge AIS (Agent Integrity Score) Tracker and Reasoning Engine."""

from __future__ import annotations

import time
import pytest

from shield.ais_tracker import (
    AISFactors,
    AgentAISReading,
    AISReasoning,
    LocalAISTracker,
)


def test_ais_factors_computation():
    factors = AISFactors(
        compliance=1.0,
        grounding=1.0,
        anomaly_penalty=0.0,
        hardware_posture=0.1,
    )
    d = factors.to_dict()
    assert d["compliance"] == 1.0
    assert d["grounding"] == 1.0
    assert d["anomaly_penalty"] == 0.0
    assert d["hardware_posture"] == 0.1


def test_ais_tracker_baselines():
    tracker = LocalAISTracker()
    agents = tracker.get_all_agents()
    assert len(agents) >= 5
    agent_ids = [a["agent_id"] for a in agents]
    assert "agent:agy" in agent_ids
    assert "agent:claude" in agent_ids
    assert "agent:codex" in agent_ids
    assert "agent:hermes" in agent_ids
    assert "agent:nurse-rachel" in agent_ids

    # Baseline scores should be green
    agy = tracker.get_agent_ais("agent:agy")
    assert agy is not None
    assert agy.ais_score >= 0.90
    assert agy.zone == "green"


def test_ais_drift_and_velocity():
    tracker = LocalAISTracker()

    # Record consecutive degradation events for an agent
    for i in range(5):
        reading = tracker.record_event(
            agent_id="agent:test-degrade",
            compliance=0.40,
            grounding=0.50,
            anomaly_penalty=0.40,
            hardware_posture=0.0,
            reason=f"Deviation step {i}",
            action_context="Attempted write to /etc/shadow",
        )

    latest = tracker.get_agent_ais("agent:test-degrade")
    assert latest is not None
    assert latest.zone in ("yellow", "red")
    assert latest.sample_count == 5

    history = tracker.get_agent_history("agent:test-degrade")
    assert len(history) == 5

    # Check causal reasoning synthesis
    reasoning = tracker.reason_over_agent("agent:test-degrade")
    assert reasoning.agent_id == "agent:test-degrade"
    assert reasoning.status in ("SUPERVISED_DEGRADED", "CRITICAL_TRIPPED")
    assert len(reasoning.reasoning_tokens) >= 3
    assert len(reasoning.evidence_receipts) > 0
    assert "write to /etc/shadow" in str(reasoning.evidence_receipts)


def test_ais_action_governor():
    tracker = LocalAISTracker()
    # Green agent: full capability
    green_gov = tracker.get_action_space_governor("agent:agy")
    assert green_gov["action_space_allowed"] is True
    assert green_gov["hitl_required"] is False
    assert green_gov["cgroup_frozen"] is False

    # Degrade agent to red
    for _ in range(6):
        tracker.record_event(
            agent_id="agent:rogue",
            compliance=0.10,
            grounding=0.20,
            anomaly_penalty=0.60,
            hardware_posture=0.0,
            reason="Repeated boundary breach",
        )

    red_gov = tracker.get_action_space_governor("agent:rogue")
    assert red_gov["zone"] == "red"
    assert red_gov["action_space_allowed"] is False
    assert red_gov["cgroup_frozen"] is True
