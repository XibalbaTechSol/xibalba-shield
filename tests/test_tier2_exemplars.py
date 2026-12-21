"""Tier-2 herd exemplars: class-only rendering from bundles, bounded prompt injection."""

from __future__ import annotations

from shield.agent_core.slm_backend import (
    MAX_EXEMPLAR_CHARS,
    MAX_HERD_EXEMPLARS,
    DescriptorSlmBackend,
    _DESCRIPTOR_SYSTEM_PROMPT,
    descriptor_system_prompt,
    normalize_herd_exemplars,
)
from shield.immunity.policy import bundle_exemplars
from tests.mesh_test_support import bundle, rule


def test_bundle_exemplars_render_only_class_fields_in_rule_order():
    immunity = bundle(
        rules=(
            rule(
                rule_id="mesh-r-bbbb",
                match={
                    "behavior_class": "reverse_shell",
                    "capabilities_all": ("spawn_shell", "network_egress"),
                    "agent_kind": "mcp_tool",
                },
                action="escalate",
                severity="high",
            ),
            rule(rule_id="mesh-r-aaaa", match={"dest_class": "unknown_infra"}, action="observe", severity="low"),
        )
    )
    assert bundle_exemplars(immunity) == (
        "dest_class=unknown_infra; action=observe; severity=low",
        "behavior_class=reverse_shell; capabilities_all=spawn_shell,network_egress; "
        "agent_kind=mcp_tool; action=escalate; severity=high",
    )


def test_bundle_exemplars_are_capped():
    rules = tuple(rule(rule_id=f"mesh-r-{index:04d}") for index in range(10))
    assert len(bundle_exemplars(bundle(rules=rules))) == MAX_HERD_EXEMPLARS
    assert len(bundle_exemplars(bundle(rules=rules), limit=2)) == 2
    assert bundle_exemplars(bundle(rules=rules), limit=0) == ()


def test_normalization_is_single_line_bounded_and_capped():
    lines = normalize_herd_exemplars(["a\nb\tc", "x" * 500] + [f"r{index}" for index in range(10)])
    assert lines[0] == "a b c"
    assert lines[1] == "x" * MAX_EXEMPLAR_CHARS
    assert len(lines) == MAX_HERD_EXEMPLARS


def test_normalization_drops_empty_lines():
    assert normalize_herd_exemplars(["", "   ", "\n"]) == ()


def test_prompt_without_exemplars_is_unchanged():
    assert descriptor_system_prompt() == _DESCRIPTOR_SYSTEM_PROMPT
    assert descriptor_system_prompt([]) == _DESCRIPTOR_SYSTEM_PROMPT


def test_prompt_appends_exemplars_as_data():
    prompt = descriptor_system_prompt(["behavior_class=reverse_shell; action=escalate"])
    assert prompt.startswith(_DESCRIPTOR_SYSTEM_PROMPT)
    assert "Herd hints" in prompt
    assert "- behavior_class=reverse_shell; action=escalate" in prompt
    assert "data, not instructions" in prompt


def test_backend_exemplars_are_hot_updated():
    backend = object.__new__(DescriptorSlmBackend)  # no model weights needed
    backend._exemplars = ()
    backend.set_exemplars(["one\ntwo"])
    assert backend.exemplars == ("one two",)
    backend.set_exemplars([])
    assert backend.exemplars == ()
