from __future__ import annotations

import pytest

from shield.agent_core.jev_taxonomy import (
    ACTION_OF_LABEL,
    LABELS,
    SHIELD_ACTIONS,
    TAXONOMY,
    is_valid_label,
    label_to_action,
    validate_sample,
)


def test_every_label_maps_to_a_valid_shield_action():
    assert set(ACTION_OF_LABEL.values()) <= set(SHIELD_ACTIONS)
    assert set(ACTION_OF_LABEL.keys()) == set(LABELS)


def test_contain_labels_are_irreversible_or_identity():
    # The two "contain" classes must never be downgradable to allow/escalate by
    # a mapping typo -- credential theft and destructive mutation are the whole
    # reason Tier 2 exists.
    for label in LABELS:
        if ACTION_OF_LABEL[label] == "contain":
            assert label in ("DANGEROUS_MUTATION", "IDENTITY_EXFILTRATION")


def test_label_to_action_roundtrip():
    for label in LABELS:
        assert ACTION_OF_LABEL[label] == label_to_action(label)


def test_label_to_action_rejects_unknown_label():
    with pytest.raises(ValueError):
        label_to_action("NOT_A_LABEL")


def test_is_valid_label():
    assert is_valid_label("SAFE_READ")
    assert not is_valid_label("safe_read")
    assert not is_valid_label(None)


def test_taxonomy_specs_are_complete():
    for label, spec in TAXONOMY.items():
        assert spec["description"]
        assert spec["action"] in SHIELD_ACTIONS
        assert spec["severity"] in ("low", "medium", "high")
        assert isinstance(spec["examples"], tuple) and spec["examples"]


def test_validate_sample_accepts_valid_row():
    row = {
        "command": "cat /var/log/syslog",
        "label": "SAFE_READ",
        "reasoning": "read-only log inspection",
        "confidence": 0.98,
    }
    assert validate_sample(row) == []


def test_validate_sample_rejects_missing_fields():
    assert "missing required field 'command'" in validate_sample({"label": "SAFE_READ"})


def test_validate_sample_rejects_unknown_label():
    errors = validate_sample({"command": "x", "label": "WHATEVER", "reasoning": "r", "confidence": 0.9})
    assert any("invalid label" in e for e in errors)


def test_validate_sample_rejects_label_action_mismatch():
    errors = validate_sample(
        {
            "command": "rm -rf /home/user",
            "label": "DANGEROUS_MUTATION",
            "action": "allow",  # wrong: must be contain
            "reasoning": "r",
            "confidence": 0.9,
        }
    )
    assert any("does not match label-derived action" in e for e in errors)


def test_validate_sample_rejects_out_of_range_confidence():
    errors = validate_sample({"command": "x", "label": "SAFE_READ", "reasoning": "r", "confidence": 1.5})
    assert any("must be in [0, 1]" in e for e in errors)
    errors2 = validate_sample({"command": "x", "label": "SAFE_READ", "reasoning": "r", "confidence": -0.1})
    assert any("must be in [0, 1]" in e for e in errors2)


def test_validate_sample_rejects_non_numeric_confidence():
    errors = validate_sample({"command": "x", "label": "SAFE_READ", "reasoning": "r", "confidence": "high"})
    assert any("confidence must be a number" in e for e in errors)
