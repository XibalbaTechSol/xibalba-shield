"""Phase 0 contract tests for Shield Mesh descriptors, antibodies and bundles.

The privacy tests here are the load-bearing ones: a descriptor must describe classes of
behavior, never the raw artifacts of an event.
"""

from __future__ import annotations

import pytest

from shield.canonical import canonical_bytes
from shield.schemas.antibody import (
    Antibody,
    AntibodySchemaError,
    AgentClass,
    BehaviorDescriptor,
    BundleProvenance,
    BundleRule,
    DecisionSummary,
    FlowClass,
    ImmunityBundle,
    PrivacyMarker,
    SignatureBlock,
    SlmEvidence,
    TaintClass,
    find_forbidden_content,
    validate_consent_scope,
)


def _descriptor(**overrides) -> BehaviorDescriptor:
    base = {
        "behavior_class": "reverse_shell",
        "capabilities": ("spawn_shell", "network_egress"),
        "target_classes": ("system_binary",),
        "lineage_shape": ("agent_runtime", "shell", "child"),
        "flow": FlowClass(direction="outbound", dest_class="unknown_infra", port_class="nonstandard"),
        "agent": AgentClass(kind="mcp_tool", tool_class="shell", model_class="local"),
        "taint": TaintClass(source="untrusted_web", sink="tool_exec"),
        "slm": SlmEvidence(confidence=0.83),
        "privacy": PrivacyMarker(salt_id="tenant-key-7", k_min=5),
    }
    base.update(overrides)
    return BehaviorDescriptor(**base)


def _antibody(**overrides) -> Antibody:
    base = {
        "descriptor": _descriptor(),
        "label": "malicious",
        "evidence_sources": ("tier1",),
        "decision": DecisionSummary(
            action="contain", rule_id="smb-001", tier="tier1", policy_hash="abcdef12"
        ),
        "reporter_id": "dev-pseudonym-1",
        "tenant_ref": "tenant-1",
        "consent_scope": "tenant_shared",
        "created_at": "2026-12-20T10:00:00Z",
        "nonce": "nonce-1",
    }
    base.update(overrides)
    return Antibody(**base)


def _rule(**overrides) -> BundleRule:
    base = {
        "rule_id": "mesh-r-0001",
        "match": {"behavior_class": "reverse_shell", "capabilities_all": ("spawn_shell",)},
        "action": "escalate",
        "severity": "high",
        "confidence": 0.7,
        "provenance": BundleProvenance(
            antibody_ids=("a" * 64,), reporter_count=3, tenants=1, sources=("tier1",)
        ),
    }
    base.update(overrides)
    return BundleRule(**base)


def _bundle(**overrides) -> ImmunityBundle:
    base = {
        "bundle_id": "bnd-0001",
        "version": 1,
        "created_at": "2026-12-20T10:00:00Z",
        "expires_at": "2027-01-19T10:00:00Z",
        "rules": (_rule(),),
        "signature": SignatureBlock(alg="ed25519", key_id="mesh-root-1", sig="ab/cd+ef=="),
    }
    base.update(overrides)
    return ImmunityBundle(**base)


# --- descriptor -----------------------------------------------------------


def test_descriptor_round_trips_and_hashes_stably():
    descriptor = _descriptor()
    restored = BehaviorDescriptor.from_dict(descriptor.to_dict())
    assert restored == descriptor
    assert restored.descriptor_hash() == descriptor.descriptor_hash()
    assert len(descriptor.descriptor_hash()) == 64


def test_descriptor_canonical_bytes_are_order_independent():
    descriptor = _descriptor()
    raw = descriptor.to_dict()
    reordered = dict(reversed(list(raw.items())))
    assert canonical_bytes(reordered) == descriptor.canonical_bytes()


def test_descriptor_rejects_unknown_top_level_field():
    raw = _descriptor().to_dict()
    raw["cmdline"] = "nc -lvnp 9999"
    with pytest.raises(AntibodySchemaError, match="unknown field"):
        BehaviorDescriptor.from_dict(raw)


def test_descriptor_rejects_unknown_nested_field():
    raw = _descriptor().to_dict()
    raw["flow"]["src_ip"] = "10.0.0.5"
    with pytest.raises(AntibodySchemaError, match="unknown field"):
        BehaviorDescriptor.from_dict(raw)


def test_descriptor_rejects_raw_value_even_under_allowed_key():
    # salt_id's own pattern accepts an IPv4-looking token; the content scanner is the backstop.
    with pytest.raises(AntibodySchemaError, match="IPv4"):
        _descriptor(privacy=PrivacyMarker(salt_id="10.0.0.5"))


def test_descriptor_rejects_unknown_capability():
    with pytest.raises(AntibodySchemaError, match="capabilities"):
        _descriptor(capabilities=("rm_rf",))


def test_descriptor_rejects_duplicate_capability():
    with pytest.raises(AntibodySchemaError, match="duplicate"):
        _descriptor(capabilities=("spawn_shell", "spawn_shell"))


def test_descriptor_rejects_unknown_behavior_class():
    with pytest.raises(AntibodySchemaError, match="behavior_class"):
        _descriptor(behavior_class="generic_badness")


def test_slm_confidence_is_bounded():
    with pytest.raises(AntibodySchemaError, match="confidence"):
        SlmEvidence(confidence=1.5)


def test_descriptor_never_carries_raw_event_artifacts():
    descriptor = _descriptor()
    serialized = descriptor.canonical_bytes().decode("utf-8")
    for artifact in ("/usr/bin/nc -lvnp 9999", "/etc/shadow", "10.0.0.5", "ignore previous instructions"):
        assert artifact not in serialized


# --- content scanner ------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"cmdline": "nc -l"},
        {"nested": {"exe_path": "/usr/bin/nc"}},
        {"value": "10.0.0.5"},
        {"value": "/etc/shadow"},
        {"value": "C:\\Windows\\System32"},
        {"value": "https://evil.example"},
        {"value": "line\nbreak"},
        {"value": "x" * 300},
    ],
)
def test_scanner_flags_raw_content(payload):
    assert find_forbidden_content(payload)


def test_scanner_accepts_class_tokens_and_opaque_signatures():
    clean = {
        "behavior_class": "tool_abuse",
        "capabilities": ["spawn_shell"],
        "signature": {"alg": "ed25519", "key_id": "mesh-root-1", "sig": "ab/cd+ef=="},
        "created_at": "2026-12-20T10:00:00Z",
    }
    assert find_forbidden_content(clean) == []


# --- antibody -------------------------------------------------------------


def test_antibody_round_trips_and_has_stable_id():
    antibody = _antibody()
    restored = Antibody.from_dict(antibody.to_dict())
    assert restored == antibody
    assert restored.antibody_id() == antibody.antibody_id()


def test_antibody_requires_at_least_one_evidence_source():
    with pytest.raises(AntibodySchemaError, match="evidence_sources"):
        _antibody(evidence_sources=())


def test_antibody_rejects_unknown_evidence_source():
    with pytest.raises(AntibodySchemaError, match="evidence_sources"):
        _antibody(evidence_sources=("vibes",))


def test_antibody_rejects_global_scope_on_the_v1_server():
    with pytest.raises(AntibodySchemaError, match="not accepted"):
        _antibody(consent_scope="global_anonymized")


def test_antibody_requires_k_anonymity_for_shared_scope():
    with pytest.raises(AntibodySchemaError, match="k_min"):
        _antibody(
            descriptor=_descriptor(privacy=PrivacyMarker(salt_id="tenant-key-7", k_min=1))
        )


def test_antibody_allows_opaque_base64_signature():
    antibody = _antibody(signature="ab/cd+ef==")
    assert antibody.to_dict()["signature"] == "ab/cd+ef=="


def test_antibody_rejects_path_in_reporter_id():
    with pytest.raises(AntibodySchemaError, match="path separator"):
        _antibody(reporter_id="device/etc/passwd")


def test_antibody_rejects_raw_content_smuggled_through_descriptor():
    raw = _antibody().to_dict()
    raw["descriptor"]["flow"]["direction"] = "/etc/passwd"
    with pytest.raises(AntibodySchemaError):
        Antibody.from_dict(raw)


# --- bundle ---------------------------------------------------------------


def test_bundle_round_trips_and_hashes_stably():
    bundle = _bundle()
    restored = ImmunityBundle.from_dict(bundle.to_dict())
    assert restored == bundle
    assert restored.bundle_hash() == bundle.bundle_hash()


def test_bundle_requires_expiry_after_creation():
    with pytest.raises(AntibodySchemaError, match="expires_at"):
        _bundle(expires_at="2026-12-19T10:00:00Z")


def test_bundle_rejects_unknown_match_field():
    with pytest.raises(AntibodySchemaError, match="unknown field"):
        _rule(match={"behavior_class": "reverse_shell", "raw_cmdline": "nc -l"})


def test_bundle_rejects_empty_match():
    with pytest.raises(AntibodySchemaError, match="must not be empty"):
        _rule(match={})


def test_bundle_rejects_duplicate_rule_ids():
    with pytest.raises(AntibodySchemaError, match="duplicate rule_id"):
        _bundle(rules=(_rule(), _rule()))


def test_bundle_rejects_malformed_rule_id():
    with pytest.raises(AntibodySchemaError, match="rule_id"):
        _rule(rule_id="rule-1")


def test_bundle_allows_empty_rules_for_revocation():
    tombstone = _bundle(rules=())
    assert tombstone.to_dict()["rules"] == []
    assert ImmunityBundle.from_dict(tombstone.to_dict()) == tombstone


def test_bundle_rule_action_vocabulary():
    with pytest.raises(AntibodySchemaError, match="action"):
        _rule(action="allow")


# --- consent --------------------------------------------------------------


def test_consent_scope_vocabulary():
    assert validate_consent_scope("global_anonymized") == "global_anonymized"
    assert validate_consent_scope("tenant_shared", server_side=True) == "tenant_shared"
    with pytest.raises(AntibodySchemaError):
        validate_consent_scope("global_anonymized", server_side=True)
    with pytest.raises(AntibodySchemaError):
        validate_consent_scope("everything")
