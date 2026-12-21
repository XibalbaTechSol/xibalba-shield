"""Shared fixtures for Shield Mesh Phase 2 tests.

Explicitly synthetic: these helpers build class-only descriptors and signed
antibodies for tests, never real telemetry.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone

from integrity_sdk.did import Keypair

from shield.immunity.antibody import sign_antibody
from shield.schemas.antibody import (
    AgentClass,
    Antibody,
    BehaviorDescriptor,
    BundleProvenance,
    BundleRule,
    DecisionSummary,
    FlowClass,
    ImmunityBundle,
    PrivacyMarker,
    SlmEvidence,
    TaintClass,
)

NOW = "2026-12-20T10:00:00Z"
EXPIRES = "2027-01-19T10:00:00Z"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def new_keypair() -> Keypair:
    return Keypair.generate()


def public_key_b64(keypair: Keypair) -> str:
    return base64.b64encode(keypair.public_bytes()).decode("ascii")


def descriptor(**overrides) -> BehaviorDescriptor:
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


def antibody(
    *,
    reporter_id: str = "reporter-1",
    keypair: Keypair | None = None,
    nonce: str = "nonce-1",
    tenant_ref: str = "tenant-1",
    sources: tuple[str, ...] = ("tier1",),
    label: str = "malicious",
    descriptor_value: BehaviorDescriptor | None = None,
) -> Antibody:
    record = Antibody(
        descriptor=descriptor_value or descriptor(),
        label=label,
        evidence_sources=tuple(sources),
        decision=DecisionSummary(action="contain", rule_id="mesh-test-rule", tier="tier1"),
        reporter_id=reporter_id,
        tenant_ref=tenant_ref,
        consent_scope="tenant_shared",
        created_at=NOW,
        nonce=nonce,
    )
    return sign_antibody(record, keypair) if keypair is not None else record


def rule(**overrides) -> BundleRule:
    base = {
        "rule_id": "mesh-r-0001",
        "match": {"behavior_class": "reverse_shell"},
        "action": "escalate",
        "severity": "medium",
        "confidence": 0.7,
        "provenance": BundleProvenance(
            antibody_ids=("a" * 64,), reporter_count=3, tenants=1, sources=("tier1",)
        ),
    }
    base.update(overrides)
    return BundleRule(**base)


def bundle(*, version: int = 1, rules: tuple[BundleRule, ...] | None = None) -> ImmunityBundle:
    return ImmunityBundle(
        bundle_id=f"bnd-{version:04d}",
        version=version,
        created_at=NOW,
        expires_at=EXPIRES,
        rules=rules or (rule(),),
    )
