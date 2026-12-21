"""Cross-tenant sharing gates: consent, k-anonymity, stripping, DP, trust domain."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from shield.backend.global_sharing import (
    GlobalSharingError,
    GlobalSharingPolicy,
    aggregate_global_rules,
    assert_tenant_stripped,
    compile_global_bundle,
)
from shield.backend.mesh import MeshControlPlane
from shield.backend.store import ShieldStore
from shield.immunity.bundle import behavior_hash, sign_bundle, verify_global_bundle
from shield.immunity.keyring import TRUST_DOMAIN_GLOBAL, KeyringEntry, MeshKeyring
from shield.schemas.antibody import BundleProvenance, BundleRule
from tests.mesh_test_support import descriptor, new_keypair, public_key_b64

NOW = datetime(2026, 12, 21, 12, 0, 0, tzinfo=timezone.utc)
CREATED = "2026-12-20T00:00:00Z"
BEHAVIOR_KEY = "bh-shared-1"


class _MedianRng:
    """Laplace inverse-CDF at u=0.5 is exactly 0, so counts stay exact in gate tests."""

    def random(self) -> float:
        return 0.5


class _HighRng:
    def random(self) -> float:
        return 0.9


def _clock() -> datetime:
    return NOW


def _policy(**overrides) -> GlobalSharingPolicy:
    base = {
        "enabled": True,
        "allowed_tenants": frozenset({"tenant-a", "tenant-b", "tenant-c"}),
    }
    base.update(overrides)
    return GlobalSharingPolicy(**base)


def _plane(tmp_path, *, policy=None, rng=None):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    global_signer = new_keypair()
    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=new_keypair(),
        global_policy=policy or _policy(),
        global_signer_keypair=global_signer,
        global_signer_key_id="mesh-global-1",
        global_signer_keyring=_global_ring(global_signer),
        privacy_rng=rng or _MedianRng(),
        clock=_clock,
    )
    return store, plane, global_signer


def _promote(
    store,
    tenant: str,
    *,
    reporters: int = 4,
    behavior_key: str = BEHAVIOR_KEY,
    capabilities=("spawn_shell",),
    action: str = "escalate",
    severity: str = "high",
):
    rule = BundleRule(
        rule_id=f"mesh-r-{tenant}",
        match={"behavior_class": "reverse_shell", "capabilities_all": capabilities},
        action=action,
        severity=severity,
        confidence=0.8,
        provenance=BundleProvenance(
            antibody_ids=("a" * 64,), reporter_count=reporters, tenants=1, sources=("tier1",)
        ),
    )
    assert store.mesh.record_promotion(
        tenant_id=tenant,
        descriptor_hash=f"descriptor-{tenant}",
        rule=rule,
        approved_by="operator-1",
        created_at=CREATED,
        behavior_hash=behavior_key,
    )


def _global_ring(signer) -> MeshKeyring:
    return MeshKeyring(
        (
            KeyringEntry(
                key_id="mesh-global-1",
                public_key=public_key_b64(signer),
                state="active",
                not_before=NOW - timedelta(days=1),
                not_after=NOW + timedelta(days=365),
            ),
        ),
        source="test-global",
        domain=TRUST_DOMAIN_GLOBAL,
    )


# --- policy -----------------------------------------------------------------------------


def test_policy_is_off_by_default():
    policy = GlobalSharingPolicy()
    assert policy.enabled is False
    assert policy.tenant_opted_in("tenant-a") is False


def test_policy_reads_the_environment():
    policy = GlobalSharingPolicy.from_env(
        {"SHIELD_MESH_GLOBAL_SHARING": "on", "SHIELD_MESH_GLOBAL_TENANTS": "tenant-a,tenant-b"}
    )
    assert policy.enabled is True
    assert policy.allowed_tenants == {"tenant-a", "tenant-b"}
    assert policy.tenant_opted_in("tenant-a") is True
    assert policy.tenant_opted_in("tenant-z") is False


def test_two_tenants_are_refused_as_a_floor():
    with pytest.raises(GlobalSharingError):
        GlobalSharingPolicy(min_tenants=2)


# --- consent ----------------------------------------------------------------------------


def test_consent_is_opt_in_and_withdrawable(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    assert store.mesh.global_consent_tenants() == []
    plane.set_global_sharing(tenant_id="tenant-a", enabled=True, approved_by="operator-1")
    assert store.mesh.global_consent_tenants() == ["tenant-a"]
    plane.set_global_sharing(tenant_id="tenant-a", enabled=False, approved_by="operator-1")
    assert store.mesh.global_consent_tenants() == []
    assert store.mesh.global_consent(tenant_id="tenant-a")["withdrawn_at"] is not None


def test_consent_requires_the_operator_allowlist_and_approval(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    with pytest.raises(GlobalSharingError):
        plane.set_global_sharing(tenant_id="tenant-z", enabled=True, approved_by="operator-1")
    with pytest.raises(GlobalSharingError):
        plane.set_global_sharing(tenant_id="tenant-a", enabled=True)


def test_consent_is_refused_when_sharing_is_disabled(tmp_path):
    _store, plane, _signer = _plane(tmp_path, policy=_policy(enabled=False))
    with pytest.raises(GlobalSharingError):
        plane.set_global_sharing(tenant_id="tenant-a", enabled=True, approved_by="operator-1")


# --- k-anonymity / poisoning ------------------------------------------------------------


def _consent_all(plane):
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        plane.set_global_sharing(tenant_id=tenant, enabled=True, approved_by="operator-1")


def test_one_tenant_cannot_reach_a_global_rule(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    _promote(store, "tenant-a", reporters=50)
    assert compile_global_bundle(store.mesh, policy=plane.global_policy, signer_keypair=plane.global_signer_keypair, signer_key_id="mesh-global-1", clock=_clock, rng=_MedianRng()) is None


def test_two_tenants_are_still_below_the_floor(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    _promote(store, "tenant-a")
    _promote(store, "tenant-b")
    assert plane.compile_global_bundle() is None


def test_three_tenants_compile_a_signed_global_bundle(tmp_path):
    store, plane, signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    bundle = plane.compile_global_bundle()
    assert bundle is not None
    assert len(bundle.rules) == 1
    rule = bundle.rules[0]
    assert rule.provenance.reporter_count == 12
    assert rule.provenance.tenants == 3
    assert rule.provenance.privacy_mechanism == "laplace"
    assert verify_global_bundle(bundle, global_keyring=plane.trusted_global_bundle_keys()).verified is True
    assert_tenant_stripped(bundle, ["tenant-a", "tenant-b", "tenant-c"])


def test_reporter_floor_suppresses(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant, reporters=2)  # 6 reporters < 10
    assert plane.compile_global_bundle() is None


def test_capabilities_are_the_union_never_broader():
    rows = [
        {
            "tenant_id": tenant,
            "behavior_hash": BEHAVIOR_KEY,
            "descriptor_hash": f"d-{tenant}",
            "rule_id": f"mesh-r-{tenant}",
            "rule_json": json.dumps(
                {
                    "rule_id": f"mesh-r-{tenant}",
                    "match": {"behavior_class": "reverse_shell", "capabilities_all": [capability]},
                    "action": "escalate",
                    "severity": "high",
                    "confidence": 0.8,
                    "provenance": {
                        "antibody_ids": ["a" * 64],
                        "reporter_count": 4,
                        "tenants": 1,
                        "sources": ["tier1"],
                    },
                }
            ),
        }
        for tenant, capability in (("tenant-a", "spawn_shell"), ("tenant-b", "network_egress"), ("tenant-c", "spawn_shell"))
    ]
    aggregates = aggregate_global_rules(rows, policy=_policy())
    assert len(aggregates) == 1
    assert aggregates[0].match["capabilities_all"] == ["network_egress", "spawn_shell"]


def test_conflicting_scalar_criteria_are_not_shared():
    rows = []
    for tenant, kind in (("tenant-a", "mcp_tool"), ("tenant-b", "browser_agent"), ("tenant-c", "mcp_tool")):
        rows.append(
            {
                "tenant_id": tenant,
                "behavior_hash": BEHAVIOR_KEY,
                "descriptor_hash": f"d-{tenant}",
                "rule_id": f"mesh-r-{tenant}",
                "rule_json": json.dumps(
                    {
                        "rule_id": f"mesh-r-{tenant}",
                        "match": {"behavior_class": "reverse_shell", "agent_kind": kind},
                        "action": "escalate",
                        "severity": "high",
                        "confidence": 0.8,
                        "provenance": {"antibody_ids": ["a" * 64], "reporter_count": 4, "tenants": 1, "sources": ["tier1"]},
                    }
                ),
            }
        )
    assert aggregate_global_rules(rows, policy=_policy()) == []


# --- differential privacy ---------------------------------------------------------------


def test_budget_exhaustion_suppresses(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    window = plane.privacy.window_start(NOW)
    assert store.mesh.try_spend_privacy_budget(
        tenant_id="tenant-a", window_start=window, epsilon=1.0, budget=1.0
    )
    assert plane.compile_global_bundle() is None


def test_published_counts_are_noised(tmp_path):
    store, plane, _signer = _plane(tmp_path, rng=_HighRng())
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    bundle = plane.compile_global_bundle()
    assert bundle is not None
    assert bundle.rules[0].provenance.reporter_count != 12


# --- trust domain -----------------------------------------------------------------------


def test_global_bundle_rejects_tenant_keys(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    bundle = plane.compile_global_bundle()
    tenant_signer = new_keypair()
    relabeled = sign_bundle(replace(bundle, signature=None), tenant_signer, key_id="mesh-root-1")
    assert plane.verify_global_bundle(relabeled).verified is False
    assert verify_global_bundle(bundle, global_keyring=None).verified is False


def test_global_signing_requires_a_global_key_id(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    with pytest.raises(GlobalSharingError):
        compile_global_bundle(
            store.mesh,
            policy=plane.global_policy,
            signer_keypair=plane.global_signer_keypair,
            signer_key_id="mesh-root-1",
            clock=_clock,
        )


# --- retraction / expiry / status -------------------------------------------------------


def test_withdrawal_compiles_a_superseding_tombstone(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant)
    first = plane.compile_global_bundle()
    assert first.version == 1 and len(first.rules) == 1
    plane.set_global_sharing(tenant_id="tenant-c", enabled=False, approved_by="operator-1")
    second = plane.compile_global_bundle()
    assert second.version == 2
    assert second.rules == ()
    assert store.mesh.latest_global_bundle()["version"] == 2


def test_status_is_aggregate_only(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    status = plane.global_status()
    assert status["opted_in_tenants"] == 3
    assert status["enabled"] is True
    assert "tenant-a" not in json.dumps(status)


def test_reidentification_attempt_finds_nothing(tmp_path):
    """Try to recover a tenant from a compiled global bundle and fail.

    Two probes: identifier recovery (tenant ids, salts, reporter ids, DIDs) and
    count differencing (dropping one tenant must not leave a rule that reveals
    the difference -- the k/tenant floor removes the aggregate entirely).
    """
    store, plane, _signer = _plane(tmp_path)
    _consent_all(plane)
    for tenant in ("tenant-a", "tenant-b", "tenant-c"):
        _promote(store, tenant, reporters=4)
    bundle = plane.compile_global_bundle()
    document = json.dumps(bundle.to_dict(), sort_keys=True)
    for secret in ("tenant-a", "tenant-b", "tenant-c", "descriptor-tenant", "reporter_id", "did:"):
        assert secret not in document
    plane.set_global_sharing(tenant_id="tenant-c", enabled=False, approved_by="operator-1")
    after = plane.compile_global_bundle()
    assert after.rules == ()  # no residual rule exposing the 8-report remainder


def test_behavior_hash_is_the_grouping_key():
    assert behavior_hash(descriptor()) == behavior_hash(descriptor())
