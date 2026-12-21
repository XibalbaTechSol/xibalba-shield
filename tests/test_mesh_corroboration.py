"""Phase 2 corroboration, promotion and bundle-signing tests."""

from __future__ import annotations

from dataclasses import replace

import pytest

from shield.backend.mesh import (
    MeshControlPlane,
    MeshError,
    MeshPromotionError,
    MeshRateLimitError,
    MeshReplayError,
)
from shield.backend.store import ShieldStore
from shield.immunity.bundle import verify_bundle_signature
from tests.mesh_test_support import antibody, descriptor, new_keypair, public_key_b64


def _plane(tmp_path, **kwargs):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    signer = new_keypair()
    plane = MeshControlPlane(store.mesh, signer_keypair=signer, **kwargs)
    return store, plane, signer


def _contribute(plane, index: int, *, sources=("tier1",), tenant: str = "tenant-1"):
    keypair = new_keypair()
    reporter = f"reporter-{index}"
    plane.trusted_reporter_keys[reporter] = public_key_b64(keypair)
    return plane.contribute(
        tenant_id=tenant,
        antibody=antibody(
            reporter_id=reporter,
            keypair=keypair,
            nonce=f"nonce-{index}",
            tenant_ref=tenant,
            sources=sources,
        ),
    )


def test_single_reporter_cannot_promote(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    result = _contribute(plane, 1)
    assert result["corroboration"]["reporter_count"] == 1
    assert result["corroboration"]["eligible"] is False
    with pytest.raises(MeshPromotionError, match="quorum"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())


def test_three_reporters_promote_and_compile_a_signed_bundle(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index)

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert summary["reporter_count"] == 3
    assert summary["eligible"] is True

    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    bundle = plane.compile_bundle(tenant_id="tenant-1")
    assert bundle is not None
    assert bundle.version == 1
    assert [item.rule_id for item in bundle.rules] == [rule.rule_id]
    assert verify_bundle_signature(bundle, plane.trusted_bundle_keys()) is True

    tampered = replace(bundle, rules=(replace(bundle.rules[0], severity="critical"),))
    assert verify_bundle_signature(tampered, plane.trusted_bundle_keys()) is False
    assert verify_bundle_signature(bundle, {"other-key": next(iter(plane.trusted_bundle_keys().values()))}) is False


def test_advisory_only_evidence_requires_operator_approval(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index, sources=("tier2_advisory",))

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert summary["eligible"] is True
    assert "operator approval" in summary["reason"]

    with pytest.raises(MeshPromotionError, match="approval"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    rule = plane.promote(
        tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash(), approved_by="operator-1"
    )
    assert rule.action == "escalate"


def test_contain_promotion_is_disabled_in_v1(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index)
    with pytest.raises(MeshPromotionError, match="contain"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash(), action="contain")


def test_replayed_antibody_is_refused(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    keypair = new_keypair()
    plane.trusted_reporter_keys["reporter-r"] = public_key_b64(keypair)
    record = antibody(reporter_id="reporter-r", keypair=keypair, nonce="nonce-r")
    plane.contribute(tenant_id="tenant-1", antibody=record)
    with pytest.raises(MeshReplayError):
        plane.contribute(tenant_id="tenant-1", antibody=record)


def test_bad_signature_is_refused(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    keypair = new_keypair()
    plane.trusted_reporter_keys["reporter-r"] = public_key_b64(keypair)
    signed = antibody(reporter_id="reporter-r", keypair=keypair)
    tampered = replace(signed, label="benign")
    with pytest.raises(MeshError, match="signature"):
        plane.contribute(tenant_id="tenant-1", antibody=tampered)


def test_untrusted_reporter_is_refused(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    keypair = new_keypair()
    with pytest.raises(MeshError, match="not trusted"):
        plane.contribute(tenant_id="tenant-1", antibody=antibody(reporter_id="stranger", keypair=keypair))


def test_tenant_mismatch_is_refused(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    keypair = new_keypair()
    plane.trusted_reporter_keys["reporter-r"] = public_key_b64(keypair)
    with pytest.raises(MeshError, match="tenant"):
        plane.contribute(
            tenant_id="tenant-1",
            antibody=antibody(reporter_id="reporter-r", keypair=keypair, tenant_ref="tenant-2"),
        )


def test_reporter_rate_limit(tmp_path):
    _store, plane, _signer = _plane(tmp_path, max_antibodies_per_reporter_per_hour=1)
    keypair = new_keypair()
    plane.trusted_reporter_keys["reporter-r"] = public_key_b64(keypair)
    plane.contribute(tenant_id="tenant-1", antibody=antibody(reporter_id="reporter-r", keypair=keypair, nonce="n-1"))
    with pytest.raises(MeshRateLimitError):
        plane.contribute(
            tenant_id="tenant-1", antibody=antibody(reporter_id="reporter-r", keypair=keypair, nonce="n-2")
        )


def test_trust_weighting_can_block_quorum(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index)
    for index in range(3):
        store.mesh.set_reporter_trust(tenant_id="tenant-1", reporter_id=f"reporter-{index}", trust_weight=0.1)

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert summary["reporter_count"] == 3
    assert summary["weighted_reporters"] == pytest.approx(0.3)
    assert summary["eligible"] is False
    with pytest.raises(MeshPromotionError, match="quorum"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())


def test_duplicate_from_same_reporter_does_not_inflate_quorum(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    keypair = new_keypair()
    plane.trusted_reporter_keys["reporter-r"] = public_key_b64(keypair)
    first = plane.contribute(
        tenant_id="tenant-1", antibody=antibody(reporter_id="reporter-r", keypair=keypair, nonce="n-1")
    )
    second = plane.contribute(
        tenant_id="tenant-1", antibody=antibody(reporter_id="reporter-r", keypair=keypair, nonce="n-2")
    )
    assert first["stored"] is True
    assert second["stored"] is False
    assert second["corroboration"]["reporter_count"] == 1


def test_retraction_removes_the_rule_and_publishes_a_tombstone(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index)
    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert plane.compile_bundle(tenant_id="tenant-1").version == 1

    with pytest.raises(MeshPromotionError, match="approved_by"):
        plane.retract(tenant_id="tenant-1", rule_id=rule.rule_id, approved_by="")
    assert plane.retract(tenant_id="tenant-1", rule_id=rule.rule_id, approved_by="operator-1") is True

    tombstone = plane.compile_bundle(tenant_id="tenant-1", force=True)
    assert tombstone is not None
    assert tombstone.version == 2
    assert tombstone.rules == ()
    with pytest.raises(MeshPromotionError, match="no active"):
        plane.retract(tenant_id="tenant-1", rule_id=rule.rule_id, approved_by="operator-1")


def test_candidates_are_tenant_scoped(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index)
    assert len(plane.candidates(tenant_id="tenant-1")) == 1
    assert plane.candidates(tenant_id="tenant-2") == []
