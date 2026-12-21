"""Behavior-hash clustering: configurable exact/fuzzy/adaptive corroboration."""

from __future__ import annotations

from dataclasses import replace

import pytest

from shield.backend.mesh import MeshControlPlane, MeshPromotionError
from shield.backend.store import ShieldStore
from shield.immunity.bundle import behavior_hash, descriptor_pair_similarity
from shield.schemas.antibody import PrivacyMarker, SlmEvidence
from tests.mesh_test_support import antibody, descriptor, new_keypair, public_key_b64


def _plane(tmp_path, **kwargs):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    signer = new_keypair()
    plane = MeshControlPlane(store.mesh, signer_keypair=signer, **kwargs)
    return store, plane, signer


def _contribute(plane, index, *, descriptor_value=None, sources=("tier1",), tenant="tenant-1", nonce=None):
    keypair = new_keypair()
    reporter = f"reporter-{index}"
    plane.trusted_reporter_keys[reporter] = public_key_b64(keypair)
    return plane.contribute(
        tenant_id=tenant,
        antibody=antibody(
            reporter_id=reporter,
            keypair=keypair,
            nonce=nonce or f"nonce-{index}",
            tenant_ref=tenant,
            sources=sources,
            descriptor_value=descriptor_value,
        ),
    )


def _variant(**overrides):
    return replace(descriptor(), **overrides)


def _salt(index: int):
    return _variant(
        privacy=PrivacyMarker(salt_id=f"tenant-key-{index}", k_min=5),
        slm=SlmEvidence(confidence=0.1 * index),
    )


# --- the hash itself -------------------------------------------------------------------


def test_behavior_hash_ignores_privacy_and_slm_evidence():
    assert behavior_hash(_salt(1)) == behavior_hash(_salt(7))


def test_behavior_hash_separates_behavior_classes():
    assert behavior_hash(descriptor()) != behavior_hash(_variant(behavior_class="exfiltration"))


def test_pair_similarity_never_crosses_behavior_classes():
    assert descriptor_pair_similarity(descriptor(), descriptor()) == 1.0
    assert descriptor_pair_similarity(descriptor(), _variant(behavior_class="exfiltration")) == 0.0


# --- exact mode (default) ---------------------------------------------------------------


def test_exact_mode_clusters_the_same_behavior_across_endpoint_noise(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    for index in range(3):
        _contribute(plane, index, descriptor_value=_salt(index))

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=_salt(1).descriptor_hash())
    assert summary["cluster_mode"] == "exact"
    assert summary["reporter_count"] == 3
    assert summary["eligible"] is True


def test_exact_mode_never_merges_a_different_behavior_class(tmp_path):
    _store, plane, _signer = _plane(tmp_path)
    _contribute(plane, 1)
    _contribute(plane, 2)
    _contribute(plane, 3, descriptor_value=_variant(behavior_class="exfiltration"))

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert summary["reporter_count"] == 2


# --- fuzzy / adaptive --------------------------------------------------------------------


def test_fuzzy_mode_merges_a_variant_only_above_the_threshold(tmp_path):
    loose_store, loose, _ = _plane(tmp_path / "loose", clustering="fuzzy", fuzzy_threshold=0.85)
    tight_store, tight, _ = _plane(tmp_path / "tight", clustering="fuzzy", fuzzy_threshold=0.999)
    variant = _variant(capabilities=("spawn_shell",))
    for plane in (loose, tight):
        _contribute(plane, 1)
        _contribute(plane, 2)
        _contribute(plane, 3, descriptor_value=variant)

    anchor = descriptor().descriptor_hash()
    loose_summary = loose.corroboration(tenant_id="tenant-1", descriptor_hash=anchor)
    tight_summary = tight.corroboration(tenant_id="tenant-1", descriptor_hash=anchor)
    assert loose_summary["reporter_count"] == 3
    assert loose_summary["member_descriptors"] == 2
    # Two reporters filed the exact descriptor; the variant is excluded below the threshold.
    assert tight_summary["reporter_count"] == 2
    assert tight_summary["member_descriptors"] == 1
    loose_store.close()
    tight_store.close()


def test_fuzzy_mode_counts_a_reporter_once_across_variants(tmp_path):
    _store, plane, _signer = _plane(tmp_path, clustering="fuzzy", fuzzy_threshold=0.85)
    _contribute(plane, 1, nonce="nonce-a")
    _contribute(plane, 1, nonce="nonce-b", descriptor_value=_variant(capabilities=("spawn_shell",)))

    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert summary["reporter_count"] == 1
    assert summary["weighted_reporters"] == 1.0
    assert summary["member_descriptors"] == 2


def test_fuzzy_cluster_requires_operator_approval_to_promote(tmp_path):
    store, plane, _signer = _plane(tmp_path, clustering="fuzzy", fuzzy_threshold=0.85)
    _contribute(plane, 1)
    _contribute(plane, 2)
    _contribute(plane, 3, descriptor_value=_variant(capabilities=("spawn_shell",)))

    anchor = descriptor().descriptor_hash()
    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=anchor)
    assert summary["eligible"] is True
    assert "operator approval" in summary["reason"]
    with pytest.raises(MeshPromotionError, match="operator approval"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=anchor)
    assert plane.promote(tenant_id="tenant-1", descriptor_hash=anchor, approved_by="operator-1").action == "escalate"
    promoted = [row for row in store.mesh.list_audit(tenant_id="tenant-1") if row["event_type"] == "antibody_promoted"]
    assert promoted[0]["detail"]["cluster_mode"] == "fuzzy"
    assert promoted[0]["detail"]["cluster_threshold"] == 0.85


def test_adaptive_threshold_stays_within_its_bounds(tmp_path):
    _store, plane, _signer = _plane(
        tmp_path, clustering="adaptive", adaptive_floor=0.9, adaptive_ceiling=0.95
    )
    assert plane._adaptive_threshold([]) == 0.95
    assert plane._adaptive_threshold([0.1, 0.2, 0.3]) == 0.9
    assert plane._adaptive_threshold([0.99, 0.99]) == 0.95
    for index in range(3):
        _contribute(plane, index, descriptor_value=_salt(index))
    summary = plane.corroboration(tenant_id="tenant-1", descriptor_hash=_salt(1).descriptor_hash())
    assert summary["cluster_mode"] == "adaptive"
    assert 0.9 <= summary["cluster_threshold"] <= 0.95


def test_clustering_settings_come_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("SHIELD_MESH_CLUSTERING", "fuzzy")
    monkeypatch.setenv("SHIELD_MESH_FUZZY_THRESHOLD", "0.7")
    monkeypatch.setenv("SHIELD_MESH_ADAPTIVE_FLOOR", "0.75")
    _store, plane, _signer = _plane(tmp_path)
    assert plane.clustering == "fuzzy"
    assert plane.fuzzy_threshold == 0.7
    assert plane.adaptive_floor == 0.75


@pytest.mark.parametrize(
    "kwargs",
    [
        {"clustering": "bogus"},
        {"fuzzy_threshold": 0.0},
        {"fuzzy_threshold": 1.5},
        {"adaptive_floor": 0.9, "adaptive_ceiling": 0.8},
    ],
)
def test_invalid_clustering_settings_are_refused(tmp_path, kwargs):
    with pytest.raises(ValueError):
        _plane(tmp_path, **kwargs)


# --- migration --------------------------------------------------------------------------


def test_behavior_projection_is_backfilled_for_old_rows(tmp_path):
    store, _plane_value, _signer = _plane(tmp_path)
    store.mesh.record_antibody(tenant_id="tenant-1", antibody=antibody())
    target = descriptor().descriptor_hash()
    with store.mesh._conn:
        store.mesh._conn.execute(
            "UPDATE mesh_antibodies SET behavior_hash=NULL, behavior_class=NULL WHERE descriptor_hash=?",
            (target,),
        )
    assert store.mesh.behavior_hash_of(tenant_id="tenant-1", descriptor_hash=target) is None
    store.mesh.init_schema()
    assert store.mesh.behavior_hash_of(tenant_id="tenant-1", descriptor_hash=target) == behavior_hash(descriptor())
