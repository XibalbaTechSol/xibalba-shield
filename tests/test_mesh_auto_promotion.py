"""Automatic promotion for mesh behavior clusters (shadow-first, default off).

The gate is policy-driven and measured: these tests pin the default-off posture,
shadow recording, every threshold boundary, the hard refusals, the kill switch,
regression rollback, tenant isolation and metrics pruning.

All fixtures are synthetic class-only descriptors -- no telemetry.
"""

from __future__ import annotations

import pytest

from shield.backend.mesh import AutoPromotionPolicy, MeshControlPlane, MeshPromotionError
from shield.backend.store import ShieldStore
from shield.immunity.keyring import KeyringEntry, MeshKeyring
from shield.schemas.antibody import SlmEvidence
from tests.mesh_test_support import antibody, descriptor, new_keypair, public_key_b64

TENANT = "tenant-1"


def _plane(tmp_path, **kwargs) -> tuple[ShieldStore, MeshControlPlane, object]:
    store = ShieldStore(tmp_path / "shield.sqlite3")
    signer = new_keypair()
    plane = MeshControlPlane(store.mesh, signer_keypair=signer, **kwargs)
    return store, plane, signer


def _policy(**overrides) -> AutoPromotionPolicy:
    base = dict(mode="shadow", min_precision=0.8, max_fp_rate=0.5, min_samples=3)
    base.update(overrides)
    return AutoPromotionPolicy(**base)


def _seed(
    store: ShieldStore,
    *,
    tenant: str = TENANT,
    malicious: int = 0,
    benign: int = 0,
    suspicious: int = 0,
    start: int = 0,
    sources: tuple[str, ...] = ("tier1",),
) -> int:
    """Store labeled antibodies in one behavior cluster.

    Only the SLM confidence varies, and it is excluded from the behavior hash, so
    every row lands in the same cluster while keeping a distinct descriptor hash
    (the store dedupes on tenant/descriptor/reporter).
    """
    index = start
    for label, count in (("malicious", malicious), ("benign", benign), ("suspicious", suspicious)):
        for _ in range(count):
            store.mesh.record_antibody(
                tenant_id=tenant,
                antibody=antibody(
                    reporter_id=f"reporter-{index}",
                    tenant_ref=tenant,
                    nonce=f"nonce-{index}",
                    label=label,
                    sources=sources,
                    descriptor_value=descriptor(slm=SlmEvidence(confidence=round(index / 1000, 3))),
                ),
            )
            index += 1
    return index


def _auto_events(store: ShieldStore, tenant: str = TENANT) -> list[dict]:
    return [
        entry
        for entry in store.mesh.list_audit(tenant_id=tenant)
        if entry["event_type"].startswith("auto_promote")
    ]


# --- posture ------------------------------------------------------------------


def test_default_is_off_and_writes_nothing(tmp_path):
    store, plane, _signer = _plane(tmp_path)
    assert plane.auto_promotion.mode == "off"
    _seed(store, malicious=5)

    assert plane.evaluate_auto_promotion(tenant_id=TENANT) == []
    assert store.mesh.promotion_metrics(tenant_id=TENANT) == []
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []
    assert _auto_events(store) == []


def test_policy_from_env():
    policy = AutoPromotionPolicy.from_env(
        {
            "SHIELD_MESH_AUTO_PROMOTE": "shadow",
            "SHIELD_MESH_AUTO_PROMOTE_MIN_PRECISION": "0.9",
            "SHIELD_MESH_AUTO_PROMOTE_MAX_FP_RATE": "0.1",
            "SHIELD_MESH_AUTO_PROMOTE_MIN_SAMPLES": "7",
            "SHIELD_MESH_AUTO_PROMOTE_KILL_SWITCH": "true",
        }
    )
    assert policy.mode == "shadow"
    assert policy.kill_switch is True
    assert policy.effective_mode == "off"
    assert policy.min_precision == pytest.approx(0.9)
    assert policy.max_fp_rate == pytest.approx(0.1)
    assert policy.min_samples == 7

    with pytest.raises(ValueError, match="mode"):
        AutoPromotionPolicy.from_env({"SHIELD_MESH_AUTO_PROMOTE": "sometimes"})


# --- shadow -------------------------------------------------------------------


def test_shadow_records_metrics_and_audit_without_promoting(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy())
    _seed(store, malicious=3)

    decisions = plane.evaluate_auto_promotion(tenant_id=TENANT)

    assert [decision["outcome"] for decision in decisions] == ["would_promote"]
    metrics = store.mesh.promotion_metrics(tenant_id=TENANT)
    assert len(metrics) == 1
    assert metrics[0]["samples"] == 3
    assert metrics[0]["true_positive"] == 3
    assert metrics[0]["false_positive"] == 0
    assert metrics[0]["precision"] == pytest.approx(1.0)
    # Shadow never promotes.
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []
    assert store.mesh.active_rule_ids(tenant_id=TENANT) == []
    events = _auto_events(store)
    assert [event["event_type"] for event in events] == ["auto_promote_shadow"]
    assert events[0]["detail"]["thresholds"]["min_precision"] == pytest.approx(0.8)


# --- threshold boundaries -----------------------------------------------------


@pytest.mark.parametrize(
    "seed_kwargs,policy_kwargs,outcome,reason",
    [
        # Volume: 4 labeled observations, floor is 5.
        (dict(malicious=4), dict(min_samples=5, min_precision=0.0, max_fp_rate=1.0), "refused", "observation volume"),
        # Precision boundary: 3/5 = 0.6 < 0.8.
        (dict(malicious=3, benign=2), dict(min_samples=5, min_precision=0.8, max_fp_rate=1.0), "refused", "precision"),
        # FP-rate boundary: 1/5 = 0.2 > 0.1.
        (dict(malicious=4, benign=1), dict(min_samples=5, min_precision=0.0, max_fp_rate=0.1), "refused", "false-positive"),
        # Exactly on both boundaries: precision 0.8 and FP rate 0.2 pass.
        (dict(malicious=4, benign=1), dict(min_samples=5, min_precision=0.8, max_fp_rate=0.2), "would_promote", ""),
    ],
)
def test_threshold_boundaries(tmp_path, seed_kwargs, policy_kwargs, outcome, reason):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(**policy_kwargs))
    _seed(store, **seed_kwargs)

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == outcome
    if reason:
        assert reason in decision["reason"]


def test_suspicious_labels_are_excluded_from_the_estimator(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(min_samples=3))
    _seed(store, malicious=3, suspicious=4)

    metrics = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]["metrics"]

    assert metrics["samples"] == 3
    assert metrics["true_positive"] == 3
    assert metrics["false_positive"] == 0


# --- hard refusals ------------------------------------------------------------


def test_contain_is_refused(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(mode="enforce", action="contain"))
    _seed(store, malicious=5)

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == "refused"
    assert "contain" in decision["reason"]
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []


def test_advisory_only_evidence_is_refused(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(mode="enforce"))
    _seed(store, malicious=5, sources=("tier2_advisory",))

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == "refused"
    assert "advisory-only" in decision["reason"]
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []


def test_widened_fuzzy_cluster_is_refused(tmp_path):
    store, plane, _signer = _plane(
        tmp_path,
        clustering="fuzzy",
        fuzzy_threshold=0.5,
        auto_promotion=_policy(mode="enforce"),
    )
    _seed(store, malicious=5)

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == "refused"
    assert "widened fuzzy cluster" in decision["reason"]
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []


def test_automatic_promotion_requires_a_current_signer_key(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    plane = MeshControlPlane(store.mesh, auto_promotion=_policy(mode="enforce"))
    _seed(store, malicious=5)

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == "refused"
    assert "signer key" in decision["reason"]
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []


def test_retired_keyring_entry_blocks_automatic_promotion(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    signer = new_keypair()
    keyring = MeshKeyring(
        (
            KeyringEntry(
                key_id="mesh-root-1",
                public_key=public_key_b64(signer),
                state="retired",
            ),
        )
    )
    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=signer,
        signer_keyring=keyring,
        auto_promotion=_policy(mode="enforce"),
    )
    _seed(store, malicious=5)

    decision = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert decision["outcome"] == "refused"
    assert "retired" in decision["reason"]


# --- kill switch --------------------------------------------------------------


def test_kill_switch_stops_all_automatic_activity(tmp_path):
    store, plane, _signer = _plane(
        tmp_path, auto_promotion=_policy(mode="enforce", kill_switch=True)
    )
    _seed(store, malicious=5)

    assert plane.auto_promotion.effective_mode == "off"
    assert plane.evaluate_auto_promotion(tenant_id=TENANT) == []
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []
    assert store.mesh.promotion_metrics(tenant_id=TENANT) == []
    assert _auto_events(store) == []

    # The runtime brake has the same effect as the env-backed one.
    plane.set_auto_promotion(_policy(mode="enforce"))
    plane.disable_auto_promotion()
    assert plane.evaluate_auto_promotion(tenant_id=TENANT) == []
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []


# --- enforce, rollback and retraction -----------------------------------------


def test_enforce_promotes_then_rolls_back_on_precision_regression(tmp_path):
    store, plane, _signer = _plane(
        tmp_path, auto_promotion=_policy(mode="enforce", min_samples=5, min_precision=0.8, max_fp_rate=0.5)
    )
    _seed(store, malicious=5)

    first = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]
    assert first["outcome"] == "promoted"
    rules = store.mesh.promoted_rules(tenant_id=TENANT)
    assert len(rules) == 1
    assert rules[0].provenance.suppressed or rules[0].provenance.reporter_count >= 1

    # Two benign observations push precision to 5/7 = 0.714 < 0.8.
    _seed(store, benign=2, start=5)
    second = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]

    assert second["outcome"] == "rolled_back"
    assert "precision regression" in second["reason"]
    assert store.mesh.promoted_rules(tenant_id=TENANT) == []
    assert store.mesh.active_rule_ids(tenant_id=TENANT) == []
    assert "auto_promote_rolled_back" in [event["event_type"] for event in _auto_events(store)]


def test_manual_rollback_is_limited_to_automatic_rules_and_retract_still_works(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(mode="enforce"))
    _seed(store, malicious=5)
    descriptor_hash = plane.candidates(tenant_id=TENANT)[0].descriptor_hash
    rule = plane.promote(tenant_id=TENANT, descriptor_hash=descriptor_hash, approved_by="operator-1")

    with pytest.raises(MeshPromotionError, match="automatic"):
        plane.rollback_auto_promotion(tenant_id=TENANT, rule_id=rule.rule_id, reason="not automatic")
    # The operator retraction path is unchanged.
    assert plane.retract(tenant_id=TENANT, rule_id=rule.rule_id, approved_by="operator-1") is True


def test_manual_rollback_of_an_automatic_rule(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(mode="enforce"))
    _seed(store, malicious=5)
    rule_id = plane.evaluate_auto_promotion(tenant_id=TENANT)[0]["rule_id"]

    assert plane.rollback_auto_promotion(tenant_id=TENANT, rule_id=rule_id, reason="operator review") is True
    assert store.mesh.active_rule_ids(tenant_id=TENANT) == []
    with pytest.raises(MeshPromotionError, match="no active automatic"):
        plane.rollback_auto_promotion(tenant_id=TENANT, rule_id=rule_id, reason="again")


# --- tenant isolation ---------------------------------------------------------


def test_tenants_are_isolated(tmp_path):
    store, plane, _signer = _plane(tmp_path, auto_promotion=_policy(mode="enforce", min_samples=3))
    _seed(store, tenant="tenant-a", malicious=3)
    _seed(store, tenant="tenant-b", malicious=1)

    promoted_a = plane.evaluate_auto_promotion(tenant_id="tenant-a")
    promoted_b = plane.evaluate_auto_promotion(tenant_id="tenant-b")

    assert promoted_a[0]["outcome"] == "promoted"
    assert promoted_b[0]["outcome"] == "refused"
    assert "quorum" in promoted_b[0]["reason"]
    assert len(store.mesh.promoted_rules(tenant_id="tenant-a")) == 1
    assert store.mesh.promoted_rules(tenant_id="tenant-b") == []
    metrics_a = store.mesh.promotion_metrics(tenant_id="tenant-a")
    metrics_b = store.mesh.promotion_metrics(tenant_id="tenant-b")
    assert metrics_a[0]["samples"] == 3
    assert metrics_b[0]["samples"] == 1


# --- pruning ------------------------------------------------------------------


def test_metrics_are_pruned_by_updated_at(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    store.mesh.record_promotion_metrics(
        tenant_id=TENANT,
        behavior_hash="a" * 64,
        samples=3,
        true_positive=3,
        false_positive=0,
        precision=1.0,
        updated_at="2026-01-01T00:00:00Z",
    )
    store.mesh.record_promotion_metrics(
        tenant_id=TENANT,
        behavior_hash="b" * 64,
        samples=3,
        true_positive=2,
        false_positive=1,
        precision=2 / 3,
        updated_at="2026-12-01T00:00:00Z",
    )

    removed = store.mesh.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
        metrics_before_iso="2026-06-01T00:00:00Z",
    )

    assert removed["promotion_metrics"] == 1
    remaining = store.mesh.promotion_metrics(tenant_id=TENANT)
    assert [row["behavior_hash"] for row in remaining] == ["b" * 64]
