"""Differential privacy for mesh-published aggregates.

These tests pin the privacy boundary: published counts are noised or suppressed,
budgets are per tenant and per window, and the promotion gate keeps reading the
true counts. Deterministic RNGs and a fixed clock keep every assertion exact.
"""

from __future__ import annotations

import random
import statistics
from datetime import datetime, timedelta, timezone

import pytest

from shield.backend.mesh import MeshControlPlane, MeshPromotionError
from shield.backend.store import ShieldStore
from shield.immunity.privacy import (
    MECHANISM_LAPLACE,
    MECHANISM_SUPPRESSED,
    PrivacyAccountant,
    laplace_noise,
    noisy_count,
)
from shield.schemas.antibody import BundleProvenance
from tests.mesh_test_support import antibody, descriptor, new_keypair, public_key_b64

NOW = datetime(2026, 12, 20, 10, 30, tzinfo=timezone.utc)


class ZeroNoise:
    """Laplace inverse-CDF is exactly zero at 0.5, so counts stay unchanged."""

    def random(self) -> float:
        return 0.5


class SequenceRandom:
    """Cycles a fixed sequence: 1.0 pushes noise positive, 0.0 negative."""

    def __init__(self, values: list[float]) -> None:
        self._values = list(values)
        self._index = 0

    def random(self) -> float:
        value = self._values[self._index % len(self._values)]
        self._index += 1
        return value


def _clock() -> datetime:
    return NOW


def _accountant(tmp_path, *, rng=None, clock=None, **kwargs) -> tuple[ShieldStore, PrivacyAccountant]:
    store = ShieldStore(tmp_path / "shield.sqlite3")
    accountant = PrivacyAccountant(
        store.mesh,
        rng=rng if rng is not None else ZeroNoise(),
        clock=clock or _clock,
        **kwargs,
    )
    return store, accountant


def _plane(tmp_path, *, accountant=None, rng=None, **kwargs) -> tuple[ShieldStore, MeshControlPlane]:
    store = ShieldStore(tmp_path / "shield.sqlite3")
    if accountant is None:
        accountant = PrivacyAccountant(
            store.mesh,
            epsilon_budget=100.0,
            k_min=0,
            rng=rng if rng is not None else ZeroNoise(),
            clock=_clock,
        )
    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=new_keypair(),
        privacy=accountant,
        clock=_clock,
        **kwargs,
    )
    return store, plane


def _contribute(plane: MeshControlPlane, index: int, *, tenant: str = "tenant-1") -> dict:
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
        ),
    )


# --- the Laplace mechanism ---------------------------------------------------


def test_laplace_noise_is_centered_and_seed_deterministic():
    samples = [noisy_count(100, epsilon=0.5, rng=random.Random(seed)) for seed in range(300)]
    assert statistics.mean(samples) == pytest.approx(100, abs=2.0)
    assert len(set(samples)) > 5
    assert noisy_count(100, epsilon=0.5, rng=random.Random(11)) == noisy_count(
        100, epsilon=0.5, rng=random.Random(11)
    )


def test_smaller_epsilon_produces_wider_noise():
    wide = [noisy_count(100, epsilon=0.1, rng=random.Random(seed)) for seed in range(200)]
    narrow = [noisy_count(100, epsilon=1.0, rng=random.Random(seed)) for seed in range(200)]
    assert statistics.pstdev(wide) > statistics.pstdev(narrow)


def test_laplace_noise_rejects_non_positive_epsilon():
    with pytest.raises(ValueError, match="epsilon"):
        laplace_noise(epsilon=0.0, rng=ZeroNoise())


# --- k-min and budget --------------------------------------------------------


def test_counts_below_k_min_are_suppressed_without_spending(tmp_path):
    store, accountant = _accountant(tmp_path, k_min=5)

    below = accountant.publish_count(4, tenant_id="tenant-1")
    assert below.suppressed is True
    assert below.value is None
    assert below.mechanism == MECHANISM_SUPPRESSED
    assert below.epsilon is None
    assert store.mesh.privacy_budget_spent(tenant_id="tenant-1", window_start=accountant.window_start()) == 0.0

    at_floor = accountant.publish_count(5, tenant_id="tenant-1")
    assert at_floor.suppressed is False
    assert at_floor.value == 5
    assert at_floor.mechanism == MECHANISM_LAPLACE
    assert at_floor.epsilon == accountant.epsilon_per_query


def test_budget_exhaustion_suppresses_instead_of_publishing_raw(tmp_path):
    store, accountant = _accountant(
        tmp_path, epsilon_per_query=0.5, epsilon_budget=1.0, k_min=0
    )

    assert accountant.publish_count(10, tenant_id="tenant-1").value == 10
    assert accountant.publish_count(10, tenant_id="tenant-1").value == 10
    exhausted = accountant.publish_count(10, tenant_id="tenant-1")

    assert exhausted.suppressed is True
    assert exhausted.value is None
    assert exhausted.epsilon is None
    assert "budget" in exhausted.reason
    assert store.mesh.privacy_budget_spent(
        tenant_id="tenant-1", window_start=accountant.window_start()
    ) == pytest.approx(1.0)


def test_budget_is_isolated_per_tenant(tmp_path):
    _store, accountant = _accountant(
        tmp_path, epsilon_per_query=0.5, epsilon_budget=1.0, k_min=0
    )
    assert accountant.publish_count(10, tenant_id="tenant-a").suppressed is False
    assert accountant.publish_count(10, tenant_id="tenant-a").suppressed is False
    assert accountant.publish_count(10, tenant_id="tenant-a").suppressed is True
    assert accountant.publish_count(10, tenant_id="tenant-b").suppressed is False


def test_budget_window_rolls_over(tmp_path):
    moment = [NOW]
    _store, accountant = _accountant(
        tmp_path,
        epsilon_per_query=0.5,
        epsilon_budget=1.0,
        k_min=0,
        clock=lambda: moment[0],
    )
    assert accountant.publish_count(10, tenant_id="tenant-1").suppressed is False
    assert accountant.publish_count(10, tenant_id="tenant-1").suppressed is False
    assert accountant.publish_count(10, tenant_id="tenant-1").suppressed is True

    moment[0] = NOW + timedelta(hours=1)
    assert accountant.publish_count(10, tenant_id="tenant-1").suppressed is False


# --- persistence ------------------------------------------------------------


def test_try_spend_is_atomic_and_bounded(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    spend = dict(tenant_id="tenant-1", window_start="2026-12-20T10:00:00Z", budget=1.0)

    assert store.mesh.try_spend_privacy_budget(epsilon=0.6, **spend) is True
    assert store.mesh.try_spend_privacy_budget(epsilon=0.6, **spend) is False
    assert store.mesh.privacy_budget_spent(
        tenant_id="tenant-1", window_start="2026-12-20T10:00:00Z"
    ) == pytest.approx(0.6)
    assert store.mesh.try_spend_privacy_budget(epsilon=2.0, **spend) is False
    with pytest.raises(ValueError, match="tenant_id"):
        store.mesh.try_spend_privacy_budget(
            tenant_id="", window_start="2026-12-20T10:00:00Z", epsilon=0.1, budget=1.0
        )


def test_pruning_removes_old_budget_windows_only(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    old, current = "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"
    assert store.mesh.try_spend_privacy_budget(
        tenant_id="tenant-1", window_start=old, epsilon=0.5, budget=1.0
    )
    assert store.mesh.try_spend_privacy_budget(
        tenant_id="tenant-1", window_start=current, epsilon=0.5, budget=1.0
    )

    removed = store.mesh.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
        privacy_before_iso="2026-06-01T00:00:00Z",
    )

    assert removed["privacy_budget"] == 1
    assert store.mesh.privacy_budget_spent(tenant_id="tenant-1", window_start=old) == 0.0
    assert store.mesh.privacy_budget_spent(tenant_id="tenant-1", window_start=current) == pytest.approx(0.5)


# --- the gate keeps the true counts ------------------------------------------


def test_noised_count_cannot_grant_eligibility(tmp_path):
    _store, plane = _plane(tmp_path, rng=SequenceRandom([1.0]))
    _contribute(plane, 1)
    hash_value = descriptor().descriptor_hash()

    entry = plane.queue(tenant_id="tenant-1")[0]
    assert entry["reporter_count"] > 3  # noise pushed the published count up...
    assert entry["eligible"] is False  # ...but the gate still saw one reporter
    with pytest.raises(MeshPromotionError, match="quorum"):
        plane.promote(tenant_id="tenant-1", descriptor_hash=hash_value)


def test_noised_count_cannot_block_eligibility(tmp_path):
    _store, plane = _plane(tmp_path, rng=SequenceRandom([0.0]))
    for index in range(3):
        _contribute(plane, index)

    entry = plane.queue(tenant_id="tenant-1")[0]
    assert entry["reporter_count"] == 0  # noise pushed the published count down...
    assert entry["eligible"] is True  # ...but the gate still saw three reporters
    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())
    assert rule.provenance.suppressed is True
    assert rule.provenance.reporter_count == 0


# --- bundle provenance -------------------------------------------------------


def test_provenance_reports_mechanism_and_epsilon(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=new_keypair(),
        privacy=PrivacyAccountant(store.mesh, rng=ZeroNoise(), clock=_clock, k_min=5),
        clock=_clock,
    )
    for index in range(5):
        _contribute(plane, index)

    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())

    assert rule.provenance.reporter_count == 5
    assert rule.provenance.privacy_mechanism == MECHANISM_LAPLACE
    assert rule.provenance.privacy_epsilon == plane.privacy.epsilon_per_query
    assert rule.provenance.suppressed is False


def test_provenance_is_suppressed_below_k_min(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=new_keypair(),
        privacy=PrivacyAccountant(store.mesh, rng=ZeroNoise(), clock=_clock, k_min=5),
        clock=_clock,
    )
    for index in range(3):
        _contribute(plane, index)

    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())

    assert rule.provenance.suppressed is True
    assert rule.provenance.reporter_count == 0
    assert rule.provenance.privacy_mechanism == MECHANISM_SUPPRESSED
    assert rule.provenance.privacy_epsilon is None


def test_provenance_fails_closed_when_budget_is_spent(tmp_path):
    store, accountant = _accountant(
        tmp_path, epsilon_per_query=0.5, epsilon_budget=0.5, k_min=0
    )
    plane = MeshControlPlane(
        store.mesh, signer_keypair=new_keypair(), privacy=accountant, clock=_clock
    )
    for index in range(3):
        _contribute(plane, index)
    assert store.mesh.try_spend_privacy_budget(
        tenant_id="tenant-1", window_start=accountant.window_start(), epsilon=0.5, budget=0.5
    )

    rule = plane.promote(tenant_id="tenant-1", descriptor_hash=descriptor().descriptor_hash())

    assert rule.provenance.suppressed is True
    assert rule.provenance.reporter_count == 0


def test_provenance_round_trips_privacy_metadata_and_legacy_documents():
    legacy = {
        "antibody_ids": ["a" * 64],
        "reporter_count": 3,
        "tenants": 1,
        "sources": ["tier1"],
    }
    assert BundleProvenance.from_dict(legacy).to_dict() == legacy

    private = BundleProvenance(
        antibody_ids=("a" * 64,),
        reporter_count=7,
        tenants=1,
        sources=("tier1",),
        privacy_mechanism=MECHANISM_LAPLACE,
        privacy_epsilon=0.5,
        suppressed=False,
    )
    assert BundleProvenance.from_dict(private.to_dict()) == private


# --- status ------------------------------------------------------------------


def test_status_counts_are_noised_and_suppressed(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    plane = MeshControlPlane(
        store.mesh,
        privacy=PrivacyAccountant(store.mesh, rng=ZeroNoise(), clock=_clock, k_min=5),
        clock=_clock,
    )
    for index in range(3):
        _contribute(plane, index)

    summary = plane.status(tenant_id="tenant-1")

    assert summary["antibodies"] is None
    assert summary["reporters"] is None
    assert "antibodies" in summary["privacy"]["suppressed_fields"]
    assert summary["privacy"]["mechanism"] == MECHANISM_LAPLACE
    assert summary["privacy"]["epsilon_per_query"] > 0


def test_status_publishes_when_budget_and_k_min_allow(tmp_path):
    _store, plane = _plane(tmp_path)  # k_min = 0, ample budget, zero noise
    for index in range(3):
        _contribute(plane, index)

    summary = plane.status(tenant_id="tenant-1")

    assert summary["antibodies"] == 3
    assert summary["reporters"] == 3
    assert summary["privacy"]["suppressed_fields"] == []
    assert summary["privacy"]["epsilon_spent"] == pytest.approx(5 * plane.privacy.epsilon_per_query)
