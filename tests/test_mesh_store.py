"""Phase 2 store tests: tenant-scoped persistence, dedupe, replay and retention."""

from __future__ import annotations

from shield.backend.store import ShieldStore
from shield.immunity.bundle import behavior_hash
from tests.mesh_test_support import antibody, bundle, descriptor, now_iso


def _store(tmp_path) -> ShieldStore:
    return ShieldStore(tmp_path / "shield.sqlite3")


def test_mesh_store_initializes_with_the_backend(tmp_path):
    store = _store(tmp_path)
    status = store.mesh.status(tenant_id="tenant-1")
    assert status["antibodies"] == 0
    assert status["bundles"] == 0


def test_duplicate_antibody_is_counted_once(tmp_path):
    store = _store(tmp_path)
    record = antibody()
    assert store.mesh.record_antibody(tenant_id="tenant-1", antibody=record) is True
    assert store.mesh.record_antibody(tenant_id="tenant-1", antibody=record) is False
    assert store.mesh.status(tenant_id="tenant-1")["antibodies"] == 1


def test_tenants_are_isolated(tmp_path):
    store = _store(tmp_path)
    store.mesh.record_antibody(tenant_id="tenant-a", antibody=antibody(reporter_id="r-a", tenant_ref="tenant-a", nonce="n-a"))
    store.mesh.record_antibody(tenant_id="tenant-b", antibody=antibody(reporter_id="r-b", tenant_ref="tenant-b", nonce="n-b"))
    assert store.mesh.status(tenant_id="tenant-a")["antibodies"] == 1
    assert store.mesh.status(tenant_id="tenant-b")["antibodies"] == 1
    rows_a = store.mesh.corroboration_rows(
        tenant_id="tenant-a", behavior_hash=behavior_hash(descriptor()), since_iso="1970-01-01T00:00:00Z"
    )
    assert [row["reporter_id"] for row in rows_a] == ["r-a"]


def test_nonce_is_single_use(tmp_path):
    store = _store(tmp_path)
    kwargs = dict(tenant_id="tenant-1", reporter_id="r-1", nonce="nonce-1", expires_at=now_iso())
    assert store.mesh.consume_nonce(**kwargs) is True
    assert store.mesh.consume_nonce(**kwargs) is False


def test_corroboration_rows_aggregate_per_reporter(tmp_path):
    store = _store(tmp_path)
    for index in range(3):
        store.mesh.record_antibody(
            tenant_id="tenant-1",
            antibody=antibody(reporter_id=f"reporter-{index}", nonce=f"nonce-{index}"),
        )
    rows = store.mesh.corroboration_rows(
        tenant_id="tenant-1", behavior_hash=behavior_hash(descriptor()), since_iso="1970-01-01T00:00:00Z"
    )
    assert len(rows) == 3
    assert all(row["contributions"] == 1 for row in rows)


def test_bundle_versioning_and_latest(tmp_path):
    store = _store(tmp_path)
    first = bundle(version=1)
    second = bundle(version=2)
    assert store.mesh.save_bundle(tenant_id="tenant-1", bundle=first) is True
    assert store.mesh.save_bundle(tenant_id="tenant-1", bundle=first) is False
    assert store.mesh.save_bundle(tenant_id="tenant-1", bundle=second) is True
    latest = store.mesh.latest_bundle(tenant_id="tenant-1")
    assert latest is not None and latest["version"] == 2
    assert store.mesh.next_bundle_version(tenant_id="tenant-1") == 3
    assert store.mesh.latest_bundle(tenant_id="tenant-2") is None


def test_reporter_trust_is_bounded_and_stored(tmp_path):
    store = _store(tmp_path)
    store.mesh.set_reporter_trust(tenant_id="tenant-1", reporter_id="r-1", trust_weight=0.25)
    assert store.mesh.reporter_trust(tenant_id="tenant-1", reporter_id="r-1") == 0.25
    assert store.mesh.reporter_trust(tenant_id="tenant-1", reporter_id="unknown") == 1.0
    try:
        store.mesh.set_reporter_trust(tenant_id="tenant-1", reporter_id="r-1", trust_weight=1.5)
    except ValueError:
        pass
    else:  # pragma: no cover - the bound is the point
        raise AssertionError("trust_weight above 1 must be rejected")


def test_prune_respects_retention_windows(tmp_path):
    store = _store(tmp_path)
    store.mesh.record_antibody(tenant_id="tenant-1", antibody=antibody(), received_at="2026-01-01T00:00:00Z")
    removed = store.mesh.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
    )
    assert removed["antibodies"] == 1
    assert store.mesh.status(tenant_id="tenant-1")["antibodies"] == 0


def test_audit_log_is_tenant_scoped(tmp_path):
    store = _store(tmp_path)
    store.mesh.record_antibody(tenant_id="tenant-a", antibody=antibody(tenant_ref="tenant-a"))
    store.mesh.record_antibody(tenant_id="tenant-b", antibody=antibody(tenant_ref="tenant-b", reporter_id="r-b", nonce="n-b"))
    audit_a = store.mesh.list_audit(tenant_id="tenant-a")
    audit_b = store.mesh.list_audit(tenant_id="tenant-b")
    assert [entry["event_type"] for entry in audit_a] == ["antibody_accepted"]
    assert [entry["event_type"] for entry in audit_b] == ["antibody_accepted"]
    assert audit_a[0]["detail"]["reporter_id"] != audit_b[0]["detail"]["reporter_id"]
