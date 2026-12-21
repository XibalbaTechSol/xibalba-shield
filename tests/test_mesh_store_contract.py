"""Shared MeshStore contract: the same scenarios run against SQLite and PostgreSQL.

SQLite always runs (in memory). PostgreSQL runs only when
``SHIELD_TEST_POSTGRES_DSN`` points at a reachable server; each test gets its own
throwaway schema, dropped on teardown. CI provides the server as a service
container (see ``.github/workflows/ci.yml``).
"""

from __future__ import annotations

import os
import sqlite3
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor

import pytest

from shield.backend.mesh_store import (
    MeshStore,
    create_mesh_store,
    mesh_postgres_dsn,
)
from shield.backend.store import _ThreadSafeConnection
from shield.immunity.bundle import behavior_hash
from tests.mesh_test_support import antibody, bundle, descriptor, now_iso, rule

POSTGRES_TEST_DSN_ENV = "SHIELD_TEST_POSTGRES_DSN"
ALLOWED_SQLITE_DSN = ":memory:"


def _sqlite_store() -> tuple[MeshStore, _ThreadSafeConnection]:
    raw = sqlite3.connect(ALLOWED_SQLITE_DSN, check_same_thread=False)
    raw.row_factory = sqlite3.Row
    # Match production: ShieldStore hands MeshStore a _ThreadSafeConnection, not the
    # raw sqlite3 connection, and that wrapper is what serializes concurrent requests.
    conn = _ThreadSafeConnection(raw)
    store = MeshStore(conn)
    store.init_schema()
    return store, conn


@pytest.fixture(params=["sqlite", "postgres"])
def mesh_store(request: pytest.FixtureRequest) -> Iterator[MeshStore]:
    if request.param == "sqlite":
        store, conn = _sqlite_store()
        try:
            yield store
        finally:
            conn.close()
        return

    dsn = os.environ.get(POSTGRES_TEST_DSN_ENV, "").strip()
    if not dsn:
        pytest.skip(f"set {POSTGRES_TEST_DSN_ENV} to run the postgres contract tests")
    psycopg = pytest.importorskip("psycopg")
    from psycopg.rows import dict_row

    try:
        conn = psycopg.connect(dsn, row_factory=dict_row)
    except Exception as exc:  # pragma: no cover - depends on the local server
        pytest.skip(f"postgres unavailable: {exc}")

    schema = f"mesh_contract_{uuid.uuid4().hex[:12]}"
    conn.execute(f'CREATE SCHEMA "{schema}"')
    conn.execute(f'SET search_path TO "{schema}"')
    conn.commit()
    store = MeshStore(conn)
    store.init_schema()
    try:
        yield store
    finally:
        try:
            conn.rollback()
            conn.execute(f'DROP SCHEMA "{schema}" CASCADE')
            conn.commit()
        finally:
            conn.close()


def test_initializes_with_empty_status(mesh_store: MeshStore) -> None:
    assert mesh_store.status(tenant_id="tenant-1") == {
        "tenant_id": "tenant-1",
        "antibodies": 0,
        "reporters": 0,
        "promotions": 0,
        "retracted": 0,
        "bundles": 0,
    }


def test_init_schema_is_idempotent(mesh_store: MeshStore) -> None:
    mesh_store.init_schema()
    assert mesh_store.status(tenant_id="tenant-1")["antibodies"] == 0


def test_every_mesh_table_and_projection_column_exists(mesh_store: MeshStore) -> None:
    expected = {
        "mesh_reporters": {"tenant_id", "reporter_id", "trust_weight"},
        "mesh_antibodies": {"antibody_id", "tenant_id", "behavior_hash", "behavior_class"},
        "mesh_replays": {"nonce", "tenant_id", "expires_at"},
        "mesh_promotions": {"tenant_id", "descriptor_hash", "behavior_hash", "retracted_at"},
        "mesh_bundles": {"bundle_id", "tenant_id", "version", "bundle_hash"},
        "mesh_audit": {"id", "tenant_id", "event_type", "detail_json"},
        "mesh_privacy_budget": {"tenant_id", "window_start", "epsilon_spent", "updated_at"},
        "mesh_promotion_metrics": {
            "tenant_id",
            "behavior_hash",
            "samples",
            "true_positive",
            "false_positive",
            "precision",
            "updated_at",
        },
    }
    for table, columns in expected.items():
        present = mesh_store._dialect.table_columns(mesh_store._conn, table)
        assert present, f"{table} missing on {mesh_store._dialect.name}"
        assert columns <= present, f"{table} missing {columns - present} on {mesh_store._dialect.name}"


def test_duplicate_antibody_is_counted_once(mesh_store: MeshStore) -> None:
    record = antibody()
    assert mesh_store.record_antibody(tenant_id="tenant-1", antibody=record) is True
    assert mesh_store.record_antibody(tenant_id="tenant-1", antibody=record) is False
    assert mesh_store.status(tenant_id="tenant-1")["antibodies"] == 1
    assert mesh_store.status(tenant_id="tenant-1")["reporters"] == 1


def test_tenants_are_isolated(mesh_store: MeshStore) -> None:
    mesh_store.record_antibody(
        tenant_id="tenant-a", antibody=antibody(reporter_id="r-a", tenant_ref="tenant-a", nonce="n-a")
    )
    mesh_store.record_antibody(
        tenant_id="tenant-b", antibody=antibody(reporter_id="r-b", tenant_ref="tenant-b", nonce="n-b")
    )
    assert mesh_store.status(tenant_id="tenant-a")["antibodies"] == 1
    assert mesh_store.status(tenant_id="tenant-b")["antibodies"] == 1
    rows_a = mesh_store.corroboration_rows(
        tenant_id="tenant-a",
        behavior_hash=behavior_hash(descriptor()),
        since_iso="1970-01-01T00:00:00Z",
    )
    assert [row["reporter_id"] for row in rows_a] == ["r-a"]


def test_nonce_is_single_use(mesh_store: MeshStore) -> None:
    kwargs = dict(tenant_id="tenant-1", reporter_id="r-1", nonce="nonce-1", expires_at=now_iso())
    assert mesh_store.consume_nonce(**kwargs) is True
    assert mesh_store.consume_nonce(**kwargs) is False


def test_corroboration_rows_aggregate_per_reporter(mesh_store: MeshStore) -> None:
    for index in range(3):
        mesh_store.record_antibody(
            tenant_id="tenant-1",
            antibody=antibody(reporter_id=f"reporter-{index}", nonce=f"nonce-{index}"),
        )
    rows = mesh_store.corroboration_rows(
        tenant_id="tenant-1",
        behavior_hash=behavior_hash(descriptor()),
        since_iso="1970-01-01T00:00:00Z",
    )
    assert len(rows) == 3
    assert all(row["contributions"] == 1 for row in rows)
    # GROUP_CONCAT/STRING_AGG parity: the joined columns are non-empty text.
    assert all(row["antibody_ids"] for row in rows)
    assert all(row["descriptor_hashes"] for row in rows)
    assert all(row["evidence_sources"] == "tier1" for row in rows)


def test_cluster_and_candidate_queries(mesh_store: MeshStore) -> None:
    for index in range(2):
        mesh_store.record_antibody(
            tenant_id="tenant-1",
            antibody=antibody(reporter_id=f"reporter-{index}", nonce=f"nonce-{index}"),
        )
    clusters = mesh_store.cluster_rows(
        tenant_id="tenant-1",
        behavior_class=descriptor().behavior_class,
        since_iso="1970-01-01T00:00:00Z",
    )
    assert len(clusters) == 2
    assert mesh_store.candidate_descriptor_hashes(
        tenant_id="tenant-1", since_iso="1970-01-01T00:00:00Z"
    ) == [descriptor().descriptor_hash()]
    assert mesh_store.candidate_descriptor_hashes(
        tenant_id="tenant-2", since_iso="1970-01-01T00:00:00Z"
    ) == []


def test_bundle_versioning_and_latest(mesh_store: MeshStore) -> None:
    first = bundle(version=1)
    second = bundle(version=2)
    assert mesh_store.save_bundle(tenant_id="tenant-1", bundle=first) is True
    assert mesh_store.save_bundle(tenant_id="tenant-1", bundle=first) is False
    assert mesh_store.save_bundle(tenant_id="tenant-1", bundle=second) is True
    latest = mesh_store.latest_bundle(tenant_id="tenant-1")
    assert latest is not None and latest["version"] == 2
    assert latest["bundle"]["bundle_id"] == second.bundle_id
    assert mesh_store.next_bundle_version(tenant_id="tenant-1") == 3
    assert mesh_store.latest_bundle(tenant_id="tenant-2") is None


def test_reporter_trust_is_bounded_and_stored(mesh_store: MeshStore) -> None:
    mesh_store.set_reporter_trust(tenant_id="tenant-1", reporter_id="r-1", trust_weight=0.25)
    assert mesh_store.reporter_trust(tenant_id="tenant-1", reporter_id="r-1") == 0.25
    assert mesh_store.reporter_trust(tenant_id="tenant-1", reporter_id="unknown") == 1.0
    with pytest.raises(ValueError):
        mesh_store.set_reporter_trust(tenant_id="tenant-1", reporter_id="r-1", trust_weight=1.5)


def test_privacy_budget_is_atomic_and_bounded(mesh_store: MeshStore) -> None:
    spend = dict(tenant_id="tenant-1", window_start="2026-12-20T10:00:00Z", budget=1.0)
    assert mesh_store.try_spend_privacy_budget(epsilon=0.6, **spend) is True
    assert mesh_store.try_spend_privacy_budget(epsilon=0.6, **spend) is False
    assert mesh_store.privacy_budget_spent(
        tenant_id="tenant-1", window_start="2026-12-20T10:00:00Z"
    ) == pytest.approx(0.6)
    assert mesh_store.try_spend_privacy_budget(epsilon=2.0, **spend) is False
    with pytest.raises(ValueError):
        mesh_store.try_spend_privacy_budget(
            tenant_id="", window_start="2026-12-20T10:00:00Z", epsilon=0.1, budget=1.0
        )


def test_privacy_budget_is_pruned_by_window(mesh_store: MeshStore) -> None:
    old, current = "2026-01-01T00:00:00Z", "2026-12-01T00:00:00Z"
    assert mesh_store.try_spend_privacy_budget(
        tenant_id="tenant-1", window_start=old, epsilon=0.5, budget=1.0
    )
    assert mesh_store.try_spend_privacy_budget(
        tenant_id="tenant-1", window_start=current, epsilon=0.5, budget=1.0
    )
    removed = mesh_store.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
        privacy_before_iso="2026-06-01T00:00:00Z",
    )
    assert removed["privacy_budget"] == 1
    assert mesh_store.privacy_budget_spent(tenant_id="tenant-1", window_start=old) == 0.0
    assert mesh_store.privacy_budget_spent(
        tenant_id="tenant-1", window_start=current
    ) == pytest.approx(0.5)


def test_promotion_metrics_roundtrip_and_prune(mesh_store: MeshStore) -> None:
    mesh_store.record_promotion_metrics(
        tenant_id="tenant-1",
        behavior_hash="bh-1",
        samples=5,
        true_positive=4,
        false_positive=1,
        precision=0.8,
        updated_at="2026-01-01T00:00:00Z",
    )
    rows = mesh_store.promotion_metrics(tenant_id="tenant-1")
    assert rows == [
        {
            "tenant_id": "tenant-1",
            "behavior_hash": "bh-1",
            "samples": 5,
            "true_positive": 4,
            "false_positive": 1,
            "precision": 0.8,
            "updated_at": "2026-01-01T00:00:00Z",
        }
    ]
    # Upsert on the primary key, not a second row.
    mesh_store.record_promotion_metrics(
        tenant_id="tenant-1",
        behavior_hash="bh-1",
        samples=6,
        true_positive=5,
        false_positive=1,
        precision=5 / 6,
        updated_at="2026-02-01T00:00:00Z",
    )
    assert len(mesh_store.promotion_metrics(tenant_id="tenant-1")) == 1
    assert mesh_store.promotion_metrics(tenant_id="tenant-1", behavior_hash="bh-1")[0]["samples"] == 6
    assert mesh_store.promotion_metrics(tenant_id="tenant-2") == []

    removed = mesh_store.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
        metrics_before_iso="2026-06-01T00:00:00Z",
    )
    assert removed["promotion_metrics"] == 1
    assert mesh_store.promotion_metrics(tenant_id="tenant-1") == []


def test_promotions_retraction_and_automatic_filter(mesh_store: MeshStore) -> None:
    first = rule()
    assert mesh_store.record_promotion(
        tenant_id="tenant-1", descriptor_hash="dh-1", rule=first, approved_by="operator-1"
    ) is True
    assert mesh_store.record_promotion(
        tenant_id="tenant-1", descriptor_hash="dh-1", rule=first, approved_by="operator-1"
    ) is False
    auto = rule(rule_id="mesh-r-0002")
    assert mesh_store.record_promotion(
        tenant_id="tenant-1",
        descriptor_hash="dh-2",
        rule=auto,
        approved_by="automatic:policy",
        behavior_hash="bh-2",
    ) is True

    assert mesh_store.active_rule_ids(tenant_id="tenant-1") == [
        first.rule_id,
        auto.rule_id,
    ]
    assert len(mesh_store.active_promotions(tenant_id="tenant-1")) == 2
    assert [row["rule_id"] for row in mesh_store.auto_promoted_rules(tenant_id="tenant-1")] == [
        auto.rule_id
    ]
    assert [item.rule_id for item in mesh_store.promoted_rules(tenant_id="tenant-1")] == [
        first.rule_id,
        auto.rule_id,
    ]
    # Tenant scope: another tenant sees none of it.
    assert mesh_store.active_rule_ids(tenant_id="tenant-2") == []
    assert mesh_store.auto_promoted_rules(tenant_id="tenant-2") == []

    assert mesh_store.record_retraction(
        tenant_id="tenant-1", rule_id=first.rule_id, approved_by="operator-1"
    ) is True
    assert mesh_store.record_retraction(
        tenant_id="tenant-1", rule_id=first.rule_id, approved_by="operator-1"
    ) is False
    status = mesh_store.status(tenant_id="tenant-1")
    assert status["promotions"] == 1
    assert status["retracted"] == 1


def test_audit_log_is_tenant_scoped(mesh_store: MeshStore) -> None:
    mesh_store.record_antibody(tenant_id="tenant-a", antibody=antibody(tenant_ref="tenant-a"))
    mesh_store.record_antibody(
        tenant_id="tenant-b",
        antibody=antibody(tenant_ref="tenant-b", reporter_id="r-b", nonce="n-b"),
    )
    audit_a = mesh_store.list_audit(tenant_id="tenant-a")
    audit_b = mesh_store.list_audit(tenant_id="tenant-b")
    assert [entry["event_type"] for entry in audit_a] == ["antibody_accepted"]
    assert [entry["event_type"] for entry in audit_b] == ["antibody_accepted"]
    assert audit_a[0]["detail"]["reporter_id"] != audit_b[0]["detail"]["reporter_id"]
    assert all(isinstance(entry["id"], int) for entry in audit_a)


def test_prune_respects_retention_windows(mesh_store: MeshStore) -> None:
    mesh_store.record_antibody(
        tenant_id="tenant-1", antibody=antibody(), received_at="2026-01-01T00:00:00Z"
    )
    removed = mesh_store.prune(
        antibody_before_iso="2026-06-01T00:00:00Z",
        audit_before_iso="2026-06-01T00:00:00Z",
        replay_before_iso="2026-06-01T00:00:00Z",
    )
    assert removed["antibodies"] == 1
    assert mesh_store.status(tenant_id="tenant-1")["antibodies"] == 0


def test_init_schema_migrates_legacy_columns(mesh_store: MeshStore) -> None:
    """The PRAGMA/information_schema branches add and backfill missing columns."""
    mesh_store.record_antibody(
        tenant_id="tenant-1", antibody=antibody(), received_at="2026-12-20T10:00:00Z"
    )
    expected_hash = behavior_hash(descriptor())
    descriptor_hash = descriptor().descriptor_hash()
    assert mesh_store.behavior_hash_of(
        tenant_id="tenant-1", descriptor_hash=descriptor_hash
    ) == expected_hash

    conn = mesh_store._conn  # the test drives raw schema surgery on the live connection
    conn.execute("DROP INDEX IF EXISTS idx_mesh_antibodies_behavior")
    conn.execute("ALTER TABLE mesh_antibodies DROP COLUMN behavior_hash")
    conn.execute("ALTER TABLE mesh_antibodies DROP COLUMN behavior_class")
    conn.execute("ALTER TABLE mesh_promotions DROP COLUMN retracted_at")
    conn.execute("ALTER TABLE mesh_promotions DROP COLUMN behavior_hash")
    conn.commit()

    mesh_store.init_schema()

    assert mesh_store.behavior_hash_of(
        tenant_id="tenant-1", descriptor_hash=descriptor_hash
    ) == expected_hash
    promoted = rule()
    assert mesh_store.record_promotion(
        tenant_id="tenant-1", descriptor_hash="dh-migrated", rule=promoted, approved_by="op"
    ) is True
    assert mesh_store.record_retraction(
        tenant_id="tenant-1", rule_id=promoted.rule_id, approved_by="op"
    ) is True


def test_concurrent_mixed_reads_and_writes(mesh_store: MeshStore) -> None:
    """One MeshStore shared by many threads: serialize like the SQLite wrapper.

    Every worker writes unique rows (so final counts are deterministic) while also
    reading the same tables other workers are writing. Any interleaving that broke a
    transaction or a rowcount would surface as a worker exception or a wrong count.
    """
    threads, iterations = 6, 8
    total = threads * iterations
    tenant = "tenant-concurrent"
    window = "2026-12-20T10:00:00Z"
    epsilon = 0.25  # exactly representable, so the summed spend compares exactly

    def worker(index: int) -> None:
        for step in range(iterations):
            reporter = f"reporter-{index}-{step}"
            nonce = f"nonce-{index}-{step}"
            assert mesh_store.record_antibody(
                tenant_id=tenant,
                antibody=antibody(reporter_id=reporter, nonce=nonce, tenant_ref=tenant),
            ) is True
            assert mesh_store.consume_nonce(
                tenant_id=tenant, reporter_id=reporter, nonce=nonce, expires_at=now_iso()
            ) is True
            assert mesh_store.try_spend_privacy_budget(
                tenant_id=tenant, window_start=window, epsilon=epsilon, budget=float(total)
            ) is True
            mesh_store.record_promotion_metrics(
                tenant_id=tenant,
                behavior_hash=f"bh-{index}-{step}",
                samples=1,
                true_positive=1,
                false_positive=0,
                precision=1.0,
            )
            # Mixed reads while other threads write.
            mesh_store.status(tenant_id=tenant)
            mesh_store.corroboration_rows(
                tenant_id=tenant,
                behavior_hash=behavior_hash(descriptor()),
                since_iso="1970-01-01T00:00:00Z",
            )
            mesh_store.promotion_metrics(tenant_id=tenant)
            mesh_store.list_audit(tenant_id=tenant, limit=total + 10)
            mesh_store.privacy_budget_spent(tenant_id=tenant, window_start=window)

    with ThreadPoolExecutor(max_workers=threads) as pool:
        futures = [pool.submit(worker, index) for index in range(threads)]
        for future in futures:
            future.result()  # re-raises any worker exception

    status = mesh_store.status(tenant_id=tenant)
    assert status["antibodies"] == total
    assert status["reporters"] == total
    assert len(mesh_store.list_audit(tenant_id=tenant, limit=total + 10)) == total
    assert mesh_store.privacy_budget_spent(
        tenant_id=tenant, window_start=window
    ) == pytest.approx(total * epsilon)
    assert len(mesh_store.promotion_metrics(tenant_id=tenant)) == total
    # Every nonce was consumed exactly once.
    assert mesh_store.consume_nonce(
        tenant_id=tenant, reporter_id="reporter-0-0", nonce="nonce-0-0", expires_at=now_iso()
    ) is False


def test_factory_and_dsn_selection() -> None:
    conn = sqlite3.connect(ALLOWED_SQLITE_DSN)
    conn.row_factory = sqlite3.Row
    try:
        store = create_mesh_store(sqlite_conn=conn)
        store.init_schema()
        assert store.status(tenant_id="tenant-1")["antibodies"] == 0
    finally:
        conn.close()

    with pytest.raises(ValueError):
        create_mesh_store()
    with pytest.raises(ValueError):
        MeshStore.from_postgres("sqlite:///nope.db")

    assert mesh_postgres_dsn({}) is None
    assert mesh_postgres_dsn({"SHIELD_MESH_POSTGRES_URL": "  "}) is None
    assert (
        mesh_postgres_dsn({"SHIELD_MESH_POSTGRES_URL": "postgresql://u:p@localhost/db"})
        == "postgresql://u:p@localhost/db"
    )
