"""Tenant-scoped persistence for the Shield Mesh control plane.

Runs on ``ShieldStore``'s SQLite connection by default (the historical path, unchanged),
or on PostgreSQL through the same small dialect seam modelled on
``shield/backend/a2a_postgres.py``. JSON documents and ISO-8601 timestamps stay ``TEXT``
on both backends: read code does ``json.loads`` and the control plane aggregates with
``MIN(descriptor_json)``/``GROUP_CONCAT``, which JSONB and TIMESTAMPTZ would change.

Every query is scoped by ``tenant_id``; a cross-tenant read is a test failure. Stored
antibody payloads are class-only descriptors (see ``shield/schemas/antibody.py``), never
raw telemetry.
"""

from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from ..immunity.bundle import behavior_hash
from ..schemas.antibody import Antibody, BehaviorDescriptor, BundleRule, ImmunityBundle


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _json(doc: Any) -> str:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"))


# The schema is authored once, in SQLite syntax, and translated per backend. That keeps
# the SQLite path byte-for-byte identical while guaranteeing every table, index and
# in-place migration exists on Postgres too.
_MESH_SCHEMA_SQL = """
            CREATE TABLE IF NOT EXISTS mesh_reporters (
                tenant_id TEXT NOT NULL,
                reporter_id TEXT NOT NULL,
                trust_weight REAL NOT NULL DEFAULT 1.0,
                contributed INTEGER NOT NULL DEFAULT 0,
                promoted INTEGER NOT NULL DEFAULT 0,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, reporter_id)
            );

            CREATE TABLE IF NOT EXISTS mesh_antibodies (
                antibody_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                descriptor_hash TEXT NOT NULL,
                behavior_hash TEXT,
                behavior_class TEXT,
                reporter_id TEXT NOT NULL,
                label TEXT NOT NULL,
                evidence_sources TEXT NOT NULL,
                consent_scope TEXT NOT NULL,
                descriptor_json TEXT NOT NULL,
                decision_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                received_at TEXT NOT NULL,
                UNIQUE (tenant_id, descriptor_hash, reporter_id)
            );
            CREATE INDEX IF NOT EXISTS idx_mesh_antibodies_descriptor
                ON mesh_antibodies(tenant_id, descriptor_hash, received_at);

            CREATE TABLE IF NOT EXISTS mesh_replays (
                nonce TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                reporter_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS mesh_promotions (
                tenant_id TEXT NOT NULL,
                descriptor_hash TEXT NOT NULL,
                behavior_hash TEXT,
                rule_id TEXT NOT NULL,
                rule_json TEXT NOT NULL,
                approved_by TEXT NOT NULL,
                bundle_id TEXT,
                created_at TEXT NOT NULL,
                retracted_at TEXT,
                PRIMARY KEY (tenant_id, descriptor_hash, rule_id)
            );

            CREATE TABLE IF NOT EXISTS mesh_bundles (
                bundle_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                version INTEGER NOT NULL,
                bundle_hash TEXT NOT NULL,
                bundle_json TEXT NOT NULL,
                signer_key_id TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                UNIQUE (tenant_id, version)
            );

            CREATE TABLE IF NOT EXISTS mesh_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail_json TEXT NOT NULL,
                created_at TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_mesh_audit_tenant ON mesh_audit(tenant_id, created_at);

            -- Cross-tenant (global) sharing consent: one row per tenant, opt-in and
            -- default off. withdrawn_at is kept after a withdrawal for audit.
            CREATE TABLE IF NOT EXISTS mesh_global_consent (
                tenant_id TEXT PRIMARY KEY,
                enabled INTEGER NOT NULL DEFAULT 0,
                approved_by TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL,
                withdrawn_at TEXT
            );

            -- Global (cross-tenant) bundles live apart from tenant bundles: they are a
            -- different trust domain and have no tenant owner.
            CREATE TABLE IF NOT EXISTS mesh_global_bundles (
                bundle_id TEXT PRIMARY KEY,
                version INTEGER NOT NULL UNIQUE,
                bundle_hash TEXT NOT NULL,
                bundle_json TEXT NOT NULL,
                signer_key_id TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            );

            -- Differential-privacy budget: one row per tenant per window. Spend is
            -- atomic (see try_spend_privacy_budget); rows are pruned by window_start.
            CREATE TABLE IF NOT EXISTS mesh_privacy_budget (
                tenant_id TEXT NOT NULL,
                window_start TEXT NOT NULL,
                epsilon_spent REAL NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, window_start)
            );

            -- Measured outcomes for automatic promotion. One row per tenant and
            -- behavior cluster; counts come from stored antibody labels (see
            -- MeshControlPlane.estimate_promotion_metrics). Rows are pruned by
            -- updated_at through MeshStore.prune(metrics_before_iso=...).
            CREATE TABLE IF NOT EXISTS mesh_promotion_metrics (
                tenant_id TEXT NOT NULL,
                behavior_hash TEXT NOT NULL,
                samples INTEGER NOT NULL DEFAULT 0,
                true_positive INTEGER NOT NULL DEFAULT 0,
                false_positive INTEGER NOT NULL DEFAULT 0,
                precision REAL NOT NULL DEFAULT 0,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, behavior_hash)
            );
            CREATE INDEX IF NOT EXISTS idx_mesh_promotion_metrics_updated
                ON mesh_promotion_metrics(updated_at);
            """


def _split_sql_statements(script: str) -> list[str]:
    """Split a simple DDL script on semicolons, ignoring ``--`` comments and literals."""
    statements: list[str] = []
    current: list[str] = []
    quote: str | None = None
    index = 0
    while index < len(script):
        char = script[index]
        if quote is not None:
            current.append(char)
            if char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            current.append(char)
        elif char == "-" and script[index : index + 2] == "--":
            end = script.find("\n", index)
            end = len(script) if end == -1 else end
            current.append(script[index:end])
            index = end
            continue
        elif char == ";":
            statement = "".join(current).strip()
            if statement:
                statements.append(statement)
            current = []
        else:
            current.append(char)
        index += 1
    trailing = "".join(current).strip()
    if trailing:
        statements.append(trailing)
    return statements


def _postgres_ddl(script: str) -> str:
    """Translate the shared SQLite-flavoured DDL to Postgres types.

    ``TEXT`` is kept for JSON documents and ISO timestamps on purpose: read code
    parses JSON itself and the control plane relies on ``MIN``/``GROUP_CONCAT`` over
    text columns, which JSONB would break.
    """
    script = script.replace(
        "INTEGER PRIMARY KEY AUTOINCREMENT",
        "BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY",
    )
    return re.sub(r"\bREAL\b", "DOUBLE PRECISION", script)


class MeshDialect:
    """Per-backend SQL details for :class:`MeshStore`.

    The SQL in ``MeshStore`` is authored with ``?`` placeholders and SQLite idioms;
    :meth:`render` adapts it for the active backend.
    """

    name = "base"
    placeholder = "?"

    def render(self, sql: str) -> str:  # pragma: no cover - overridden
        return sql

    def execute_script(self, conn: Any, script: str) -> None:  # pragma: no cover - overridden
        raise NotImplementedError

    def table_columns(self, conn: Any, table: str) -> set[str]:  # pragma: no cover - overridden
        raise NotImplementedError


class SqliteMeshDialect(MeshDialect):
    name = "sqlite"
    placeholder = "?"

    def execute_script(self, conn: Any, script: str) -> None:
        conn.executescript(script)

    def table_columns(self, conn: Any, table: str) -> set[str]:
        return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})")}


_INSERT_OR_IGNORE = re.compile(r"^\s*INSERT\s+OR\s+IGNORE\s+INTO\s+", re.IGNORECASE)
_GROUP_CONCAT_DISTINCT = re.compile(r"GROUP_CONCAT\s*\(\s*DISTINCT\s+([^)]+?)\s*\)", re.IGNORECASE)
_GROUP_CONCAT = re.compile(r"GROUP_CONCAT\s*\(\s*([^)]+?)\s*\)", re.IGNORECASE)


class PostgresMeshDialect(MeshDialect):
    name = "postgres"
    placeholder = "%s"

    def render(self, sql: str) -> str:
        # psycopg treats every % as a placeholder marker, so escape literals (e.g. the
        # 'automatic:%' LIKE pattern) before introducing %s placeholders.
        rendered = sql.replace("%", "%%").replace("?", "%s")
        rendered = _GROUP_CONCAT_DISTINCT.sub(r"STRING_AGG(DISTINCT \1, ',')", rendered)
        rendered = _GROUP_CONCAT.sub(r"STRING_AGG(\1, ',')", rendered)
        if _INSERT_OR_IGNORE.match(rendered):
            rendered = _INSERT_OR_IGNORE.sub("INSERT INTO ", rendered, count=1)
            rendered = rendered.rstrip().rstrip(";") + " ON CONFLICT DO NOTHING"
        return rendered

    def execute_script(self, conn: Any, script: str) -> None:
        for statement in _split_sql_statements(_postgres_ddl(script)):
            conn.execute(statement)

    def table_columns(self, conn: Any, table: str) -> set[str]:
        rows = conn.execute(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_schema = current_schema() AND table_name = ?",
            (table,),
        ).fetchall()
        return {row["column_name"] for row in rows}


class _BufferedPgCursor:
    """A psycopg result read completely, with ``sqlite3.Cursor``-style accessors."""

    __slots__ = ("_rows", "_pos", "rowcount", "description")

    def __init__(self, cursor: Any) -> None:
        self.description = cursor.description
        self._rows = cursor.fetchall() if cursor.description is not None else []
        self._pos = 0
        self.rowcount = cursor.rowcount

    def fetchone(self) -> Any:
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchmany(self, size: int = 1) -> list[Any]:
        rows = self._rows[self._pos : self._pos + size]
        self._pos += len(rows)
        return rows

    def fetchall(self) -> list[Any]:
        rows = self._rows[self._pos :]
        self._pos = len(self._rows)
        return rows

    def __iter__(self) -> Any:
        while (row := self.fetchone()) is not None:
            yield row


class PostgresMeshConnection:
    """``sqlite3.Connection``-shaped facade over a psycopg connection.

    MeshStore relies on three SQLite behaviours: ``with conn:`` committing a block,
    ``cursor.rowcount`` for ``INSERT ... ON CONFLICT``, and rows addressable by column
    name. This adapter supplies all three (dict rows come from psycopg's ``dict_row``).

    A psycopg connection may be shared between threads only if operations are
    serialized: the wire protocol is one request/response stream, and a multi-statement
    ``with conn:`` transaction must not interleave with another thread's statements.
    The reentrant lock therefore mirrors ``store._ThreadSafeConnection`` exactly --
    held for one statement, or for a whole ``with`` block -- so transaction and
    ``rowcount`` semantics stay identical to the SQLite path.
    """

    def __init__(self, conn: Any, dialect: PostgresMeshDialect) -> None:
        self._conn = conn
        self._dialect = dialect
        self._depth = 0
        self._lock = threading.RLock()

    def execute(self, sql: str, params: tuple | list = ()) -> _BufferedPgCursor:
        with self._lock:
            cursor = self._conn.cursor()
            try:
                cursor.execute(self._dialect.render(sql), params)
                buffered = _BufferedPgCursor(cursor)
            except Exception:
                if self._depth == 0:
                    self._conn.rollback()
                raise
            finally:
                cursor.close()
            if self._depth == 0:
                self._conn.commit()
            return buffered

    def __enter__(self) -> "PostgresMeshConnection":
        self._lock.acquire()
        self._depth += 1
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> bool:
        try:
            self._depth -= 1
            if self._depth == 0:
                if exc_type is None:
                    self._conn.commit()
                else:
                    self._conn.rollback()
        finally:
            self._lock.release()
        return False

    def commit(self) -> None:
        with self._lock:
            self._conn.commit()

    def rollback(self) -> None:
        with self._lock:
            self._conn.rollback()

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _is_postgres_connection(conn: Any) -> bool:
    return type(conn).__module__.split(".", 1)[0] in {"psycopg", "psycopg2"}


def _default_pg_connect(dsn: str) -> Any:
    import psycopg
    from psycopg.rows import dict_row

    return psycopg.connect(dsn, row_factory=dict_row)


class MeshStore:
    def __init__(self, conn: Any, *, dialect: MeshDialect | None = None) -> None:
        if dialect is None:
            dialect = PostgresMeshDialect() if _is_postgres_connection(conn) else SqliteMeshDialect()
        if dialect.name == "postgres" and not isinstance(conn, PostgresMeshConnection):
            conn = PostgresMeshConnection(conn, dialect)  # type: ignore[arg-type]
        self._conn = conn
        self._dialect = dialect
        self._owns_connection = False

    @classmethod
    def from_postgres(
        cls,
        dsn: str,
        *,
        connect_fn: Callable[[str], Any] = _default_pg_connect,
    ) -> "MeshStore":
        """Open a MeshStore on a ``postgres://``/``postgresql://`` DSN."""
        if not dsn.startswith(("postgres://", "postgresql://")):
            raise ValueError("MeshStore.from_postgres requires a postgres:// or postgresql:// DSN")
        store = cls(connect_fn(dsn), dialect=PostgresMeshDialect())
        store._owns_connection = True
        return store

    def close(self) -> None:
        """Close the connection only when this store opened it."""
        if self._owns_connection:
            self._conn.close()

    def init_schema(self) -> None:
        self._dialect.execute_script(self._conn, _MESH_SCHEMA_SQL)
        # Pre-release databases may predate retraction; add the column in place.
        columns = self._dialect.table_columns(self._conn, "mesh_promotions")
        if "retracted_at" not in columns:
            self._conn.execute("ALTER TABLE mesh_promotions ADD COLUMN retracted_at TEXT")
        if "behavior_hash" not in columns:
            self._conn.execute("ALTER TABLE mesh_promotions ADD COLUMN behavior_hash TEXT")
        # Behavior clustering was added after the first mesh schema: add the projection
        # columns in place and backfill from the stored descriptors.
        antibody_columns = self._dialect.table_columns(self._conn, "mesh_antibodies")
        if "behavior_hash" not in antibody_columns:
            self._conn.execute("ALTER TABLE mesh_antibodies ADD COLUMN behavior_hash TEXT")
        if "behavior_class" not in antibody_columns:
            self._conn.execute("ALTER TABLE mesh_antibodies ADD COLUMN behavior_class TEXT")
        self._backfill_behavior_projection()
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_mesh_antibodies_behavior "
            "ON mesh_antibodies(tenant_id, behavior_class, behavior_hash, received_at)"
        )

    def _backfill_behavior_projection(self) -> None:
        """Fill behavior_hash/behavior_class for rows written before clustering existed.

        An unparseable row keeps NULLs and is simply excluded from clusters; it is never
        deleted, so its evidence stays auditable.
        """
        rows = self._conn.execute(
            "SELECT antibody_id, descriptor_json FROM mesh_antibodies "
            "WHERE behavior_hash IS NULL OR behavior_class IS NULL"
        ).fetchall()
        if not rows:
            return
        with self._conn:
            for row in rows:
                try:
                    descriptor = BehaviorDescriptor.from_dict(json.loads(str(row["descriptor_json"])))
                except (TypeError, ValueError):
                    continue
                self._conn.execute(
                    "UPDATE mesh_antibodies SET behavior_hash=?, behavior_class=? WHERE antibody_id=?",
                    (behavior_hash(descriptor), descriptor.behavior_class, str(row["antibody_id"])),
                )

    # --- antibodies ---------------------------------------------------------------

    def record_antibody(self, *, tenant_id: str, antibody: Antibody, received_at: str | None = None) -> bool:
        """Insert one antibody. Returns False when it is a duplicate (same tenant,
        descriptor and reporter), which is how the mesh counts independent reporters
        rather than repeated submissions."""
        if not tenant_id:
            raise ValueError("tenant_id is required")
        received = received_at or _now_iso()
        antibody_id = antibody.antibody_id()
        descriptor_hash = antibody.descriptor.descriptor_hash()
        cluster_hash = behavior_hash(antibody.descriptor)
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO mesh_antibodies
                    (antibody_id, tenant_id, descriptor_hash, behavior_hash, behavior_class,
                     reporter_id, label, evidence_sources, consent_scope, descriptor_json,
                     decision_json, created_at, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    antibody_id,
                    tenant_id,
                    descriptor_hash,
                    cluster_hash,
                    antibody.descriptor.behavior_class,
                    antibody.reporter_id,
                    antibody.label,
                    ",".join(antibody.evidence_sources),
                    antibody.consent_scope,
                    _json(antibody.descriptor.to_dict()),
                    _json(antibody.decision.to_dict()),
                    antibody.created_at,
                    received,
                ),
            )
            if cursor.rowcount != 1:
                return False
            self._conn.execute(
                """
                INSERT INTO mesh_reporters
                    (tenant_id, reporter_id, trust_weight, contributed, promoted, first_seen_at, last_seen_at)
                VALUES (?, ?, 1.0, 1, 0, ?, ?)
                ON CONFLICT(tenant_id, reporter_id) DO UPDATE SET
                    contributed = mesh_reporters.contributed + 1,
                    last_seen_at = excluded.last_seen_at
                """,
                (tenant_id, antibody.reporter_id, received, received),
            )
            self._audit(
                tenant_id,
                "antibody_accepted",
                {
                    "antibody_id": antibody_id,
                    "descriptor_hash": descriptor_hash,
                    "reporter_id": antibody.reporter_id,
                    "label": antibody.label,
                    "sources": list(antibody.evidence_sources),
                },
                received,
            )
        return True

    def count_recent_antibodies(self, *, tenant_id: str, reporter_id: str, since_iso: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) AS n FROM mesh_antibodies WHERE tenant_id=? AND reporter_id=? AND received_at>=?",
            (tenant_id, reporter_id, since_iso),
        ).fetchone()
        return int(row["n"] if row is not None else 0)

    def behavior_hash_of(self, *, tenant_id: str, descriptor_hash: str) -> str | None:
        row = self._conn.execute(
            "SELECT MAX(behavior_hash) AS behavior_hash FROM mesh_antibodies WHERE tenant_id=? AND descriptor_hash=?",
            (tenant_id, descriptor_hash),
        ).fetchone()
        return str(row["behavior_hash"]) if row is not None and row["behavior_hash"] else None

    def corroboration_rows(self, *, tenant_id: str, behavior_hash: str, since_iso: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT a.reporter_id AS reporter_id,
                   COUNT(*) AS contributions,
                   MAX(a.received_at) AS last_received_at,
                   MAX(COALESCE(r.trust_weight, 1.0)) AS trust_weight,
                   GROUP_CONCAT(a.evidence_sources) AS evidence_sources,
                   GROUP_CONCAT(a.antibody_id) AS antibody_ids,
                   GROUP_CONCAT(DISTINCT a.descriptor_hash) AS descriptor_hashes,
                   MIN(a.descriptor_json) AS descriptor_json,
                   MIN(a.label) AS label
            FROM mesh_antibodies a
            LEFT JOIN mesh_reporters r
              ON r.tenant_id = a.tenant_id AND r.reporter_id = a.reporter_id
            WHERE a.tenant_id=? AND a.behavior_hash=? AND a.received_at>=?
            GROUP BY a.reporter_id
            ORDER BY a.reporter_id
            """,
            (tenant_id, behavior_hash, since_iso),
        ).fetchall()
        return [dict(row) for row in rows]

    def cluster_rows(
        self, *, tenant_id: str, behavior_class: str, since_iso: str, limit: int = 200
    ) -> list[dict[str, Any]]:
        """Raw antibody rows in one behavior class, for fuzzy cluster computation.

        Bounded by ``limit`` newest rows: clustering is an advisory widening, so it must
        stay cheap rather than scan an unbounded tenant history.
        """
        rows = self._conn.execute(
            """
            SELECT a.descriptor_hash AS descriptor_hash,
                   a.behavior_hash AS behavior_hash,
                   a.reporter_id AS reporter_id,
                   a.antibody_id AS antibody_id,
                   a.label AS label,
                   a.evidence_sources AS evidence_sources,
                   a.descriptor_json AS descriptor_json,
                   a.received_at AS received_at,
                   COALESCE(r.trust_weight, 1.0) AS trust_weight
            FROM mesh_antibodies a
            LEFT JOIN mesh_reporters r
              ON r.tenant_id = a.tenant_id AND r.reporter_id = a.reporter_id
            WHERE a.tenant_id=? AND a.behavior_class=? AND a.behavior_hash IS NOT NULL AND a.received_at>=?
            ORDER BY a.received_at DESC
            LIMIT ?
            """,
            (tenant_id, behavior_class, since_iso, int(limit)),
        ).fetchall()
        return [dict(row) for row in rows]

    def candidate_descriptor_hashes(self, *, tenant_id: str, since_iso: str, limit: int = 100) -> list[str]:
        rows = self._conn.execute(
            """
            SELECT MAX(descriptor_hash) AS descriptor_hash,
                   COUNT(DISTINCT reporter_id) AS reporters,
                   MAX(received_at) AS last_received_at
            FROM mesh_antibodies
            WHERE tenant_id=? AND received_at>=? AND behavior_hash IS NOT NULL
            GROUP BY behavior_hash
            ORDER BY reporters DESC, last_received_at DESC
            LIMIT ?
            """,
            (tenant_id, since_iso, int(limit)),
        ).fetchall()
        return [str(row["descriptor_hash"]) for row in rows]

    # --- replay / trust -----------------------------------------------------------

    def consume_nonce(self, *, tenant_id: str, reporter_id: str, nonce: str, expires_at: str, consumed_at: str | None = None) -> bool:
        with self._conn:
            cursor = self._conn.execute(
                "INSERT OR IGNORE INTO mesh_replays (nonce, tenant_id, reporter_id, expires_at, consumed_at) VALUES (?, ?, ?, ?, ?)",
                (nonce, tenant_id, reporter_id, expires_at, consumed_at or _now_iso()),
            )
        return cursor.rowcount == 1

    def reporter_trust(self, *, tenant_id: str, reporter_id: str) -> float:
        row = self._conn.execute(
            "SELECT trust_weight FROM mesh_reporters WHERE tenant_id=? AND reporter_id=?",
            (tenant_id, reporter_id),
        ).fetchone()
        return float(row["trust_weight"]) if row is not None else 1.0

    def set_reporter_trust(self, *, tenant_id: str, reporter_id: str, trust_weight: float) -> None:
        weight = float(trust_weight)
        if not 0.0 <= weight <= 1.0:
            raise ValueError("trust_weight must be in [0, 1]")
        now = _now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO mesh_reporters (tenant_id, reporter_id, trust_weight, contributed, promoted, first_seen_at, last_seen_at)
                VALUES (?, ?, ?, 0, 0, ?, ?)
                ON CONFLICT(tenant_id, reporter_id) DO UPDATE SET trust_weight=excluded.trust_weight
                """,
                (tenant_id, reporter_id, weight, now, now),
            )
            self._audit(tenant_id, "reporter_trust_set", {"reporter_id": reporter_id, "trust_weight": weight}, now)

    # --- privacy budget -----------------------------------------------------------

    def try_spend_privacy_budget(
        self, *, tenant_id: str, window_start: str, epsilon: float, budget: float
    ) -> bool:
        """Atomically charge ``epsilon`` to a tenant's window, or refuse.

        One statement, so two concurrent publications can never both see the
        remaining budget and both spend it: the ``ON CONFLICT ... WHERE`` clause
        makes the check and the increment a single SQLite write. Returns False --
        never raises -- when the amount is invalid or the budget is exhausted, so
        the caller can fail closed to suppression.
        """
        amount = float(epsilon)
        limit = float(budget)
        if not tenant_id or not window_start:
            raise ValueError("tenant_id and window_start are required")
        if not amount > 0.0 or amount > limit:
            return False
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO mesh_privacy_budget (tenant_id, window_start, epsilon_spent, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id, window_start) DO UPDATE SET
                    epsilon_spent = mesh_privacy_budget.epsilon_spent + excluded.epsilon_spent,
                    updated_at = excluded.updated_at
                WHERE mesh_privacy_budget.epsilon_spent + excluded.epsilon_spent <= ?
                """,
                (tenant_id, window_start, amount, _now_iso(), limit),
            )
        return cursor.rowcount == 1

    def privacy_budget_spent(self, *, tenant_id: str, window_start: str) -> float:
        row = self._conn.execute(
            "SELECT epsilon_spent FROM mesh_privacy_budget WHERE tenant_id=? AND window_start=?",
            (tenant_id, window_start),
        ).fetchone()
        return float(row["epsilon_spent"]) if row is not None else 0.0

    # --- promotion metrics --------------------------------------------------------

    def promotion_label_rows(self, *, tenant_id: str, behavior_hash: str, since_iso: str) -> list[dict[str, Any]]:
        """Stored antibody labels in one behavior cluster, for the precision estimator.

        Only the fields the estimator reads are returned; descriptors and decisions
        stay off this path. Tenant-scoped like every other query.
        """
        rows = self._conn.execute(
            """
            SELECT reporter_id, label, evidence_sources, received_at
            FROM mesh_antibodies
            WHERE tenant_id=? AND behavior_hash=? AND received_at>=?
            ORDER BY received_at, reporter_id
            """,
            (tenant_id, behavior_hash, since_iso),
        ).fetchall()
        return [dict(row) for row in rows]

    def record_promotion_metrics(
        self,
        *,
        tenant_id: str,
        behavior_hash: str,
        samples: int,
        true_positive: int,
        false_positive: int,
        precision: float,
        updated_at: str | None = None,
    ) -> None:
        """Upsert one tenant/behavior metrics row. Counts are non-negative ints."""
        if not tenant_id or not behavior_hash:
            raise ValueError("tenant_id and behavior_hash are required")
        values = {
            "samples": int(samples),
            "true_positive": int(true_positive),
            "false_positive": int(false_positive),
        }
        if any(value < 0 for value in values.values()):
            raise ValueError("metric counts must be non-negative")
        if values["true_positive"] + values["false_positive"] > values["samples"]:
            raise ValueError("true_positive + false_positive must not exceed samples")
        score = float(precision)
        if not 0.0 <= score <= 1.0:
            raise ValueError("precision must be in [0, 1]")
        now = updated_at or _now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO mesh_promotion_metrics
                    (tenant_id, behavior_hash, samples, true_positive, false_positive, precision, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, behavior_hash) DO UPDATE SET
                    samples = excluded.samples,
                    true_positive = excluded.true_positive,
                    false_positive = excluded.false_positive,
                    precision = excluded.precision,
                    updated_at = excluded.updated_at
                """,
                (
                    tenant_id,
                    behavior_hash,
                    values["samples"],
                    values["true_positive"],
                    values["false_positive"],
                    score,
                    now,
                ),
            )

    def promotion_metrics(self, *, tenant_id: str, behavior_hash: str | None = None) -> list[dict[str, Any]]:
        if behavior_hash is None:
            rows = self._conn.execute(
                "SELECT tenant_id, behavior_hash, samples, true_positive, false_positive, precision, updated_at "
                "FROM mesh_promotion_metrics WHERE tenant_id=? ORDER BY behavior_hash",
                (tenant_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT tenant_id, behavior_hash, samples, true_positive, false_positive, precision, updated_at "
                "FROM mesh_promotion_metrics WHERE tenant_id=? AND behavior_hash=?",
                (tenant_id, behavior_hash),
            ).fetchall()
        return [dict(row) for row in rows]

    # --- promotions / bundles -----------------------------------------------------

    def record_promotion(
        self,
        *,
        tenant_id: str,
        descriptor_hash: str,
        rule: BundleRule,
        approved_by: str,
        created_at: str | None = None,
        detail: Mapping[str, Any] | None = None,
        behavior_hash: str | None = None,
    ) -> bool:
        now = created_at or _now_iso()
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO mesh_promotions
                    (tenant_id, descriptor_hash, behavior_hash, rule_id, rule_json, approved_by, bundle_id, created_at)
                VALUES (?, ?, ?, ?, ?, ?, NULL, ?)
                """,
                (tenant_id, descriptor_hash, behavior_hash, rule.rule_id, _json(rule.to_dict()), approved_by, now),
            )
            if cursor.rowcount == 1:
                self._audit(
                    tenant_id,
                    "antibody_promoted",
                    {
                        "descriptor_hash": descriptor_hash,
                        "rule_id": rule.rule_id,
                        "approved_by": approved_by,
                        **dict(detail or {}),
                    },
                    now,
                )
        return cursor.rowcount == 1

    def promoted_rules(self, *, tenant_id: str) -> list[BundleRule]:
        rows = self._conn.execute(
            "SELECT rule_json FROM mesh_promotions WHERE tenant_id=? AND retracted_at IS NULL ORDER BY created_at, rule_id",
            (tenant_id,),
        ).fetchall()
        return [BundleRule.from_dict(json.loads(str(row["rule_json"]))) for row in rows]

    def record_retraction(self, *, tenant_id: str, rule_id: str, approved_by: str, created_at: str | None = None) -> bool:
        now = created_at or _now_iso()
        with self._conn:
            cursor = self._conn.execute(
                "UPDATE mesh_promotions SET retracted_at=? WHERE tenant_id=? AND rule_id=? AND retracted_at IS NULL",
                (now, tenant_id, rule_id),
            )
            if cursor.rowcount == 1:
                self._audit(tenant_id, "antibody_retracted", {"rule_id": rule_id, "approved_by": approved_by}, now)
        return cursor.rowcount == 1

    def active_rule_ids(self, *, tenant_id: str) -> list[str]:
        rows = self._conn.execute(
            "SELECT rule_id FROM mesh_promotions WHERE tenant_id=? AND retracted_at IS NULL ORDER BY rule_id",
            (tenant_id,),
        ).fetchall()
        return [str(row["rule_id"]) for row in rows]

    def active_promotions(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT rule_id, descriptor_hash, approved_by, created_at FROM mesh_promotions WHERE tenant_id=? AND retracted_at IS NULL ORDER BY created_at, rule_id",
            (tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def auto_promoted_rules(self, *, tenant_id: str) -> list[dict[str, Any]]:
        """Active promotions made by the automatic path (approver starts with
        ``automatic:``). Operator promotions are never returned, so a rollback
        of an automatic rule cannot retract operator work."""
        rows = self._conn.execute(
            """
            SELECT rule_id, descriptor_hash, behavior_hash, approved_by, created_at
            FROM mesh_promotions
            WHERE tenant_id=? AND retracted_at IS NULL AND approved_by LIKE 'automatic:%'
            ORDER BY created_at, rule_id
            """,
            (tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def next_bundle_version(self, *, tenant_id: str) -> int:
        row = self._conn.execute(
            "SELECT COALESCE(MAX(version), 0) + 1 AS next FROM mesh_bundles WHERE tenant_id=?",
            (tenant_id,),
        ).fetchone()
        return int(row["next"] if row is not None else 1)

    def save_bundle(self, *, tenant_id: str, bundle: ImmunityBundle) -> bool:
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO mesh_bundles
                    (bundle_id, tenant_id, version, bundle_hash, bundle_json, signer_key_id, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle.bundle_id,
                    tenant_id,
                    int(bundle.version),
                    bundle.bundle_hash(),
                    _json(bundle.to_dict()),
                    bundle.signature.key_id if bundle.signature is not None else None,
                    bundle.created_at,
                    bundle.expires_at,
                ),
            )
            if cursor.rowcount == 1:
                self._audit(
                    tenant_id,
                    "bundle_published",
                    {"bundle_id": bundle.bundle_id, "version": int(bundle.version), "rules": len(bundle.rules)},
                    _now_iso(),
                )
        return cursor.rowcount == 1

    def latest_bundle(self, *, tenant_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            """
            SELECT bundle_id, version, bundle_hash, bundle_json, signer_key_id, created_at, expires_at
            FROM mesh_bundles WHERE tenant_id=? ORDER BY version DESC LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "bundle_id": str(row["bundle_id"]),
            "version": int(row["version"]),
            "bundle_hash": str(row["bundle_hash"]),
            "bundle": json.loads(str(row["bundle_json"])),
            "signer_key_id": row["signer_key_id"],
            "created_at": str(row["created_at"]),
            "expires_at": str(row["expires_at"]),
        }

    def status(self, *, tenant_id: str) -> dict[str, Any]:
        def count(sql: str) -> int:
            row = self._conn.execute(sql, (tenant_id,)).fetchone()
            return int(row["n"] if row is not None else 0)

        return {
            "tenant_id": tenant_id,
            "antibodies": count("SELECT COUNT(*) AS n FROM mesh_antibodies WHERE tenant_id=?"),
            "reporters": count("SELECT COUNT(*) AS n FROM mesh_reporters WHERE tenant_id=?"),
            "promotions": count("SELECT COUNT(*) AS n FROM mesh_promotions WHERE tenant_id=? AND retracted_at IS NULL"),
            "retracted": count("SELECT COUNT(*) AS n FROM mesh_promotions WHERE tenant_id=? AND retracted_at IS NOT NULL"),
            "bundles": count("SELECT COUNT(*) AS n FROM mesh_bundles WHERE tenant_id=?"),
        }

    # --- cross-tenant (global) sharing --------------------------------------------

    GLOBAL_AUDIT_TENANT = "__global__"

    def set_global_consent(
        self, *, tenant_id: str, enabled: bool, approved_by: str = "", now: str | None = None
    ) -> dict[str, Any]:
        """Record one tenant's opt-in or withdrawal. Default is off; the row is kept
        after a withdrawal so the operator can audit it."""
        if not tenant_id:
            raise ValueError("tenant_id is required")
        moment = now or _now_iso()
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO mesh_global_consent (tenant_id, enabled, approved_by, updated_at, withdrawn_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    enabled=excluded.enabled,
                    approved_by=excluded.approved_by,
                    updated_at=excluded.updated_at,
                    withdrawn_at=CASE WHEN excluded.enabled=0 THEN excluded.updated_at ELSE NULL END
                """,
                (tenant_id, 1 if enabled else 0, approved_by, moment, None if enabled else moment),
            )
            self._audit(
                tenant_id,
                "global_sharing_enabled" if enabled else "global_sharing_withdrawn",
                {"approved_by": approved_by},
                moment,
            )
        return self.global_consent(tenant_id=tenant_id) or {}

    def global_consent(self, *, tenant_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT tenant_id, enabled, approved_by, updated_at, withdrawn_at "
            "FROM mesh_global_consent WHERE tenant_id=?",
            (tenant_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "tenant_id": str(row["tenant_id"]),
            "enabled": bool(row["enabled"]),
            "approved_by": str(row["approved_by"]),
            "updated_at": str(row["updated_at"]),
            "withdrawn_at": row["withdrawn_at"],
        }

    def global_consent_tenants(self) -> list[str]:
        rows = self._conn.execute(
            "SELECT tenant_id FROM mesh_global_consent "
            "WHERE enabled=1 AND withdrawn_at IS NULL ORDER BY tenant_id"
        ).fetchall()
        return [str(row["tenant_id"]) for row in rows]

    def global_promotion_rows(self, *, tenant_ids: list[str], since_iso: str) -> list[dict[str, Any]]:
        ids = sorted(set(tenant_ids))
        if not ids:
            return []
        placeholders = ",".join("?" for _ in ids)
        rows = self._conn.execute(
            f"""
            SELECT tenant_id, descriptor_hash, behavior_hash, rule_id, rule_json, created_at
            FROM mesh_promotions
            WHERE tenant_id IN ({placeholders}) AND retracted_at IS NULL AND created_at>=?
            ORDER BY tenant_id, rule_id
            """,
            (*ids, since_iso),
        ).fetchall()
        return [dict(row) for row in rows]

    def next_global_bundle_version(self) -> int:
        row = self._conn.execute("SELECT COALESCE(MAX(version), 0) + 1 AS next FROM mesh_global_bundles").fetchone()
        return int(row["next"] if row is not None else 1)

    def save_global_bundle(self, *, bundle: ImmunityBundle) -> bool:
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT OR IGNORE INTO mesh_global_bundles
                    (bundle_id, version, bundle_hash, bundle_json, signer_key_id, created_at, expires_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    bundle.bundle_id,
                    int(bundle.version),
                    bundle.bundle_hash(),
                    _json(bundle.to_dict()),
                    bundle.signature.key_id if bundle.signature is not None else None,
                    bundle.created_at,
                    bundle.expires_at,
                ),
            )
            if cursor.rowcount == 1:
                self._audit(
                    self.GLOBAL_AUDIT_TENANT,
                    "global_bundle_published",
                    {"bundle_id": bundle.bundle_id, "version": int(bundle.version), "rules": len(bundle.rules)},
                    _now_iso(),
                )
        return cursor.rowcount == 1

    def latest_global_bundle(self) -> dict[str, Any] | None:
        row = self._conn.execute(
            """
            SELECT bundle_id, version, bundle_hash, bundle_json, signer_key_id, created_at, expires_at
            FROM mesh_global_bundles ORDER BY version DESC LIMIT 1
            """
        ).fetchone()
        if row is None:
            return None
        return {
            "bundle_id": str(row["bundle_id"]),
            "version": int(row["version"]),
            "bundle_hash": str(row["bundle_hash"]),
            "bundle": json.loads(str(row["bundle_json"])),
            "signer_key_id": row["signer_key_id"],
            "created_at": str(row["created_at"]),
            "expires_at": str(row["expires_at"]),
        }

    # --- retention / audit --------------------------------------------------------

    def prune(
        self,
        *,
        antibody_before_iso: str,
        audit_before_iso: str,
        replay_before_iso: str,
        privacy_before_iso: str | None = None,
        metrics_before_iso: str | None = None,
        global_bundle_before_iso: str | None = None,
    ) -> dict[str, int]:
        """Delete rows older than the retention windows.

        ``privacy_before_iso`` prunes DP budget rows by ``window_start`` and
        ``metrics_before_iso`` prunes automatic-promotion metrics by ``updated_at``.
        Both are optional so existing callers keep their behavior, but a
        deployment that never prunes them grows one row per tenant per window or
        behavior cluster.
        """
        with self._conn:
            antibodies = self._conn.execute("DELETE FROM mesh_antibodies WHERE received_at < ?", (antibody_before_iso,)).rowcount
            audit = self._conn.execute("DELETE FROM mesh_audit WHERE created_at < ?", (audit_before_iso,)).rowcount
            replays = self._conn.execute("DELETE FROM mesh_replays WHERE expires_at < ?", (replay_before_iso,)).rowcount
            privacy = (
                self._conn.execute(
                    "DELETE FROM mesh_privacy_budget WHERE window_start < ?", (privacy_before_iso,)
                ).rowcount
                if privacy_before_iso is not None
                else 0
            )
            metrics = (
                self._conn.execute(
                    "DELETE FROM mesh_promotion_metrics WHERE updated_at < ?", (metrics_before_iso,)
                ).rowcount
                if metrics_before_iso is not None
                else 0
            )
            global_bundles = (
                self._conn.execute(
                    "DELETE FROM mesh_global_bundles WHERE expires_at < ?", (global_bundle_before_iso,)
                ).rowcount
                if global_bundle_before_iso is not None
                else 0
            )
        return {
            "antibodies": antibodies,
            "audit": audit,
            "replays": replays,
            "privacy_budget": privacy,
            "promotion_metrics": metrics,
            "global_bundles": global_bundles,
        }

    def audit_event(
        self,
        *,
        tenant_id: str,
        event_type: str,
        detail: Mapping[str, Any],
        created_at: str | None = None,
    ) -> None:
        """Append one tenant-scoped audit row (used by the automatic path)."""
        if not tenant_id or not event_type:
            raise ValueError("tenant_id and event_type are required")
        with self._conn:
            self._audit(tenant_id, event_type, dict(detail), created_at or _now_iso())

    def list_audit(self, *, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id, event_type, detail_json, created_at FROM mesh_audit WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (tenant_id, int(limit)),
        ).fetchall()
        return [
            {"id": int(row["id"]), "event_type": str(row["event_type"]), "detail": json.loads(str(row["detail_json"])), "created_at": str(row["created_at"])}
            for row in rows
        ]

    def _audit(self, tenant_id: str, event_type: str, detail: dict[str, Any], created_at: str) -> None:
        self._conn.execute(
            "INSERT INTO mesh_audit (tenant_id, event_type, detail_json, created_at) VALUES (?, ?, ?, ?)",
            (tenant_id, event_type, _json(detail), created_at),
        )


def mesh_postgres_dsn(environ: Mapping[str, str] | None = None) -> str | None:
    """Return ``SHIELD_MESH_POSTGRES_URL`` when configured, else None.

    Deliberately its own variable rather than ``DATABASE_URL``: that one points at
    the Supabase snapshot used to checkpoint the SQLite state file, which is not
    where mesh tables belong.
    """
    import os

    env = os.environ if environ is None else environ
    value = str(env.get("SHIELD_MESH_POSTGRES_URL") or "").strip()
    return value or None


def create_mesh_store(
    *,
    postgres_dsn: str | None = None,
    sqlite_conn: Any = None,
    connect_fn: Callable[[str], Any] = _default_pg_connect,
) -> MeshStore:
    """Select the PostgreSQL mesh store when a DSN is configured, else SQLite.

    Mirrors ``create_a2a_gateway``: an unset/blank DSN keeps the SQLite default.
    """
    dsn = (postgres_dsn or "").strip()
    if dsn.startswith(("postgres://", "postgresql://")):
        return MeshStore.from_postgres(dsn, connect_fn=connect_fn)
    if sqlite_conn is None:
        raise ValueError("create_mesh_store requires a sqlite connection or a postgres DSN")
    return MeshStore(sqlite_conn)


__all__ = [
    "MeshDialect",
    "MeshStore",
    "PostgresMeshConnection",
    "PostgresMeshDialect",
    "SqliteMeshDialect",
    "create_mesh_store",
    "mesh_postgres_dsn",
]
