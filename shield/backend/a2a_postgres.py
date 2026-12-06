"""Native Supabase PostgreSQL storage backend for the Shield Cloud A2A Gateway (Phase 4).

Replaces ephemeral SQLite snapshot persistence for the A2A message queue and
nonce replay table with native multi-tenant PostgreSQL tables under schema
``shield`` (``shield.a2a_messages`` and ``shield.a2a_seen_nonces``).

Failure posture:
- Fail-closed on nonce replay (atomic ``INSERT ... ON CONFLICT DO NOTHING``).
- Fail-closed on invalid signatures, DID spoofing, or malformed envelopes.
- Enforces per-device and per-fleet rolling rate caps on outbound remote
  commands (``shield.command.v1``).
"""

from __future__ import annotations

import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Collection, Mapping

from integrity_sdk.did import Keypair

from ..a2a import (
    DEFAULT_A2A_TTL_SECONDS,
    TASK_COMMAND,
    did_for_keypair,
    sign_a2a_envelope,
    verify_a2a_envelope,
)
from .a2a_gateway import A2AGateway, A2AIngestResult, A2ARateLimitError, MAX_LONG_POLL_SECONDS

POSTGRES_A2A_SCHEMA_SQL: tuple[str, ...] = (
    "CREATE SCHEMA IF NOT EXISTS shield",
    """
    CREATE TABLE IF NOT EXISTS shield.a2a_seen_nonces (
        sender_did TEXT NOT NULL,
        nonce TEXT NOT NULL,
        expires_at_epoch DOUBLE PRECISION NOT NULL,
        recorded_at_epoch DOUBLE PRECISION NOT NULL,
        PRIMARY KEY (sender_did, nonce)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_shield_a2a_seen_nonces_expiry
    ON shield.a2a_seen_nonces (expires_at_epoch)
    """,
    """
    CREATE TABLE IF NOT EXISTS shield.a2a_messages (
        message_id TEXT PRIMARY KEY,
        direction TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        device_id TEXT NOT NULL,
        sender_did TEXT NOT NULL,
        recipient_did TEXT NOT NULL,
        task_type TEXT NOT NULL,
        envelope_json JSONB NOT NULL,
        status TEXT NOT NULL,
        created_at_epoch DOUBLE PRECISION NOT NULL,
        acked_at_epoch DOUBLE PRECISION
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_shield_a2a_messages_inbox
    ON shield.a2a_messages (direction, tenant_id, device_id, status, created_at_epoch)
    """,
)


def _default_pg_connect(dsn: str) -> Any:
    import psycopg  # type: ignore[import-not-found]

    return psycopg.connect(dsn, autocommit=False)


class PostgresNonceReplayStore:
    """PostgreSQL-backed atomic nonce replay store (multi-instance safe)."""

    def __init__(self, conn: Any, *, lock: threading.Lock | None = None) -> None:
        self._conn = conn
        self._lock = lock if lock is not None else threading.Lock()

    def check_and_record(
        self,
        sender_did: str,
        nonce: str,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> bool:
        current = now or datetime.now(timezone.utc)
        now_epoch = current.timestamp()
        exp_epoch = expires_at.timestamp()
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(
                    "DELETE FROM shield.a2a_seen_nonces WHERE expires_at_epoch <= %s",
                    (now_epoch,),
                )
                cur.execute(
                    """
                    INSERT INTO shield.a2a_seen_nonces
                        (sender_did, nonce, expires_at_epoch, recorded_at_epoch)
                    VALUES (%s, %s, %s, %s)
                    ON CONFLICT (sender_did, nonce) DO NOTHING
                    """,
                    (sender_did, nonce, exp_epoch, now_epoch),
                )
                inserted = int(cur.rowcount or 0) == 1
                self._conn.commit()
                return inserted
            except Exception:
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                return False


class PostgresA2AGateway:
    """Native Supabase PostgreSQL implementation of the Cloud A2A Gateway."""

    def __init__(
        self,
        dsn: str,
        *,
        connect_fn: Callable[[str], Any] = _default_pg_connect,
        max_commands_per_device_window: int = 10,
        max_commands_per_fleet_window: int = 50,
        command_window_seconds: float = 60.0,
    ) -> None:
        if not dsn or not (dsn.startswith("postgres://") or dsn.startswith("postgresql://")):
            raise ValueError("PostgresA2AGateway requires a postgres:// or postgresql:// DSN")
        self._dsn = dsn
        self._lock = threading.Lock()
        self._conn = connect_fn(dsn)
        self._replay_store = PostgresNonceReplayStore(self._conn, lock=self._lock)
        self._init_schema()

        self._conditions: dict[tuple[str, str], threading.Condition] = {}
        self._cond_lock = threading.Lock()
        self._max_dev_cmds = max(1, int(max_commands_per_device_window))
        self._max_fleet_cmds = max(1, int(max_commands_per_fleet_window))
        self._cmd_window = max(1.0, float(command_window_seconds))
        self._dev_cmd_times: dict[tuple[str, str], deque[float]] = {}
        self._fleet_cmd_times: dict[str, deque[float]] = {}

    def _init_schema(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            for stmt in POSTGRES_A2A_SCHEMA_SQL:
                cur.execute(stmt)
            self._conn.commit()

    def _condition_for(self, tenant_id: str, device_id: str) -> threading.Condition:
        key = (tenant_id, device_id)
        with self._cond_lock:
            cond = self._conditions.get(key)
            if cond is None:
                cond = threading.Condition()
                self._conditions[key] = cond
            return cond

    def _notify_device(self, tenant_id: str, device_id: str) -> None:
        cond = self._condition_for(tenant_id, device_id)
        with cond:
            cond.notify_all()

    def _check_command_rate_limit(self, tenant_id: str, device_id: str) -> None:
        now = time.monotonic()
        cutoff = now - self._cmd_window
        dev_q = self._dev_cmd_times.setdefault((tenant_id, device_id), deque())
        while dev_q and dev_q[0] <= cutoff:
            dev_q.popleft()
        if len(dev_q) >= self._max_dev_cmds:
            raise A2ARateLimitError(
                f"per-device command rate cap exceeded ({self._max_dev_cmds}/{int(self._cmd_window)}s)"
            )
        fleet_q = self._fleet_cmd_times.setdefault(tenant_id, deque())
        while fleet_q and fleet_q[0] <= cutoff:
            fleet_q.popleft()
        if len(fleet_q) >= self._max_fleet_cmds:
            raise A2ARateLimitError(
                f"per-fleet command rate cap exceeded ({self._max_fleet_cmds}/{int(self._cmd_window)}s)"
            )
        dev_q.append(now)
        fleet_q.append(now)

    def ingest_edge_message(
        self,
        *,
        tenant_id: str,
        device_id: str,
        envelope: Any,
        expected_cloud_did: str | None = None,
        trusted_sender_keys: Mapping[str, str] | None = None,
        allowed_suites: Collection[str] | None = None,
    ) -> A2AIngestResult:
        ver = verify_a2a_envelope(
            envelope,
            expected_recipient_did=expected_cloud_did,
            trusted_sender_keys=trusted_sender_keys,
            allowed_suites=allowed_suites,
            replay_store=self._replay_store,
        )
        if not ver.verified:
            return A2AIngestResult(accepted=False, reason=ver.reason)

        now_epoch = time.time()
        raw_json = json.dumps(envelope, sort_keys=True)
        with self._lock:
            try:
                cur = self._conn.cursor()
                cur.execute(
                    """
                    INSERT INTO shield.a2a_messages (
                        message_id, direction, tenant_id, device_id,
                        sender_did, recipient_did, task_type,
                        envelope_json, status, created_at_epoch, acked_at_epoch
                    ) VALUES (%s, 'edge_to_cloud', %s, %s, %s, %s, %s, %s::jsonb, 'acked', %s, %s)
                    ON CONFLICT (message_id) DO NOTHING
                    """,
                    (
                        ver.message_id,
                        tenant_id,
                        device_id,
                        ver.sender_did,
                        ver.recipient_did,
                        ver.task_type,
                        raw_json,
                        now_epoch,
                        now_epoch,
                    ),
                )
                inserted = int(cur.rowcount or 0) == 1
                self._conn.commit()
                if not inserted:
                    return A2AIngestResult(accepted=False, reason="duplicate message_id")
            except Exception as exc:
                try:
                    self._conn.rollback()
                except Exception:
                    pass
                return A2AIngestResult(accepted=False, reason=f"postgres error: {exc}")

        return A2AIngestResult(
            accepted=True,
            message_id=ver.message_id,
            task_type=ver.task_type,
            sender_did=ver.sender_did,
        )

    def enqueue_cloud_message(
        self,
        *,
        tenant_id: str,
        device_id: str,
        recipient_did: str,
        task_type: str,
        payload: dict[str, Any],
        cloud_keypair: Keypair,
        ttl_seconds: int = DEFAULT_A2A_TTL_SECONDS,
    ) -> dict[str, Any]:
        with self._lock:
            if task_type == TASK_COMMAND:
                self._check_command_rate_limit(tenant_id, device_id)

            envelope = sign_a2a_envelope(
                keypair=cloud_keypair,
                recipient_did=recipient_did,
                task_type=task_type,
                payload=payload,
                ttl_seconds=ttl_seconds,
            )
            now_epoch = time.time()
            cur = self._conn.cursor()
            cur.execute(
                """
                INSERT INTO shield.a2a_messages (
                    message_id, direction, tenant_id, device_id,
                    sender_did, recipient_did, task_type,
                    envelope_json, status, created_at_epoch, acked_at_epoch
                ) VALUES (%s, 'cloud_to_edge', %s, %s, %s, %s, %s, %s::jsonb, 'queued', %s, NULL)
                """,
                (
                    envelope["message_id"],
                    tenant_id,
                    device_id,
                    did_for_keypair(cloud_keypair),
                    recipient_did,
                    task_type,
                    json.dumps(envelope, sort_keys=True),
                    now_epoch,
                ),
            )
            self._conn.commit()

        self._notify_device(tenant_id, device_id)
        return envelope

    def _fetch_pending(self, tenant_id: str, device_id: str, limit: int) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                SELECT message_id, envelope_json
                FROM shield.a2a_messages
                WHERE direction = 'cloud_to_edge'
                  AND tenant_id = %s
                  AND device_id = %s
                  AND status IN ('queued', 'delivered')
                ORDER BY created_at_epoch ASC
                LIMIT %s
                """,
                (tenant_id, device_id, max(1, int(limit))),
            )
            rows = cur.fetchall()
            if rows:
                ids = [r[0] for r in rows]
                cur.execute(
                    "UPDATE shield.a2a_messages SET status = 'delivered' WHERE message_id = ANY(%s)",
                    (ids,),
                )
                self._conn.commit()
            out: list[dict[str, Any]] = []
            for r in rows:
                val = r[1]
                out.append(json.loads(val) if isinstance(val, str) else val)
            return out

    def poll_inbox(
        self,
        *,
        tenant_id: str,
        device_id: str,
        wait_seconds: float = 0.0,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        bounded_wait = max(0.0, min(float(wait_seconds), MAX_LONG_POLL_SECONDS))
        messages = self._fetch_pending(tenant_id, device_id, limit)
        if messages or bounded_wait <= 0.0:
            return messages
        deadline = time.monotonic() + bounded_wait
        cond = self._condition_for(tenant_id, device_id)
        with cond:
            while True:
                messages = self._fetch_pending(tenant_id, device_id, limit)
                if messages:
                    return messages
                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return []
                cond.wait(timeout=remaining)

    def ack_messages(self, *, tenant_id: str, device_id: str, message_ids: list[str]) -> int:
        clean_ids = [str(mid).strip() for mid in message_ids if str(mid).strip()]
        if not clean_ids:
            return 0
        now_epoch = time.time()
        with self._lock:
            cur = self._conn.cursor()
            cur.execute(
                """
                UPDATE shield.a2a_messages
                SET status = 'acked', acked_at_epoch = %s
                WHERE direction = 'cloud_to_edge'
                  AND tenant_id = %s
                  AND device_id = %s
                  AND message_id = ANY(%s)
                  AND status != 'acked'
                """,
                (now_epoch, tenant_id, device_id, clean_ids),
            )
            self._conn.commit()
            return int(cur.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def create_a2a_gateway(
    *,
    postgres_dsn: str | None = None,
    sqlite_path: str = ":memory:",
    replay_store: Any = None,
    connect_fn: Callable[[str], Any] = _default_pg_connect,
) -> A2AGateway | PostgresA2AGateway:
    """Select native Supabase PostgreSQL when a DSN is configured, else SQLite."""
    dsn = (postgres_dsn or "").strip()
    if dsn.startswith("postgres://") or dsn.startswith("postgresql://"):
        return PostgresA2AGateway(dsn, connect_fn=connect_fn)
    return A2AGateway(sqlite_path, replay_store=replay_store)
