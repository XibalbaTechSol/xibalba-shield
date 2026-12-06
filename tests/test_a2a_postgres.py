"""Tests for Phase 4 Native Supabase PostgreSQL A2A Gateway backend."""

from __future__ import annotations

import json
import re
import sqlite3

import pytest
from integrity_sdk.did import Keypair

from shield.a2a import TASK_COMMAND, TASK_ESCALATION, did_for_keypair, sign_a2a_envelope
from shield.backend.a2a_gateway import A2AGateway, A2ARateLimitError
from shield.backend.a2a_postgres import (
    POSTGRES_A2A_SCHEMA_SQL,
    PostgresA2AGateway,
    create_a2a_gateway,
)


class _PgCompatCursor:
    """Translates PostgreSQL syntax (%s, ::jsonb, ANY(%s), shield.*) to in-memory SQLite for CI."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._cur = conn.cursor()
        self.rowcount = 0

    def execute(self, sql: str, params: tuple | list = ()) -> None:
        s = sql.strip()
        if s.upper().startswith("CREATE SCHEMA"):
            self.rowcount = 0
            return
        s = s.replace("shield.", "")
        s = s.replace("::jsonb", "")
        s = s.replace("JSONB", "TEXT")
        s = s.replace("DOUBLE PRECISION", "REAL")

        # Handle PostgreSQL `message_id = ANY(%s)` with a Python list parameter
        expanded_params: list = []
        param_idx = 0

        def _replace_any(match: re.Match) -> str:
            nonlocal param_idx
            val = params[param_idx]
            param_idx += 1
            if not isinstance(val, (list, tuple)):
                val = [val]
            expanded_params.extend(val)
            placeholders = ",".join("?" for _ in val)
            return f"IN ({placeholders})"

        if "ANY(%s)" in s:
            # Replace sequentially from left to right
            parts = re.split(r"(=\s*ANY\(%s\)|%s)", s)
            rebuilt = []
            for part in parts:
                if re.fullmatch(r"=\s*ANY\(%s\)", part):
                    val = params[param_idx]
                    param_idx += 1
                    expanded_params.extend(val)
                    rebuilt.append(f"IN ({','.join('?' for _ in val)})")
                elif part == "%s":
                    expanded_params.append(params[param_idx])
                    param_idx += 1
                    rebuilt.append("?")
                else:
                    rebuilt.append(part)
            s = "".join(rebuilt)
            self._cur.execute(s, expanded_params)
        else:
            s = s.replace("%s", "?")
            self._cur.execute(s, params)
        self.rowcount = self._cur.rowcount

    def fetchall(self):
        return self._cur.fetchall()


class _PgCompatConn:
    def __init__(self) -> None:
        self._conn = sqlite3.connect(":memory:", check_same_thread=False)

    def cursor(self) -> _PgCompatCursor:
        return _PgCompatCursor(self._conn)

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


def test_postgres_a2a_gateway_full_lifecycle_and_replay_protection():
    cloud_kp = Keypair.generate()
    edge_kp = Keypair.generate()
    gw = PostgresA2AGateway(
        "postgresql://user:pass@db.supabase.co:5432/postgres",
        connect_fn=lambda dsn: _PgCompatConn(),
        max_commands_per_device_window=1,
    )
    try:
        # 1. Edge -> Cloud ingest + atomic nonce replay defense
        env = sign_a2a_envelope(
            keypair=edge_kp,
            recipient_did=did_for_keypair(cloud_kp),
            task_type=TASK_ESCALATION,
            payload={"event_id": "evt-pg-1", "device_id": "dev-1", "evidence": {"tool": "Bash"}},
        )
        res1 = gw.ingest_edge_message(
            tenant_id="tenant-pg",
            device_id="dev-1",
            envelope=env,
            expected_cloud_did=did_for_keypair(cloud_kp),
        )
        assert res1.accepted is True
        assert res1.message_id == env["message_id"]

        res2 = gw.ingest_edge_message(
            tenant_id="tenant-pg",
            device_id="dev-1",
            envelope=env,
            expected_cloud_did=did_for_keypair(cloud_kp),
        )
        assert res2.accepted is False
        assert "replayed nonce" in (res2.reason or "")

        # 2. Cloud -> Edge enqueue, poll_inbox, and ack
        queued = gw.enqueue_cloud_message(
            tenant_id="tenant-pg",
            device_id="dev-1",
            recipient_did=did_for_keypair(edge_kp),
            task_type=TASK_COMMAND,
            payload={"device_id": "dev-1", "action": "contain", "pid": 1234, "reason": "c2"},
            cloud_keypair=cloud_kp,
        )
        msgs = gw.poll_inbox(tenant_id="tenant-pg", device_id="dev-1", wait_seconds=0.0)
        assert len(msgs) == 1
        assert msgs[0]["message_id"] == queued["message_id"]

        acked = gw.ack_messages(tenant_id="tenant-pg", device_id="dev-1", message_ids=[queued["message_id"]])
        assert acked == 1
        assert gw.poll_inbox(tenant_id="tenant-pg", device_id="dev-1", wait_seconds=0.0) == []

        # 3. Rate cap enforced
        with pytest.raises(A2ARateLimitError):
            gw.enqueue_cloud_message(
                tenant_id="tenant-pg",
                device_id="dev-1",
                recipient_did=did_for_keypair(edge_kp),
                task_type=TASK_COMMAND,
                payload={"device_id": "dev-1", "action": "contain", "pid": 1235, "reason": "cap"},
                cloud_keypair=cloud_kp,
            )
    finally:
        gw.close()


def test_create_a2a_gateway_factory_and_invalid_dsn():
    with pytest.raises(ValueError, match="postgres://"):
        PostgresA2AGateway("sqlite:///tmp/nope.db")

    sqlite_gw = create_a2a_gateway(postgres_dsn=None)
    assert isinstance(sqlite_gw, A2AGateway)
    sqlite_gw.close()

    pg_gw = create_a2a_gateway(
        postgres_dsn="postgres://user:pass@db.supabase.co:5432/postgres",
        connect_fn=lambda dsn: _PgCompatConn(),
    )
    assert isinstance(pg_gw, PostgresA2AGateway)
    pg_gw.close()
    assert any("CREATE TABLE IF NOT EXISTS shield.a2a_messages" in s for s in POSTGRES_A2A_SCHEMA_SQL)
