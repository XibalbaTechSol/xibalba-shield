"""Cloud-side durable A2A Gateway for integrity.a2a/v1 (Phase 2).

Implements the device-dials-out transport model:
- Edge devices push signed envelopes via ``POST /api/a2a/messages``.
- Edge devices receive signed cloud directives via long-poll ``GET /api/a2a/inbox``.
- Edge devices acknowledge processed messages via ``POST /api/a2a/ack``.

Failure posture:
- Every inbound edge envelope is verified fail-closed (signature, suite, DID
  binding, recipient DID, TTL/skew, payload schema, nonce replay).
- Outbound remote commands (``shield.command.v1``) are bounded by per-device
  and per-fleet rolling rate caps so a runaway cloud cannot flood a fleet.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Collection, Mapping

from integrity_sdk.did import Keypair

from ..a2a import (
    DEFAULT_A2A_TTL_SECONDS,
    NonceReplayStore,
    TASK_COMMAND,
    did_for_keypair,
    sign_a2a_envelope,
    verify_a2a_envelope,
)

MAX_LONG_POLL_SECONDS = 30.0


class A2ARateLimitError(RuntimeError):
    """Raised when an outbound cloud command exceeds per-device or per-fleet caps."""


@dataclass(frozen=True)
class A2AIngestResult:
    accepted: bool
    message_id: str | None = None
    task_type: str | None = None
    sender_did: str | None = None
    reason: str | None = None


class A2AGateway:
    """Thread-safe durable A2A message queue and verifier for shield.cloud."""

    def __init__(
        self,
        db_path: str | Path = ":memory:",
        *,
        replay_store: NonceReplayStore | None = None,
        max_commands_per_device_window: int = 10,
        max_commands_per_fleet_window: int = 50,
        command_window_seconds: float = 60.0,
    ) -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS a2a_messages (
                message_id TEXT PRIMARY KEY,
                direction TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                sender_did TEXT NOT NULL,
                recipient_did TEXT NOT NULL,
                task_type TEXT NOT NULL,
                envelope_json TEXT NOT NULL,
                status TEXT NOT NULL,
                created_at_epoch REAL NOT NULL,
                acked_at_epoch REAL
            )
            """
        )
        self._conn.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_a2a_messages_inbox
            ON a2a_messages (direction, tenant_id, device_id, status, created_at_epoch)
            """
        )
        self._conn.commit()

        self._replay_store = replay_store if replay_store is not None else NonceReplayStore()
        self._conditions: dict[tuple[str, str], threading.Condition] = {}
        self._cond_lock = threading.Lock()

        self._max_dev_cmds = max(1, int(max_commands_per_device_window))
        self._max_fleet_cmds = max(1, int(max_commands_per_fleet_window))
        self._cmd_window = max(1.0, float(command_window_seconds))
        self._dev_cmd_times: dict[tuple[str, str], deque[float]] = {}
        self._fleet_cmd_times: dict[str, deque[float]] = {}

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
        dev_key = (tenant_id, device_id)
        dev_q = self._dev_cmd_times.setdefault(dev_key, deque())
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
        """Verify and durably store an edge -> cloud signed A2A envelope."""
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
                self._conn.execute(
                    """
                    INSERT INTO a2a_messages (
                        message_id, direction, tenant_id, device_id,
                        sender_did, recipient_did, task_type,
                        envelope_json, status, created_at_epoch, acked_at_epoch
                    ) VALUES (?, 'edge_to_cloud', ?, ?, ?, ?, ?, ?, 'acked', ?, ?)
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
                self._conn.commit()
            except sqlite3.IntegrityError:
                return A2AIngestResult(accepted=False, reason="duplicate message_id")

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
        """Sign and durably enqueue a cloud -> edge A2A envelope, waking any long-poller."""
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
            self._conn.execute(
                """
                INSERT INTO a2a_messages (
                    message_id, direction, tenant_id, device_id,
                    sender_did, recipient_did, task_type,
                    envelope_json, status, created_at_epoch, acked_at_epoch
                ) VALUES (?, 'cloud_to_edge', ?, ?, ?, ?, ?, ?, 'queued', ?, NULL)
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
            rows = self._conn.execute(
                """
                SELECT message_id, envelope_json
                FROM a2a_messages
                WHERE direction = 'cloud_to_edge'
                  AND tenant_id = ?
                  AND device_id = ?
                  AND status IN ('queued', 'delivered')
                ORDER BY created_at_epoch ASC
                LIMIT ?
                """,
                (tenant_id, device_id, max(1, int(limit))),
            ).fetchall()
            if rows:
                ids = [row["message_id"] for row in rows]
                placeholders = ",".join("?" for _ in ids)
                self._conn.execute(
                    f"UPDATE a2a_messages SET status = 'delivered' WHERE message_id IN ({placeholders})",
                    ids,
                )
                self._conn.commit()
            return [json.loads(row["envelope_json"]) for row in rows]

    def poll_inbox(
        self,
        *,
        tenant_id: str,
        device_id: str,
        wait_seconds: float = 0.0,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return pending cloud -> edge envelopes, long-polling up to ``wait_seconds``."""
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
        """Mark delivered cloud -> edge envelopes acknowledged."""
        clean_ids = [str(mid).strip() for mid in message_ids if str(mid).strip()]
        if not clean_ids:
            return 0
        now_epoch = time.time()
        with self._lock:
            placeholders = ",".join("?" for _ in clean_ids)
            cur = self._conn.execute(
                f"""
                UPDATE a2a_messages
                SET status = 'acked', acked_at_epoch = ?
                WHERE direction = 'cloud_to_edge'
                  AND tenant_id = ?
                  AND device_id = ?
                  AND message_id IN ({placeholders})
                  AND status != 'acked'
                """,
                [now_epoch, tenant_id, device_id, *clean_ids],
            )
            self._conn.commit()
            return int(cur.rowcount)

    def list_edge_messages(self, *, tenant_id: str, device_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """List stored edge -> cloud envelopes for audit/inspection."""
        with self._lock:
            if device_id:
                rows = self._conn.execute(
                    """
                    SELECT envelope_json FROM a2a_messages
                    WHERE direction = 'edge_to_cloud' AND tenant_id = ? AND device_id = ?
                    ORDER BY created_at_epoch DESC LIMIT ?
                    """,
                    (tenant_id, device_id, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT envelope_json FROM a2a_messages
                    WHERE direction = 'edge_to_cloud' AND tenant_id = ?
                    ORDER BY created_at_epoch DESC LIMIT ?
                    """,
                    (tenant_id, max(1, int(limit))),
                ).fetchall()
            return [json.loads(row["envelope_json"]) for row in rows]

    def close(self) -> None:
        with self._lock:
            self._conn.close()
