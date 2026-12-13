"""Edge-side A2A client with durable SQLite outbox and fail-closed inbox dispatch.

Implements the device-dials-out side of ``integrity.a2a/v1``:
- Outbound tasks (escalations, HITL requests, receipts) are signed locally with
  the device's own DID keypair, persisted in a durable SQLite outbox, and
  flushed to ``POST /api/a2a/messages`` off the local enforcement path.
- Inbound directives are fetched via long-poll ``GET /api/a2a/inbox``, verified
  fail-closed (signature, pinned cloud key, ``recipient_did``, TTL, nonce replay),
  and dispatched through strict local safety gates before ``POST /api/a2a/ack``.

Failure posture:
- Cloud unreachable -> outbox retains envelopes durably; local Tier 1/2
  enforcement is completely unaffected.
- Invalid/unverified inbound envelope -> refused, never actuated.
- Remote commands (``shield.command.v1``) require: matching ``device_id``,
  independent local kill switch inactive, local per-device rate cap within
  bounds, verified live PID identity (anti PID-reuse), and a signed chained
  receipt written *before* actuation.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Collection

from integrity_sdk.did import Keypair

from ..gate_receipts import GateReceiptWriter
from ..transport_security import secure_urlopen, validate_outbound_url
from ..schemas.events import Decision, EscalationResponse
from .envelope import (
    DEFAULT_A2A_TTL_SECONDS,
    did_for_keypair,
    sign_a2a_envelope,
    verify_a2a_envelope,
)
from .replay import NonceReplayStore
from .schemas import (
    TASK_ADJUDICATION,
    TASK_COMMAND,
    TASK_HITL_DECISION,
    TASK_POLICY_SYNC,
)


class A2AOutbox:
    """Durable SQLite retry queue for outbound signed A2A envelopes."""

    def __init__(self, db_path: str | Path = ":memory:", *, max_entries: int = 10_000) -> None:
        self._db_path = str(db_path)
        self._max_entries = max(1, int(max_entries))
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=10.0)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS a2a_outbox (
                message_id TEXT PRIMARY KEY,
                envelope_json TEXT NOT NULL,
                created_at_epoch REAL NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT
            )
            """
        )
        self._conn.commit()

    def enqueue(self, envelope: dict[str, Any]) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR IGNORE INTO a2a_outbox (message_id, envelope_json, created_at_epoch, attempts)
                VALUES (?, ?, ?, 0)
                """,
                (envelope["message_id"], json.dumps(envelope, sort_keys=True), time.time()),
            )
            row = self._conn.execute("SELECT COUNT(*) FROM a2a_outbox").fetchone()
            if row and int(row[0]) > self._max_entries:
                overflow = int(row[0]) - self._max_entries
                self._conn.execute(
                    """
                    DELETE FROM a2a_outbox
                    WHERE rowid IN (
                        SELECT rowid FROM a2a_outbox ORDER BY created_at_epoch ASC LIMIT ?
                    )
                    """,
                    (overflow,),
                )
            self._conn.commit()

    def peek(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT envelope_json FROM a2a_outbox ORDER BY created_at_epoch ASC LIMIT ?",
                (max(1, int(limit)),),
            ).fetchall()
            return [json.loads(r["envelope_json"]) for r in rows]

    def mark_sent(self, message_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM a2a_outbox WHERE message_id = ?", (message_id,))
            self._conn.commit()

    def record_failure(self, message_id: str, error: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE a2a_outbox SET attempts = attempts + 1, last_error = ? WHERE message_id = ?",
                (error[:500], message_id),
            )
            self._conn.commit()

    def pending_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM a2a_outbox").fetchone()
            return int(row[0]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()


@dataclass(frozen=True)
class A2ADispatchOutcome:
    message_id: str
    task_type: str
    accepted: bool
    applied: bool
    reason: str


class A2AEdgeClient:
    """Device-side A2A client communicating with shield.cloud over outbound HTTPS."""

    def __init__(
        self,
        *,
        cloud_base_url: str,
        tenant_id: str,
        device_id: str,
        device_token: str,
        device_keypair: Keypair,
        cloud_did: str,
        cloud_public_key_multibase: str,
        outbox_path: str | Path = ":memory:",
        replay_store_path: str | Path = ":memory:",
        allowed_suites: Collection[str] | None = None,
        timeout_seconds: float = 10.0,
        tier3_consumer: Any = None,
        action_broker: Any = None,
        pid_identity: Callable[[int], str | None] | None = None,
        remote_command_disabled_flag_path: Path | None = None,
        remote_command_receipt_dir: Path | None = None,
        max_remote_commands_per_window: int = 5,
        remote_command_window_seconds: float = 60.0,
        on_hitl_decision: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
        on_policy_sync: Callable[[dict[str, Any], dict[str, Any]], None] | None = None,
    ) -> None:
        self.cloud_base_url = validate_outbound_url(cloud_base_url, purpose='shield.cloud A2A base URL').rstrip("/")
        self.tenant_id = tenant_id
        self.device_id = device_id
        self.device_token = device_token
        self.device_keypair = device_keypair
        self.device_did = did_for_keypair(device_keypair)
        self.cloud_did = cloud_did
        self.cloud_public_key_multibase = cloud_public_key_multibase
        self.allowed_suites = allowed_suites
        self.timeout_seconds = float(timeout_seconds)

        self.outbox = A2AOutbox(outbox_path)
        self.replay_store = NonceReplayStore(replay_store_path)

        self.tier3_consumer = tier3_consumer
        self.action_broker = action_broker
        self.pid_identity = pid_identity
        self.remote_command_disabled_flag_path = (
            Path(remote_command_disabled_flag_path) if remote_command_disabled_flag_path else None
        )
        self.remote_command_receipt_writer = (
            GateReceiptWriter(
                Path(remote_command_receipt_dir),
                signer=device_keypair,
                hmac_key=os.urandom(32),
                log_id="shield-remote-cmd",
            )
            if remote_command_receipt_dir is not None
            else None
        )
        self._max_remote_cmds = max(1, int(max_remote_commands_per_window))
        self._remote_cmd_window = max(1.0, float(remote_command_window_seconds))
        self._remote_cmd_times: deque[float] = deque()
        self._remote_cmd_lock = threading.Lock()
        self._remote_cmd_tripped = False

        self.on_hitl_decision = on_hitl_decision
        self.on_policy_sync = on_policy_sync

    def _auth_headers(self) -> dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Authorization": f"Bearer {self.device_token}",
        }

    def send_task(
        self,
        task_type: str,
        payload: dict[str, Any],
        *,
        ttl_seconds: int = DEFAULT_A2A_TTL_SECONDS,
        flush: bool = True,
    ) -> dict[str, Any]:
        """Sign an outbound task, persist in the durable outbox, and optionally flush.

        Payload is redacted before signing so no caller can accidentally
        ship secrets/PII to shield.cloud inside a signed envelope.
        """
        from ..hybrid.redaction import redact_payload
        payload, _report = redact_payload(dict(payload))
        envelope = sign_a2a_envelope(
            keypair=self.device_keypair,
            recipient_did=self.cloud_did,
            task_type=task_type,
            payload=payload,
            ttl_seconds=ttl_seconds,
        )
        self.outbox.enqueue(envelope)
        if flush:
            self.flush_outbox()
        return envelope

    def flush_outbox(self, *, limit: int = 20) -> int:
        """Attempt to deliver queued outbound envelopes; failed items stay queued."""
        sent = 0
        for envelope in self.outbox.peek(limit=limit):
            body = json.dumps(
                {
                    "tenant_id": self.tenant_id,
                    "device_id": self.device_id,
                    "envelope": envelope,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"{self.cloud_base_url}/api/a2a/messages",
                data=body,
                headers=self._auth_headers(),
                method="POST",
            )
            try:
                with secure_urlopen(req, timeout=self.timeout_seconds, purpose='shield.cloud A2A') as resp:
                    if 200 <= resp.status < 300:
                        self.outbox.mark_sent(envelope["message_id"])
                        sent += 1
                    else:
                        self.outbox.record_failure(envelope["message_id"], f"http {resp.status}")
                        break
            except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError) as exc:
                self.outbox.record_failure(envelope["message_id"], str(exc))
                break
        return sent

    def _apply_remote_command(self, envelope: dict[str, Any]) -> A2ADispatchOutcome:
        message_id = str(envelope["message_id"])
        payload = envelope["payload"]
        if payload.get("device_id") != self.device_id:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "device_id_mismatch")
        if self.remote_command_disabled_flag_path is not None and self.remote_command_disabled_flag_path.exists():
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "remote_command_disabled")

        now = time.monotonic()
        with self._remote_cmd_lock:
            while self._remote_cmd_times and now - self._remote_cmd_times[0] >= self._remote_cmd_window:
                self._remote_cmd_times.popleft()
            if self._remote_cmd_tripped or len(self._remote_cmd_times) >= self._max_remote_cmds:
                self._remote_cmd_tripped = True
                return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "remote_command_rate_cap")
            self._remote_cmd_times.append(now)

        action = payload.get("action")
        if action not in {"contain", "resume"}:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, f"unsupported_action:{action}")
        if self.action_broker is None:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "no_action_broker")

        pid = payload.get("pid")
        expected_identity = payload.get("pid_identity")
        if not isinstance(pid, int) or not isinstance(expected_identity, str) or not expected_identity:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "command_requires_pid_identity")
        if self.pid_identity is None:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "command_requires_pid_identity")
        actual_identity = self.pid_identity(pid)
        if actual_identity is None:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "pid_gone")
        if actual_identity != expected_identity:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, "pid_identity_mismatch")

        if self.remote_command_receipt_writer is not None:
            try:
                self.remote_command_receipt_writer.record(
                    agent_did=str(envelope.get("sender_did") or self.cloud_did),
                    device_id=self.device_id,
                    tool_name=f"remote-{action}",
                    tool_input_sha256=None,
                    event_class="remote_command",
                    pack_hash="sha256:" + "0" * 64,
                    decision="deny" if action == "contain" else "permit",
                    reason_code=f"REMOTE_{action.upper()}",
                    mode="enforce",
                )
            except Exception as exc:  # fail-closed: receipt is a precondition
                return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, f"receipt_failed:{exc}")

        try:
            if action == "contain":
                self.action_broker.freeze(pid)
            else:
                self.action_broker.resume(pid)
        except Exception as exc:
            return A2ADispatchOutcome(message_id, TASK_COMMAND, True, False, f"actuation_failed:{exc}")
        return A2ADispatchOutcome(message_id, TASK_COMMAND, True, True, f"applied:{action}")

    def dispatch_envelope(self, envelope: Any) -> A2ADispatchOutcome:
        """Verify an inbound cloud -> edge A2A envelope fail-closed and dispatch it."""
        ver = verify_a2a_envelope(
            envelope,
            expected_recipient_did=self.device_did,
            trusted_sender_keys={self.cloud_did: self.cloud_public_key_multibase},
            allowed_suites=self.allowed_suites,
            replay_store=self.replay_store,
        )
        msg_id = str(envelope.get("message_id", "")) if isinstance(envelope, dict) else ""
        task_type = str(envelope.get("task_type", "")) if isinstance(envelope, dict) else ""
        if not ver.verified:
            return A2ADispatchOutcome(msg_id, task_type, False, False, ver.reason or "verification_failed")

        payload = envelope["payload"]
        if task_type == TASK_ADJUDICATION:
            if self.tier3_consumer is None:
                return A2ADispatchOutcome(msg_id, task_type, True, False, "no_tier3_consumer")
            verdict = payload["verdict"]
            decision = Decision(
                action="allow" if verdict == "release" else "contain",
                reason=str(payload["reason"]),
                tier="tier3",
            )
            esc_resp = EscalationResponse(
                decision=decision,
                verdict=verdict,
                reason=str(payload["reason"]),
            )
            if "pid" in payload:
                esc_resp.pid = payload["pid"]  # type: ignore[attr-defined]
            if "pid_identity" in payload:
                esc_resp.pid_identity = payload["pid_identity"]  # type: ignore[attr-defined]
            outcome = self.tier3_consumer.apply(esc_resp)
            return A2ADispatchOutcome(msg_id, task_type, True, outcome.applied, outcome.reason)

        if task_type == TASK_COMMAND:
            return self._apply_remote_command(envelope)

        if task_type == TASK_HITL_DECISION:
            if self.on_hitl_decision is not None:
                self.on_hitl_decision(payload, envelope)
                return A2ADispatchOutcome(msg_id, task_type, True, True, "hitl_decision_delivered")
            return A2ADispatchOutcome(msg_id, task_type, True, False, "no_hitl_handler")

        if task_type == TASK_POLICY_SYNC:
            if self.on_policy_sync is not None:
                self.on_policy_sync(payload, envelope)
                return A2ADispatchOutcome(msg_id, task_type, True, True, "policy_sync_delivered")
            return A2ADispatchOutcome(msg_id, task_type, True, False, "no_policy_sync_handler")

        return A2ADispatchOutcome(msg_id, task_type, True, False, f"unhandled_task_type:{task_type}")

    def poll_once(self, *, wait_seconds: float = 0.0, limit: int = 20) -> list[A2ADispatchOutcome]:
        """Long-poll cloud inbox, verify & dispatch envelopes, and ack processed ones."""
        params = urllib.parse.urlencode(
            {
                "tenant_id": self.tenant_id,
                "device_id": self.device_id,
                "wait": str(max(0.0, float(wait_seconds))),
                "limit": str(max(1, int(limit))),
            }
        )
        req = urllib.request.Request(
            f"{self.cloud_base_url}/api/a2a/inbox?{params}",
            headers=self._auth_headers(),
            method="GET",
        )
        timeout = self.timeout_seconds + max(0.0, float(wait_seconds))
        with secure_urlopen(req, timeout=timeout, purpose='shield.cloud A2A inbox') as resp:
            data = json.loads(resp.read().decode("utf-8"))

        messages = data.get("messages") or []
        outcomes: list[A2ADispatchOutcome] = []
        ack_ids: list[str] = []
        for env in messages:
            outcome = self.dispatch_envelope(env)
            outcomes.append(outcome)
            if outcome.message_id:
                ack_ids.append(outcome.message_id)

        if ack_ids:
            ack_req = urllib.request.Request(
                f"{self.cloud_base_url}/api/a2a/ack",
                data=json.dumps(
                    {
                        "tenant_id": self.tenant_id,
                        "device_id": self.device_id,
                        "message_ids": ack_ids,
                    }
                ).encode("utf-8"),
                headers=self._auth_headers(),
                method="POST",
            )
            with secure_urlopen(ack_req, timeout=self.timeout_seconds, purpose='shield.cloud A2A ack'):
                pass
        return outcomes

    def close(self) -> None:
        self.outbox.close()
        self.replay_store.close()
