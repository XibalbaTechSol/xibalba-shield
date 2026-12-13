"""Human-in-the-loop approval queue for hybrid recommendations.

Consequential actions never proceed on classifier/cloud advice alone.
A pending item resolves only by a signed human decision (approve/deny)
or by timeout, which fails safe to deny.
"""
from __future__ import annotations

import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from integrity_sdk.did import Keypair

from ..a2a import TASK_HITL_DECISION, did_for_keypair, sign_a2a_envelope
from .cloud_agent import ReceiptLog
from .types import Recommendation, canonical_json, sha256_hex


@dataclass
class PendingApproval:
    request_id: str
    event_id: str
    recommendation: Recommendation
    evidence_summary: dict[str, Any]
    created_at: float = field(default_factory=time.time)
    timeout_seconds: float = 900.0
    decision: str | None = None          # approve | deny | timeout_deny
    approver: str | None = None
    decision_envelope: dict[str, Any] | None = None

    @property
    def resolved(self) -> bool:
        return self.decision is not None

    @property
    def allowed(self) -> bool:
        return self.decision == "approve"


class HumanLoop:
    """Approval queue; the operator key signs every decision receipt."""

    def __init__(self, *, operator_keypair: Keypair | None = None,
                 operator_name: str = "operator", receipt_log: ReceiptLog | None = None,
                 default_timeout_seconds: float = 900.0):
        self.keypair = operator_keypair or Keypair.generate()
        self.did = did_for_keypair(self.keypair)
        self.operator_name = operator_name
        self.receipts = receipt_log or ReceiptLog()
        self.default_timeout = default_timeout_seconds
        self._pending: dict[str, PendingApproval] = {}
        self._lock = threading.Lock()

    def submit(self, recommendation: Recommendation, evidence_summary: dict[str, Any],
               *, timeout_seconds: float | None = None) -> PendingApproval:
        item = PendingApproval(
            request_id=f"hitl-{uuid.uuid4().hex[:16]}",
            event_id=recommendation.event_id,
            recommendation=recommendation,
            evidence_summary=evidence_summary,
            timeout_seconds=timeout_seconds if timeout_seconds is not None else self.default_timeout,
        )
        with self._lock:
            self._pending[item.request_id] = item
        return item

    def pending(self) -> list[PendingApproval]:
        self.expire()
        with self._lock:
            return [i for i in self._pending.values() if not i.resolved]

    def get(self, request_id: str) -> PendingApproval | None:
        self.expire()
        return self._pending.get(request_id)

    def decide(self, request_id: str, decision: str, *, approver: str | None = None,
               recipient_did: str | None = None) -> PendingApproval:
        if decision not in {"approve", "deny"}:
            raise ValueError("decision must be approve or deny")
        with self._lock:
            item = self._pending.get(request_id)
            if item is None:
                raise KeyError(f"unknown request_id {request_id!r}")
            if item.resolved:
                raise ValueError(f"request {request_id} already resolved: {item.decision}")
            item.decision = decision
            item.approver = approver or self.operator_name
            item.decision_envelope = sign_a2a_envelope(
                keypair=self.keypair,
                recipient_did=recipient_did or self.did,
                task_type=TASK_HITL_DECISION,
                payload={"request_id": item.request_id, "decision": decision,
                         "approver": item.approver, "event_id": item.event_id},
            )
            self.receipts.append({
                "schema": "shield.hybrid.human-decision-receipt.v1",
                "request_id": item.request_id, "event_id": item.event_id,
                "decision": decision, "approver": item.approver,
                "operator_did": self.did,
                "envelope_hash": sha256_hex(canonical_json(item.decision_envelope)),
            })
            return item

    def expire(self, *, now: float | None = None) -> list[PendingApproval]:
        """Fail-safe: unresolved consequential items time out to deny."""
        now = now if now is not None else time.time()
        expired = []
        with self._lock:
            for item in self._pending.values():
                if not item.resolved and now - item.created_at >= item.timeout_seconds:
                    item.decision = "timeout_deny"
                    item.approver = "system:timeout"
                    self.receipts.append({
                        "schema": "shield.hybrid.human-decision-receipt.v1",
                        "request_id": item.request_id, "event_id": item.event_id,
                        "decision": "timeout_deny", "approver": item.approver,
                        "operator_did": self.did,
                    })
                    expired.append(item)
        return expired
