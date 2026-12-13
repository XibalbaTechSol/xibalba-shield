"""Shared types for the Shield hybrid (shield.local / shield.cloud) agents.

Authority model (non-negotiable): the signed policy-pack gate is the only
enforcement authority. The local classifier and the cloud harness are
advisory — they may recommend allow/deny/escalate, never override a pack
deny, and consequential actions require a human decision.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any

from ..agent_core.jev_taxonomy import ACTION_OF_LABEL, LABELS as JEV_LABELS


class HybridLabel(str, Enum):
    BENIGN = "BENIGN"
    MALICIOUS_COMMAND = "MALICIOUS_COMMAND"
    MALICIOUS_AGENT_ACTION = "MALICIOUS_AGENT_ACTION"
    COMPROMISED_FILE = "COMPROMISED_FILE"
    SENSITIVE_WRITE = "SENSITIVE_WRITE"
    SENSITIVE_NETWORK = "SENSITIVE_NETWORK"
    IDENTITY_EXFILTRATION = "IDENTITY_EXFILTRATION"
    DANGEROUS_MUTATION = "DANGEROUS_MUTATION"
    UNKNOWN = "UNKNOWN"


# Map hybrid labels onto Shield Decision.action vocabulary. Jev taxonomy
# labels keep their canonical mapping; hybrid-only labels are fail-closed.
LABEL_ACTION: dict[str, str] = {
    **ACTION_OF_LABEL,
    HybridLabel.BENIGN.value: "allow",
    HybridLabel.MALICIOUS_COMMAND.value: "contain",
    HybridLabel.MALICIOUS_AGENT_ACTION.value: "contain",
    HybridLabel.COMPROMISED_FILE.value: "contain",
    HybridLabel.UNKNOWN.value: "escalate",
}
assert set(JEV_LABELS) <= set(LABEL_ACTION)


class Escalation(str, Enum):
    ALLOW_LOCAL = "allow_local"          # benign, confident: no cloud call
    ESCALATE_CLOUD = "escalate_cloud"    # uncertain / sensitive: verify
    BLOCK_HUMAN = "block_human"          # malicious, confident: block + human


@dataclass(frozen=True)
class Observation:
    """One thing shield.local is asked to judge."""

    kind: str  # "command" | "agent_action" | "file"
    text: str = ""                       # command line / tool call summary
    path: str = ""                       # file path (file kind)
    file_sha256: str = ""
    file_magic: str = ""                 # e.g. "MZ", "ELF", "script"
    entropy: float | None = None         # 0..8 bits/byte if known
    process: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    event_id: str = field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:16]}")
    observed_at: float = field(default_factory=time.time)

    def subject_text(self) -> str:
        return " ".join(p for p in (self.process, self.text, self.path) if p)


@dataclass(frozen=True)
class Classification:
    label: HybridLabel
    confidence: float                    # calibrated 0..1
    rationale: str
    signals: tuple[str, ...] = ()
    model_id: str = "shield.local.heuristic.v1"
    latency_ms: float = 0.0

    @property
    def shield_action(self) -> str:
        return LABEL_ACTION[self.label.value]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["label"] = self.label.value
        d["shield_action"] = self.shield_action
        return d


@dataclass(frozen=True)
class Recommendation:
    """shield.cloud's signed advisory verdict."""

    event_id: str
    verdict: str                         # allow | deny | escalate_to_human
    confidence: float
    rationale: str
    agreed_with_local: bool
    model_id: str = "shield.cloud.deterministic-verifier.v1"

    def adjudication_verdict(self) -> str:
        return {"allow": "release", "deny": "confirm"}.get(self.verdict, "uncertain")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: Any) -> bytes:
    from ..canonical import canonical_bytes
    return canonical_bytes(value)


def ais_feedback_signal(classification: Classification, recommendation: Recommendation | None,
                        human_decision: str | None) -> dict[str, Any]:
    """AIS feedback hook payload (advisory; Oracle remains AIS authority)."""
    agree = None if recommendation is None else recommendation.agreed_with_local
    return {
        "schema": "shield.hybrid.ais-feedback.v1",
        "label": classification.label.value,
        "local_confidence": classification.confidence,
        "cloud_agreed": agree,
        "human_decision": human_decision,
        "signal": (
            "positive" if human_decision == "approve" and classification.shield_action == "allow"
            else "negative" if human_decision == "deny" and classification.shield_action == "allow"
            else "neutral"
        ),
    }
