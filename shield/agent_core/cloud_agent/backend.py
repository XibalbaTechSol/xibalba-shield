"""Tool-using Tier-3 adjudication backend with Integrity Protocol binding by default.

Shape of one adjudication:

    escalation -> bounded evidence (allowlist, digest-only) -> reasoner proposal
              -> verdict vocabulary check -> evidence-ref citation check
              -> BCC intent commitment (fail-closed gate) -> typed EscalationResponse

Two invariants this module exists to hold:

* **Fail closed.** Any missing identifier, malformed proposal, exceeded budget or deadline, or
  gate refusal returns ``uncertain`` with the containment decision intact. There is no code path
  that returns ``release`` without an authorized commitment.
* **No silent gaps.** Every degraded path calls ``on_gap`` (when configured) with a short reason
  and the event id, so a Cortex/telemetry lane can record *why* an adjudication did not happen
  instead of the deployment showing a suspiciously clean history.

Tool use arrives in M2: ``reasoner`` is a protocol, and the ADK agent implements it with tools.
That separation is deliberate — the security boundary stays testable without a model or a network.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from shield.agent_core.cloud_agent.config import CloudAgentSettings
from shield.agent_core.cloud_agent.integrity import AdjudicationIntent, BccIntentGate
from shield.agent_core.tier3_backend import parse_verdict
from shield.agent_core.tier3_evidence import build_evidence
from shield.schemas.events import Decision, EscalationRequest, EscalationResponse, Tier3Verdict

logger = logging.getLogger(__name__)

MAX_REASON_CHARS = 512

# Verdict -> enforcement action. `uncertain` keeps containment exactly like `confirm`: the safe
# direction for an unresolved event is "the process stays stopped", never "let it run".
def _action_for(verdict: Tier3Verdict) -> Literal["allow", "contain"]:
    if verdict == "release":
        return "allow"
    return "contain"


def _severity_for(verdict: Tier3Verdict) -> Literal["low", "medium", "high"]:
    if verdict == "release":
        return "low"
    if verdict == "confirm":
        return "high"
    return "medium"



class ReasonerProtocol(Protocol):
    """Whatever produces a proposal: a deterministic stub today, the ADK agent in M2."""

    def propose(self, *, evidence: dict[str, Any], context: dict[str, Any]) -> Any:
        ...


@dataclass(frozen=True)
class Proposal:
    verdict: str
    reason: str
    evidence_refs: tuple[str, ...] = ()
    policy_version: str = ""
    trace_id: str = ""
    span_id: str = ""


EvidenceBuilder = Callable[..., dict[str, Any]]
GapSink = Callable[[str, dict[str, Any]], None]


def _as_proposal(raw: Any) -> Proposal:
    """Accept a ``Proposal`` or a plain mapping; anything else is a malformed proposal."""

    if isinstance(raw, Proposal):
        return raw
    if isinstance(raw, Mapping):
        refs = raw.get("evidence_refs") or ()
        if isinstance(refs, str):
            refs = (refs,)
        return Proposal(
            verdict=str(raw.get("verdict", "")),
            reason=str(raw.get("reason", "")),
            evidence_refs=tuple(str(r) for r in refs),
            policy_version=str(raw.get("policy_version", "")),
            trace_id=str(raw.get("trace_id", "")),
            span_id=str(raw.get("span_id", "")),
        )
    raise TypeError(f"unsupported proposal type: {type(raw).__name__}")


def _is_digest(value: str) -> bool:
    candidate = value[2:] if value.startswith("0x") else value
    return len(candidate) == 64 and all(c in "0123456789abcdef" for c in candidate)


def _path_present(evidence: Mapping[str, Any], path: str) -> bool:
    node: Any = evidence
    for part in path.split("."):
        if not isinstance(node, Mapping) or part not in node:
            return False
        node = node[part]
    return True


def cited_evidence_refs(evidence: Mapping[str, Any], refs: tuple[str, ...]) -> tuple[str, ...]:
    """Keep only refs a third party can resolve against the evidence that was actually built."""

    kept: list[str] = []
    for ref in refs:
        text = ref.strip()
        if not text:
            continue
        if _is_digest(text) or _path_present(evidence, text):
            kept.append(text)
    return tuple(kept)


class AgentTier3Backend:
    """``Tier3Backend`` implementation backed by a reasoner and a BCC intent gate."""

    def __init__(
        self,
        *,
        settings: CloudAgentSettings,
        reasoner: ReasonerProtocol,
        gate: BccIntentGate,
        evidence_builder: EvidenceBuilder = build_evidence,
        event_id_resolver: Callable[[EscalationRequest], str] | None = None,
        on_gap: GapSink | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if settings.max_field_len <= 0:
            raise ValueError("max_field_len must be positive")
        self._settings = settings
        self._reasoner = reasoner
        self._gate = gate
        self._evidence_builder = evidence_builder
        self._event_id = event_id_resolver or (lambda request: getattr(request, "a2a_event_id", "") or "")
        self._on_gap = on_gap
        self._clock = clock

    @property
    def settings(self) -> CloudAgentSettings:
        return self._settings

    def adjudicate(self, request: EscalationRequest) -> EscalationResponse:
        started = self._clock()
        event = getattr(request, "event", None)
        device_id = str(getattr(event, "device_id", "") or "")
        event_id = self._event_id(request)

        try:
            evidence = self._evidence_builder(request, max_field_len=self._settings.max_field_len)
        except Exception as exc:
            return self._uncertain(event_id, device_id, f"evidence build failed: {type(exc).__name__}")

        if not event_id:
            return self._uncertain(event_id, device_id, "no A2A event id available for intent binding")

        try:
            raw_proposal = self._reasoner.propose(evidence=evidence, context={"event_id": event_id, "device_id": device_id})
            proposal = _as_proposal(raw_proposal)
        except Exception as exc:
            return self._uncertain(event_id, device_id, f"reasoner failed: {type(exc).__name__}")

        verdict: Tier3Verdict = parse_verdict(proposal.verdict)
        reason = proposal.reason.strip()[:MAX_REASON_CHARS] or "no reason supplied"

        if verdict != "uncertain":
            refs = cited_evidence_refs(evidence, proposal.evidence_refs)
            if not refs:
                return self._uncertain(event_id, device_id, "verdict cited no verifiable evidence reference")

        if self._clock() - started > self._settings.deadline_s:
            return self._uncertain(event_id, device_id, "adjudication deadline exceeded")

        intent = AdjudicationIntent(
            event_id=event_id,
            device_id=device_id,
            verdict=verdict,
            reason=reason,
            evidence=evidence,
            policy_version=proposal.policy_version,
            trace_id=proposal.trace_id,
            span_id=proposal.span_id,
        )
        result = self._gate.commit(intent)
        if not result.authorized:
            return self._uncertain(event_id, device_id, f"commitment not authorized: {result.reason}")

        return EscalationResponse(
            decision=Decision(
                action=_VERDICT_ACTION[verdict],
                reason=reason,
                severity=_VERDICT_SEVERITY[verdict],
                tier="tier3",
            ),
            reason=reason,
            verdict=verdict,
        )

    def _uncertain(self, event_id: str, device_id: str, reason: str) -> EscalationResponse:
        bounded = reason[:MAX_REASON_CHARS]
        if self._on_gap is not None:
            try:
                self._on_gap(bounded, {"event_id": event_id, "device_id": device_id, "tier": "tier3"})
            except Exception:  # a broken gap sink must never change the verdict
                logger.warning("cloud_agent gap sink raised; gap retained in logs only", exc_info=True)
        logger.info("cloud_agent adjudication failed closed: %s", bounded)
        return EscalationResponse(
            decision=Decision(action="contain", reason=bounded, severity="medium", tier="tier3"),
            reason=bounded,
            verdict="uncertain",
        )
