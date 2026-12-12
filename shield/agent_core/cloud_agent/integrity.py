"""Behavioral Commitment Chain (BCC) intent binding for cloud adjudications.

The rule this module enforces: **no commitment, no verdict.** A Tier-3 adjudication is an
external, consequential statement about another agent's behaviour — it can mark an action benign
and let a contained process resume — so it is signed as a declared intent and submitted to the
pre-execution gate *before* the verdict leaves the agent.

`commit()` is total: it never raises. Every failure (missing configuration, nonce store error,
signing error, unreachable middleware, a non-boolean or absent ``authorized`` field, a local
signature that does not verify) returns ``CommitmentResult(authorized=False, ...)`` so the caller
fails closed to ``uncertain``. An exception escaping this module would force the caller to invent
an outcome, which is precisely how evidence gaps get papered over.

Scope discipline: the payload carries digests and identifiers only. The reason text is hashed, not
transmitted; the evidence dict is hashed, not transmitted. Nothing here inspects or forwards
attacker-controlled values.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping

from integrity_sdk import bcc
from integrity_sdk.did import Keypair

logger = logging.getLogger(__name__)

MAX_REASON_CHARS = 512

SubmitFn = Callable[[dict[str, Any], str], Mapping[str, Any]]


def digest_of(value: Any) -> str:
    """0x-prefixed sha256 over canonical JSON, so a third party can re-derive it."""

    try:
        payload = bcc.canonical_json_bytes(value)
    except Exception:  # non-JSON-serialisable evidence must not crash the gate
        payload = json.dumps(repr(value), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "0x" + hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class AdjudicationIntent:
    """What the agent declares it is about to do, before it does it."""

    event_id: str
    device_id: str
    verdict: str
    reason: str
    evidence: Mapping[str, Any]
    policy_version: str = ""
    trace_id: str = ""
    span_id: str = ""

    def payload(self) -> dict[str, Any]:
        return {
            "event_id": self.event_id,
            "device_id": self.device_id,
            "verdict": self.verdict,
            "reason_sha256": digest_of({"reason": self.reason[:MAX_REASON_CHARS]}),
            "evidence_sha256": digest_of(dict(self.evidence)),
            "policy_version": self.policy_version,
        }

    def rationale(self) -> str:
        """Public-safe, bounded description for the signed commitment. No private reasoning."""

        return (
            f"Tier-3 adjudication for event {self.event_id} on device {self.device_id}: "
            f"verdict={self.verdict}, policy_version={self.policy_version or 'unspecified'}"
        )[:MAX_REASON_CHARS]


@dataclass(frozen=True)
class CommitmentResult:
    authorized: bool
    reason: str
    commitment: dict[str, Any] | None = None
    response: Mapping[str, Any] | None = field(default=None)


def load_keypair(path: str | Path) -> Keypair:
    """Load the agent's Ed25519 key and refuse a world-readable key file."""

    key_path = Path(path)
    mode = key_path.stat().st_mode & 0o777
    if mode & 0o077:
        raise PermissionError(f"DID key {key_path} is group/world accessible ({oct(mode)}); chmod 600 it")
    return Keypair.from_pem(key_path.read_bytes())


class BccIntentGate:
    """Signs an adjudication intent and submits it to bcc_middleware's pre-execution gate."""

    def __init__(
        self,
        *,
        keypair: Keypair,
        chain_id: int,
        verifying_contract: str,
        middleware_url: str,
        nonce_path: str | Path,
        agent_id: str | None = None,
        intent_type: str = "shield.adjudication.emit",
        submit: SubmitFn | None = None,
    ) -> None:
        self._keypair = keypair
        self._chain_id = int(chain_id)
        self._verifying_contract = verifying_contract
        self._middleware_url = middleware_url.rstrip("/")
        self._nonce_store = bcc.NonceStore(Path(nonce_path))
        self._agent_id = agent_id or f"did:integrity:{keypair.did_fingerprint()}"
        self._intent_type = intent_type
        self._submit = submit or bcc.submit_commitment

    @property
    def agent_id(self) -> str:
        return self._agent_id

    def commit(self, intent: AdjudicationIntent) -> CommitmentResult:
        """Return an authorization decision. Never raises; every failure path denies."""

        if not self._middleware_url:
            return CommitmentResult(False, "BCC middleware URL is not configured")
        if not self._verifying_contract or self._chain_id <= 0:
            return CommitmentResult(False, "BCC chain binding (chain_id/verifying_contract) is not configured")
        if not intent.event_id:
            return CommitmentResult(False, "event_id is required to bind an adjudication intent")

        try:
            nonce = self._nonce_store.next()
        except Exception as exc:
            return CommitmentResult(False, f"nonce allocation failed: {type(exc).__name__}")

        try:
            commitment = bcc.build_bcc_commitment(
                agent_id=self._agent_id,
                intent_type=self._intent_type,
                intent_payload=intent.payload(),
                nonce=nonce,
                keypair=self._keypair,
                chain_id=self._chain_id,
                verifying_contract=self._verifying_contract,
                trace_id=intent.trace_id or None,
                span_id=intent.span_id or None,
                intent_rationale=intent.rationale(),
            )
        except Exception as exc:
            return CommitmentResult(False, f"signing failed: {type(exc).__name__}")

        # Local self-check before anything leaves the process: a commitment this process cannot
        # verify is not something a remote gate should be asked to trust.
        try:
            if not bcc.verify_bcc_commitment(commitment, self._keypair.public_bytes()):
                return CommitmentResult(False, "local signature verification failed", commitment)
        except Exception as exc:
            return CommitmentResult(False, f"local verification raised: {type(exc).__name__}", commitment)

        try:
            response = self._submit(commitment, self._middleware_url)
        except Exception as exc:
            return CommitmentResult(False, f"middleware unreachable: {type(exc).__name__}", commitment)

        if not isinstance(response, Mapping):
            return CommitmentResult(False, "middleware returned a non-object response", commitment, None)

        authorized = response.get("authorized")
        if authorized is not True:
            reason = str(response.get("reason") or "gate did not authorize")
            return CommitmentResult(False, reason[:MAX_REASON_CHARS], commitment, response)

        return CommitmentResult(True, "authorized", commitment, response)


def keypair_permissions_ok(path: str | Path) -> bool:
    """True when the key file is not group/world readable. Used by the doctor preflight."""

    try:
        return not (os.stat(path).st_mode & 0o077)
    except OSError:
        return False
