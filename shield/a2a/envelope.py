"""Cryptographically signed integrity.a2a/v1 envelope signing and verification.

Failure posture:
    Fail-closed. ``verify_a2a_envelope`` never raises on untrusted input and
    returns ``A2AVerificationResult(verified=False, reason=...)`` on any
    schema, canonicalization, suite-mismatch, DID-spoofing, TTL/skew,
    signature, payload, or nonce-replay failure.

Cryptographic agility:
    Uses ``integrity_sdk.did.Keypair`` and ``integrity_sdk.crypto.suites``
    with self-describing multibase public keys (``z...``). Defaults to
    ``ed25519`` for universal thin-client compatibility and seamlessly
    supports ``hybrid-ed25519-ml-dsa-65`` (and all registered FIPS 204
    ML-DSA suites) with zero algorithm-downgrade surface.
"""

from __future__ import annotations

import base64
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Collection, Mapping

from integrity_sdk.crypto.suites import decode_multibase_pubkey
from integrity_sdk.did import Keypair, fingerprint_for_pubkey

from ..canonical import canonical_bytes
from .replay import NonceReplayStore
from .schemas import validate_task_payload

A2A_PROTOCOL = "integrity.a2a/v1"
A2A_VERSION = "1.0"
A2A_CANONICALIZATION = "xibalba.canonical-json.v2"
DEFAULT_A2A_TTL_SECONDS = 300
MAX_A2A_TTL_SECONDS = 3600
MAX_CLOCK_SKEW_SECONDS = 60


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        return None
    return dt.astimezone(timezone.utc)


def _unsigned_body(envelope: Mapping[str, Any]) -> dict[str, Any]:
    """Return the canonical signable projection of an A2A envelope."""
    return {
        "protocol": envelope.get("protocol"),
        "version": envelope.get("version"),
        "canonicalization": envelope.get("canonicalization"),
        "message_id": envelope.get("message_id"),
        "sender_did": envelope.get("sender_did"),
        "recipient_did": envelope.get("recipient_did"),
        "task_type": envelope.get("task_type"),
        "nonce": envelope.get("nonce"),
        "issued_at": envelope.get("issued_at"),
        "expires_at": envelope.get("expires_at"),
        "signer_public_key": envelope.get("signer_public_key"),
        "crypto_suite": envelope.get("crypto_suite"),
        "payload": envelope.get("payload"),
    }


def did_for_keypair(keypair: Keypair) -> str:
    """Return the canonical ``did:integrity:<fingerprint>`` for a keypair."""
    return f"did:integrity:{keypair.did_fingerprint()}"


@dataclass(frozen=True)
class A2AVerificationResult:
    verified: bool
    reason: str | None = None
    sender_did: str | None = None
    recipient_did: str | None = None
    signer_public_key: str | None = None
    crypto_suite: str | None = None
    message_id: str | None = None
    task_type: str | None = None


def sign_a2a_envelope(
    *,
    keypair: Keypair,
    recipient_did: str,
    task_type: str,
    payload: dict[str, Any],
    sender_did: str | None = None,
    ttl_seconds: int = DEFAULT_A2A_TTL_SECONDS,
    message_id: str | None = None,
    nonce: str | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Build and cryptographically sign an ``integrity.a2a/v1`` envelope."""
    if not isinstance(recipient_did, str) or not recipient_did.strip():
        raise ValueError("recipient_did must be a non-empty string")
    if ttl_seconds <= 0 or ttl_seconds > MAX_A2A_TTL_SECONDS:
        raise ValueError(f"ttl_seconds must be in (0, {MAX_A2A_TTL_SECONDS}]")
    payload_err = validate_task_payload(task_type, payload)
    if payload_err is not None:
        raise ValueError(f"invalid A2A task payload: {payload_err}")

    derived_sender = did_for_keypair(keypair)
    effective_sender = sender_did.strip() if isinstance(sender_did, str) and sender_did.strip() else derived_sender
    if effective_sender != derived_sender:
        raise ValueError(
            f"sender_did {effective_sender!r} does not match keypair DID {derived_sender!r}"
        )

    issued = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    expires = issued + timedelta(seconds=int(ttl_seconds))

    envelope: dict[str, Any] = {
        "protocol": A2A_PROTOCOL,
        "version": A2A_VERSION,
        "canonicalization": A2A_CANONICALIZATION,
        "message_id": message_id or f"urn:uuid:{uuid.uuid4()}",
        "sender_did": effective_sender,
        "recipient_did": recipient_did.strip(),
        "task_type": task_type,
        "nonce": nonce or secrets.token_urlsafe(24),
        "issued_at": _iso_utc(issued),
        "expires_at": _iso_utc(expires),
        "signer_public_key": keypair.public_key_multibase(),
        "crypto_suite": keypair.suite_id,
        "payload": payload,
    }
    sig_bytes = keypair.sign(canonical_bytes(_unsigned_body(envelope)))
    envelope["signature"] = base64.b64encode(sig_bytes).decode("ascii")
    return envelope


def verify_a2a_envelope(
    envelope: Any,
    *,
    expected_recipient_did: str | None = None,
    trusted_sender_keys: Mapping[str, str] | None = None,
    allowed_suites: Collection[str] | None = None,
    replay_store: NonceReplayStore | None = None,
    max_ttl_seconds: int = MAX_A2A_TTL_SECONDS,
    max_clock_skew_seconds: int = MAX_CLOCK_SKEW_SECONDS,
    now: datetime | None = None,
) -> A2AVerificationResult:
    """Verify an ``integrity.a2a/v1`` envelope fail-closed."""
    if not isinstance(envelope, Mapping):
        return A2AVerificationResult(verified=False, reason="envelope must be a JSON object")

    if envelope.get("protocol") != A2A_PROTOCOL:
        return A2AVerificationResult(verified=False, reason=f"unsupported protocol: {envelope.get('protocol')!r}")
    if envelope.get("version") != A2A_VERSION:
        return A2AVerificationResult(verified=False, reason=f"unsupported version: {envelope.get('version')!r}")
    if envelope.get("canonicalization") != A2A_CANONICALIZATION:
        return A2AVerificationResult(
            verified=False,
            reason=f"unsupported canonicalization: {envelope.get('canonicalization')!r}",
        )

    message_id = envelope.get("message_id")
    sender_did = envelope.get("sender_did")
    recipient_did = envelope.get("recipient_did")
    task_type = envelope.get("task_type")
    nonce = envelope.get("nonce")
    signer_pubkey_mb = envelope.get("signer_public_key")
    declared_suite = envelope.get("crypto_suite")
    signature_b64 = envelope.get("signature")
    payload = envelope.get("payload")

    for field_name, val in (
        ("message_id", message_id),
        ("sender_did", sender_did),
        ("recipient_did", recipient_did),
        ("task_type", task_type),
        ("nonce", nonce),
        ("signer_public_key", signer_pubkey_mb),
        ("crypto_suite", declared_suite),
        ("signature", signature_b64),
    ):
        if not isinstance(val, str) or not val.strip():
            return A2AVerificationResult(verified=False, reason=f"missing or invalid {field_name}")

    if expected_recipient_did and recipient_did != expected_recipient_did:
        return A2AVerificationResult(
            verified=False,
            reason=f"recipient_did mismatch: expected {expected_recipient_did!r}, got {recipient_did!r}",
            sender_did=sender_did,
            recipient_did=recipient_did,
            message_id=message_id,
            task_type=task_type,
        )

    # Decode self-describing multibase public key; suite is derived exclusively from the key.
    try:
        suite, pubkey_bytes = decode_multibase_pubkey(signer_pubkey_mb)
    except (ValueError, TypeError) as exc:
        return A2AVerificationResult(
            verified=False,
            reason=f"malformed multibase signer_public_key: {exc}",
            sender_did=sender_did,
            recipient_did=recipient_did,
            message_id=message_id,
            task_type=task_type,
        )

    if declared_suite != suite.suite_id:
        return A2AVerificationResult(
            verified=False,
            reason=f"crypto_suite mismatch: declared {declared_suite!r} vs key suite {suite.suite_id!r}",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    if allowed_suites is not None and suite.suite_id not in allowed_suites:
        return A2AVerificationResult(
            verified=False,
            reason=f"crypto_suite {suite.suite_id!r} not permitted by policy",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    # Self-certifying DID binding prevents key B from spoofing sender_did of key A.
    expected_sender_did = f"did:integrity:{fingerprint_for_pubkey(pubkey_bytes, suite=suite.suite_id)}"
    if sender_did != expected_sender_did:
        return A2AVerificationResult(
            verified=False,
            reason="sender_did does not match signer_public_key fingerprint",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    if trusted_sender_keys is not None:
        pinned_key = trusted_sender_keys.get(sender_did)
        if pinned_key is None or pinned_key != signer_pubkey_mb:
            return A2AVerificationResult(
                verified=False,
                reason=f"sender {sender_did!r} is not in trusted_sender_keys",
                sender_did=sender_did,
                recipient_did=recipient_did,
                signer_public_key=signer_pubkey_mb,
                crypto_suite=suite.suite_id,
                message_id=message_id,
                task_type=task_type,
            )

    # Validate timestamps & TTL bounds.
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    issued_at = _parse_iso_utc(envelope.get("issued_at"))
    expires_at = _parse_iso_utc(envelope.get("expires_at"))
    if issued_at is None or expires_at is None:
        return A2AVerificationResult(
            verified=False,
            reason="malformed issued_at or expires_at timestamp",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )
    if issued_at > current + timedelta(seconds=max_clock_skew_seconds):
        return A2AVerificationResult(
            verified=False,
            reason="issued_at exceeds allowed future clock skew",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )
    if expires_at <= current:
        return A2AVerificationResult(
            verified=False,
            reason="envelope expired",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )
    if expires_at <= issued_at or (expires_at - issued_at).total_seconds() > max_ttl_seconds:
        return A2AVerificationResult(
            verified=False,
            reason=f"envelope TTL out of bounds (max {max_ttl_seconds}s)",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    # Validate task payload schema before cryptographic verification.
    payload_err = validate_task_payload(task_type, payload)
    if payload_err is not None:
        return A2AVerificationResult(
            verified=False,
            reason=f"invalid task payload: {payload_err}",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    try:
        signature_bytes = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError) as exc:
        return A2AVerificationResult(
            verified=False,
            reason=f"malformed base64 signature: {exc}",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    if not suite.verify(pubkey_bytes, canonical_bytes(_unsigned_body(envelope)), signature_bytes):
        return A2AVerificationResult(
            verified=False,
            reason="cryptographic signature verification failed",
            sender_did=sender_did,
            recipient_did=recipient_did,
            signer_public_key=signer_pubkey_mb,
            crypto_suite=suite.suite_id,
            message_id=message_id,
            task_type=task_type,
        )

    # Record nonce ONLY after cryptographic verification succeeds.
    if replay_store is not None:
        if not replay_store.check_and_record(sender_did, nonce, expires_at, now=current):
            return A2AVerificationResult(
                verified=False,
                reason="replayed nonce detected",
                sender_did=sender_did,
                recipient_did=recipient_did,
                signer_public_key=signer_pubkey_mb,
                crypto_suite=suite.suite_id,
                message_id=message_id,
                task_type=task_type,
            )

    return A2AVerificationResult(
        verified=True,
        reason=None,
        sender_did=sender_did,
        recipient_did=recipient_did,
        signer_public_key=signer_pubkey_mb,
        crypto_suite=suite.suite_id,
        message_id=message_id,
        task_type=task_type,
    )
