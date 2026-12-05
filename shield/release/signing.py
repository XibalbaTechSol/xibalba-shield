"""Package/artifact signing -- closes the "signed package/update" half of
docs/PRODUCTION_READINESS_PLAN.md §7 item 5 / Gate 5 ("Pass when signed installation,
upgrade, rollback, service confinement, key handling, observability, and recovery are
exercised from a clean host").

Deliberately a SEPARATE key/trust domain from `shield/config/signing.py`'s policy-bundle
signing -- a policy-signing key compromise and a package-signing key compromise have very
different blast radii (a malicious policy vs. a malicious binary running as the service
account), so they must never share a key file or a trust list. Reuses the same Ed25519-
via-`integrity_sdk.did.Keypair` primitive and PEM/0600 key-handling convention as
`config/signing.py` / `cli.py`'s `_sign_policy` -- this ecosystem's stated rule is that
Ed25519-via-`cryptography` is the only signing backend anywhere, never a third scheme
invented for a third purpose.

`docs/PRODUCTION_READINESS_PLAN.md` §8 lists "production signing infrastructure... and
release approvals" as an external gate (real HSM/PKI, real key custody) -- this module is
the *mechanism* (sign/verify code using a locally-generatable keypair), not that
infrastructure. `scripts/pilot_gate_report.py`'s `_installer_gate` remains a self-
attestation stub until an operator wires a real `--installer-attestation` produced from
this module's own `sha256_of`/`verify_artifact`, not a hand-typed keyword file.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from integrity_sdk.crypto.suites import decode_multibase_pubkey
from integrity_sdk.did import Keypair, verify_signature
from ..canonical import canonical_bytes

RELEASE_ATTESTATION_SCHEMA = "xibalba.shield.release-attestation.v2"


def sha256_of(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _canonical_attestation_json(fields: dict[str, Any]) -> bytes:
    """Return the SDK JCS bytes signed for a release attestation."""
    return canonical_bytes(fields)


def sign_artifact(path: Path, keypair: Keypair) -> dict[str, Any]:
    """Build a signed attestation for the real file at `path`.

    The signature covers the version and canonicalization metadata plus artifact,
    digest, and timestamp; it excludes only the signature and signer key fields.
    For non-Ed25519 suites, encodes `signer_public_key` as a self-describing
    multibase (`z...`) key and binds `signature_suite` into the signed fields.
    """
    fields: dict[str, Any] = {
        "schema": RELEASE_ATTESTATION_SCHEMA,
        "canonicalization": "xibalba.canonical-json.v2",
        "artifact": path.name,
        "sha256": sha256_of(path),
        "signed_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if keypair.suite_id != "ed25519":
        fields["signature_suite"] = keypair.suite_id
        signer_public_key = keypair.public_key_multibase()
    else:
        signer_public_key = base64.b64encode(keypair.public_bytes()).decode("ascii")
    signature = keypair.sign(_canonical_attestation_json(fields))
    return {
        **fields,
        "signature": base64.b64encode(signature).decode("ascii"),
        "signer_public_key": signer_public_key,
    }


@dataclass(frozen=True)
class VerificationResult:
    """Never raised as an exception path -- callers (install_release) decide what to do
    with a failed verification; a value, not a raise, same convention as
    `config.signing.SignatureResult`."""

    verified: bool
    signer_public_key: str | None
    reason: str | None = None


def verify_artifact(
    path: Path, attestation: dict[str, Any], trusted_keys: list[str] | None = None
) -> VerificationResult:
    """Three checks, in order: (1) the real file on disk actually hashes to what the
    attestation claims -- catches a swapped/corrupted/wrong-version artifact before any
    cryptography runs; (2) the signature verifies against the attestation's own claimed
    signer key; (3) that signer is in `trusted_keys`, when a trust list is given (empty/
    None means signer-trust is not enforced, matching `config/signing.py`'s convention --
    hash+signature validity is still always checked)."""
    actual_sha256 = sha256_of(path)
    claimed_sha256 = attestation.get("sha256")
    if actual_sha256 != claimed_sha256:
        return VerificationResult(
            False, None,
            f"sha256 mismatch: artifact on disk is {actual_sha256}, attestation claims {claimed_sha256}",
        )

    signature_b64 = attestation.get("signature")
    signer_key_raw = attestation.get("signer_public_key")
    if (
        not signature_b64
        or not isinstance(signer_key_raw, str)
        or not signer_key_raw
        or attestation.get("schema") != RELEASE_ATTESTATION_SCHEMA
        or attestation.get("canonicalization") != "xibalba.canonical-json.v2"
    ):
        return VerificationResult(False, None, "malformed attestation: missing signature/signer_public_key")

    signed_fields = {k: v for k, v in attestation.items() if k not in ("signature", "signer_public_key")}
    try:
        signature = base64.b64decode(signature_b64, validate=True)
    except (ValueError, TypeError) as exc:
        return VerificationResult(False, None, f"malformed base64: {exc}")

    payload = _canonical_attestation_json(signed_fields)
    declared_suite = attestation.get("signature_suite")
    is_multibase = (
        signer_key_raw.startswith("z")
        and "=" not in signer_key_raw
        and "+" not in signer_key_raw
        and "/" not in signer_key_raw
    )
    if is_multibase:
        try:
            suite, pubkey_bytes = decode_multibase_pubkey(signer_key_raw)
        except (ValueError, TypeError) as exc:
            return VerificationResult(False, None, f"malformed multibase signer_public_key: {exc}")
        if declared_suite is not None and declared_suite != suite.suite_id:
            return VerificationResult(
                False,
                signer_key_raw,
                f"signature_suite mismatch: declared {declared_suite!r} vs key suite {suite.suite_id!r}",
            )
        verified_sig = suite.verify(pubkey_bytes, payload, signature)
    else:
        try:
            signer_key = base64.b64decode(signer_key_raw, validate=True)
        except (ValueError, TypeError) as exc:
            return VerificationResult(False, None, f"malformed base64: {exc}")
        if declared_suite is not None and declared_suite != "ed25519":
            return VerificationResult(
                False,
                signer_key_raw,
                f"raw base64 signer_public_key only supports ed25519, not {declared_suite!r}",
            )
        verified_sig = verify_signature(signer_key, payload, signature, suite="ed25519")

    if not verified_sig:
        return VerificationResult(False, signer_key_raw, "signature does not verify against signer_public_key")

    if trusted_keys and signer_key_raw not in trusted_keys:
        return VerificationResult(False, signer_key_raw, f"signer {signer_key_raw} is not in trusted keys")

    return VerificationResult(True, signer_key_raw, None)
