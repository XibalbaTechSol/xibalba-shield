"""Antibody signing and verification.

Ed25519 only in v1, using the ecosystem's `integrity_sdk.did` primitives -- no new
cryptographic scheme is invented here (see `shield/config/signing.py` for the same rule
applied to policy bundles). The signature covers the canonical antibody body with the
`signature` field removed.
"""

from __future__ import annotations

import base64
from dataclasses import replace

from integrity_sdk.did import Keypair, verify_signature

from ..canonical import canonical_bytes
from ..schemas.antibody import Antibody

ANTIBODY_SIGNATURE_SUITE = "ed25519"


def antibody_signing_bytes(antibody: Antibody) -> bytes:
    body = antibody.to_dict()
    body.pop("signature", None)
    return canonical_bytes(body)


def sign_antibody(antibody: Antibody, keypair: Keypair) -> Antibody:
    """Return a copy of ``antibody`` with a base64 Ed25519 signature."""
    if keypair.suite_id != ANTIBODY_SIGNATURE_SUITE:
        raise ValueError(f"v1 antibody signing requires {ANTIBODY_SIGNATURE_SUITE!r}, got {keypair.suite_id!r}")
    signature = keypair.sign(antibody_signing_bytes(antibody))
    return replace(antibody, signature=base64.b64encode(signature).decode("ascii"))


def verify_antibody_signature(antibody: Antibody, public_key_b64: str) -> bool:
    """Verify a base64 Ed25519 signature. Returns False on any malformed input."""
    if not antibody.signature:
        return False
    try:
        signature = base64.b64decode(antibody.signature, validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
    except (TypeError, ValueError):
        return False
    try:
        return verify_signature(public_key, antibody_signing_bytes(antibody), signature, suite=ANTIBODY_SIGNATURE_SUITE)
    except Exception:  # noqa: BLE001 - malformed keys must verify False, never raise
        return False


__all__ = ["ANTIBODY_SIGNATURE_SUITE", "antibody_signing_bytes", "sign_antibody", "verify_antibody_signature"]
