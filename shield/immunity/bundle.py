"""Immunity-bundle identities, signing and verification.

Phase 2 covers the cryptographic envelope and deterministic IDs. Phase 3 adds the
endpoint-side cache, matcher and hot-reload consumption.
"""

from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from typing import Iterable, Mapping

from integrity_sdk.did import Keypair, verify_signature

from ..canonical import canonical_bytes
from ..schemas.antibody import ImmunityBundle, SignatureBlock

BUNDLE_SIGNATURE_SUITE = "ed25519"


def bundle_signing_bytes(bundle: ImmunityBundle) -> bytes:
    body = bundle.to_dict()
    body.pop("signature", None)
    return canonical_bytes(body)


def rule_id_for(descriptor_hash: str, action: str) -> str:
    """Deterministic rule id: the same antibody cluster always yields the same rule."""
    digest = hashlib.sha256(f"{descriptor_hash}:{action}".encode("utf-8")).hexdigest()
    return f"mesh-r-{digest[:16]}"


def bundle_id_for(*, tenant_id: str, version: int, rule_ids: Iterable[str]) -> str:
    material = f"{tenant_id}:{int(version)}:" + ",".join(sorted(rule_ids))
    return "bnd-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def sign_bundle(bundle: ImmunityBundle, keypair: Keypair, *, key_id: str) -> ImmunityBundle:
    if keypair.suite_id != BUNDLE_SIGNATURE_SUITE:
        raise ValueError(f"v1 bundle signing requires {BUNDLE_SIGNATURE_SUITE!r}, got {keypair.suite_id!r}")
    signature = keypair.sign(bundle_signing_bytes(bundle))
    return replace(
        bundle,
        signature=SignatureBlock(
            alg=BUNDLE_SIGNATURE_SUITE,
            key_id=key_id,
            sig=base64.b64encode(signature).decode("ascii"),
        ),
    )


def verify_bundle_signature(bundle: ImmunityBundle, trusted_keys: Mapping[str, str]) -> bool:
    """Verify against ``{key_id: base64_public_key}``. False on any malformed input."""
    block = bundle.signature
    if block is None or block.alg != BUNDLE_SIGNATURE_SUITE:
        return False
    public_key_b64 = trusted_keys.get(block.key_id)
    if not public_key_b64:
        return False
    try:
        signature = base64.b64decode(block.sig, validate=True)
        public_key = base64.b64decode(public_key_b64, validate=True)
    except (TypeError, ValueError):
        return False
    try:
        return verify_signature(public_key, bundle_signing_bytes(bundle), signature, suite=BUNDLE_SIGNATURE_SUITE)
    except Exception:  # noqa: BLE001 - malformed keys must verify False, never raise
        return False


__all__ = [
    "BUNDLE_SIGNATURE_SUITE",
    "bundle_id_for",
    "bundle_signing_bytes",
    "rule_id_for",
    "sign_bundle",
    "verify_bundle_signature",
]
