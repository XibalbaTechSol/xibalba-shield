"""Immunity-bundle identities, signing and verification.

Phase 2 covers the cryptographic envelope and deterministic IDs. Phase 3 adds the
endpoint-side cache, matcher and hot-reload consumption.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import tempfile
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from integrity_sdk.did import Keypair, verify_signature

from ..canonical import canonical_bytes
from ..schemas.antibody import AntibodySchemaError, BehaviorDescriptor, BundleRule, ImmunityBundle, SignatureBlock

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


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must carry a timezone")
    return parsed.astimezone(timezone.utc)


@dataclass(frozen=True)
class BundleVerification:
    verified: bool
    reason: str | None = None
    bundle: ImmunityBundle | None = None


def verify_bundle(
    bundle: ImmunityBundle,
    *,
    trusted_keys: Mapping[str, str],
    now: datetime | None = None,
) -> BundleVerification:
    """Verify signature and expiry. Fail-closed; never raises on untrusted input."""
    if not verify_bundle_signature(bundle, trusted_keys):
        return BundleVerification(False, "bundle signature does not verify against a trusted key")
    try:
        expires = _parse_timestamp(bundle.expires_at)
    except (TypeError, ValueError):
        return BundleVerification(False, "bundle has a malformed expires_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    if expires <= current:
        return BundleVerification(False, f"bundle expired at {bundle.expires_at}")
    return BundleVerification(True, None, bundle)


def verify_bundle_document(
    raw: Any,
    *,
    trusted_keys: Mapping[str, str],
    now: datetime | None = None,
) -> BundleVerification:
    try:
        bundle = ImmunityBundle.from_dict(raw)
    except (AntibodySchemaError, TypeError, ValueError) as exc:
        return BundleVerification(False, f"malformed bundle ({type(exc).__name__})")
    return verify_bundle(bundle, trusted_keys=trusted_keys, now=now)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    handle_fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(handle_fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)


class BundleCache:
    """Tenant-scoped, file-backed immunity-bundle cache with atomic swap and rollback.

    Layout::

        <root>/<tenant_id>/current.json
        <root>/<tenant_id>/previous.json

    ``install`` is fail-closed: an unsigned, expired, malformed or stale (version not
    greater than the active one) bundle never replaces the active bundle. Files are
    0600 in a 0700 directory, and every swap is ``os.replace`` so a crash leaves either
    the old or the new document, never a torn one.
    """

    def __init__(self, root: Path | str, *, tenant_id: str):
        tenant = str(tenant_id or "")
        if not tenant or "/" in tenant or "\\" in tenant or tenant in (".", ".."):
            raise ValueError("tenant_id must be a single safe path segment")
        self.root = Path(root)
        self.tenant_id = tenant
        self.directory = self.root / tenant
        self.current_path = self.directory / "current.json"
        self.previous_path = self.directory / "previous.json"

    def _read(self, path: Path) -> ImmunityBundle | None:
        if not path.is_file():
            return None
        try:
            return ImmunityBundle.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, AntibodySchemaError, TypeError, ValueError):
            return None

    def current(self) -> ImmunityBundle | None:
        return self._read(self.current_path)

    def previous(self) -> ImmunityBundle | None:
        return self._read(self.previous_path)

    def install(
        self,
        bundle: ImmunityBundle | Mapping[str, Any],
        *,
        trusted_keys: Mapping[str, str],
        now: datetime | None = None,
    ) -> BundleVerification:
        try:
            candidate = bundle if isinstance(bundle, ImmunityBundle) else ImmunityBundle.from_dict(bundle)
        except (AntibodySchemaError, TypeError, ValueError) as exc:
            return BundleVerification(False, f"malformed bundle ({type(exc).__name__})")
        verification = verify_bundle(candidate, trusted_keys=trusted_keys, now=now)
        if not verification.verified:
            return verification
        active = self.current()
        if active is not None and candidate.version <= active.version:
            return BundleVerification(
                False, f"stale bundle version {candidate.version} <= active {active.version}"
            )
        if active is not None:
            _atomic_write(self.previous_path, canonical_bytes(active.to_dict()))
        _atomic_write(self.current_path, canonical_bytes(candidate.to_dict()))
        return verification

    def rollback(self) -> ImmunityBundle | None:
        """Swap current and previous. Returns the newly active bundle, or None."""
        active = self.current()
        stale = self.previous()
        if stale is None:
            return None
        _atomic_write(self.current_path, canonical_bytes(stale.to_dict()))
        if active is not None:
            _atomic_write(self.previous_path, canonical_bytes(active.to_dict()))
        return stale


SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def rule_matches(rule: BundleRule, descriptor: BehaviorDescriptor) -> bool:
    match = rule.match
    if "behavior_class" in match and match["behavior_class"] != descriptor.behavior_class:
        return False
    if "capabilities_all" in match and not set(match["capabilities_all"]) <= set(descriptor.capabilities):
        return False
    if "target_classes_all" in match and not set(match["target_classes_all"]) <= set(descriptor.target_classes):
        return False
    if "agent_kind" in match and match["agent_kind"] != descriptor.agent.kind:
        return False
    if "tool_class" in match and match["tool_class"] != descriptor.agent.tool_class:
        return False
    if "taint_source" in match and match["taint_source"] != descriptor.taint.source:
        return False
    if "taint_sink" in match and match["taint_sink"] != descriptor.taint.sink:
        return False
    if "dest_class" in match and match["dest_class"] != descriptor.flow.dest_class:
        return False
    return True


def match_descriptor(descriptor: BehaviorDescriptor, bundle: ImmunityBundle) -> BundleRule | None:
    """Return the highest-severity matching rule, or None. Rules can never allow."""
    matched = [rule for rule in bundle.rules if rule_matches(rule, descriptor)]
    if not matched:
        return None
    return max(matched, key=lambda rule: (SEVERITY_RANK.get(rule.severity, 0), rule.confidence))


__all__ = [
    "BUNDLE_SIGNATURE_SUITE",
    "BundleCache",
    "BundleVerification",
    "SEVERITY_RANK",
    "bundle_id_for",
    "bundle_signing_bytes",
    "match_descriptor",
    "rule_id_for",
    "rule_matches",
    "sign_bundle",
    "verify_bundle",
    "verify_bundle_document",
    "verify_bundle_signature",
]
