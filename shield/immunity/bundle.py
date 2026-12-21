"""Immunity-bundle identities, signing and verification.

Phase 2 covers the cryptographic envelope and deterministic IDs. Phase 3 adds the
endpoint-side cache, matcher and hot-reload consumption.
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from integrity_sdk.did import Keypair, verify_signature

from ..canonical import canonical_bytes
from ..schemas.antibody import AntibodySchemaError, BehaviorDescriptor, BundleRule, ImmunityBundle, SignatureBlock
from .fsutil import atomic_write
from .keyring import (
    TRUST_DOMAINS,
    TRUST_DOMAIN_GLOBAL,
    TRUST_DOMAIN_TENANT,
    KeyringError,
    MeshKeyring,
    key_id_domain,
    load_global_keyring_from_env,
)

BUNDLE_SIGNATURE_SUITE = "ed25519"

# The legacy flat ``{key_id: base64_public_key}`` mapping stays accepted; a
# :class:`~shield.immunity.keyring.MeshKeyring` adds state and validity windows.
TrustedKeys = Mapping[str, str] | MeshKeyring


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


def _resolve_public_key(
    trusted_keys: TrustedKeys,
    key_id: str,
    *,
    at: datetime,
    historical: bool = False,
) -> tuple[str | None, str | None]:
    """Return ``(public_key_b64, reason)``. Exactly one of the two is None.

    A keyring applies state and validity-window checks at ``at``; the legacy
    mapping trusts every key it lists, exactly as before. ``historical`` audits a
    past moment (window only) instead of present-tense trust.
    """
    if isinstance(trusted_keys, MeshKeyring):
        try:
            return trusted_keys.public_key_for(key_id, at=at, historical=historical), None
        except KeyringError as exc:
            return None, str(exc)
    public_key_b64 = trusted_keys.get(key_id)
    if not public_key_b64:
        return None, f"signing key {key_id!r} is not trusted"
    return public_key_b64, None


def _trust_domain_reason(
    trusted_keys: TrustedKeys, key_id: str, trust_domain: str
) -> str | None:
    """Why this key/keyring may not verify this domain, or None when it may.

    Three independent checks, all fail-closed:

    1. the requested domain is known;
    2. the bundle's key id belongs to that domain (the ``mesh-global-`` namespace);
    3. a keyring was loaded for that domain -- a tenant keyring never verifies a
       global bundle, even if it happens to list a global-looking key id.
    """
    if trust_domain not in TRUST_DOMAINS:
        return f"unknown trust domain {trust_domain!r}"
    key_domain = key_id_domain(key_id)
    if key_domain != trust_domain:
        return f"{key_domain} signing key {key_id!r} cannot verify a {trust_domain} bundle"
    if isinstance(trusted_keys, MeshKeyring) and trusted_keys.domain != trust_domain:
        return f"{trusted_keys.domain} keyring cannot verify a {trust_domain} bundle"
    return None


def _verify_with_public_key(bundle: ImmunityBundle, public_key_b64: str) -> bool:
    block = bundle.signature
    if block is None or block.alg != BUNDLE_SIGNATURE_SUITE:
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


def verify_bundle_signature(
    bundle: ImmunityBundle,
    trusted_keys: TrustedKeys,
    *,
    at: datetime | None = None,
    trust_domain: str = TRUST_DOMAIN_TENANT,
) -> bool:
    """Verify a bundle's signature. False on any malformed input.

    ``trusted_keys`` is either the legacy ``{key_id: base64_public_key}``
    mapping or a :class:`MeshKeyring`. For a keyring, ``at`` is the reference
    time for key state and validity windows (default: verification time) --
    :func:`verify_bundle` passes the bundle's ``created_at`` instead.
    ``trust_domain`` is the root the bundle must belong to (default: tenant).
    """
    block = bundle.signature
    if block is None or block.alg != BUNDLE_SIGNATURE_SUITE:
        return False
    if _trust_domain_reason(trusted_keys, block.key_id, trust_domain) is not None:
        return False
    public_key_b64, _reason = _resolve_public_key(
        trusted_keys, block.key_id, at=at or datetime.now(timezone.utc)
    )
    if public_key_b64 is None:
        return False
    return _verify_with_public_key(bundle, public_key_b64)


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
    trusted_keys: TrustedKeys,
    now: datetime | None = None,
    require_current_key: bool = False,
    trust_domain: str = TRUST_DOMAIN_TENANT,
) -> BundleVerification:
    """Verify signature and expiry. Fail-closed; never raises on untrusted input.

    Two modes, both keeping the signature check:

    - **Historical** (default, ``require_current_key=False``): a keyring is
      evaluated at the bundle's signed ``created_at``. A bundle signed while a key
      was valid stays verifiable after that key's window closes -- useful for
      auditing and for explaining an old bundle.
    - **Acceptance** (``require_current_key=True``): additionally require the key
      to be trusted at ``now``. This is what admits a bundle into the herd, and it
      closes the backdating hole where a holder of a retired/expired key mints a
      new bundle dated inside the old key's window.

    ``trust_domain`` is the root the bundle must belong to. A tenant bundle
    (``mesh-root-*``) is refused under ``global`` and a global bundle
    (``mesh-global-*``) is refused under ``tenant``, whatever keys are supplied.

    The legacy flat mapping carries no state or windows, so both modes treat it
    exactly as before.
    """
    block = bundle.signature
    if block is None or block.alg != BUNDLE_SIGNATURE_SUITE:
        return BundleVerification(False, "bundle is unsigned or uses an unsupported signature algorithm")
    domain_reason = _trust_domain_reason(trusted_keys, block.key_id, trust_domain)
    if domain_reason is not None:
        return BundleVerification(False, domain_reason)
    try:
        created = _parse_timestamp(bundle.created_at)
    except (TypeError, ValueError):
        return BundleVerification(False, "bundle has a malformed created_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    public_key_b64, reason = _resolve_public_key(trusted_keys, block.key_id, at=created, historical=True)
    if public_key_b64 is None:
        return BundleVerification(False, reason or "bundle signing key is not trusted")
    if require_current_key and isinstance(trusted_keys, MeshKeyring):
        try:
            trusted_keys.resolve(block.key_id, at=current)
        except KeyringError as exc:
            return BundleVerification(False, f"signing key is not trusted at verification time: {exc}")
    if not _verify_with_public_key(bundle, public_key_b64):
        return BundleVerification(False, "bundle signature does not verify against a trusted key")
    try:
        expires = _parse_timestamp(bundle.expires_at)
    except (TypeError, ValueError):
        return BundleVerification(False, "bundle has a malformed expires_at")
    if expires <= current:
        return BundleVerification(False, f"bundle expired at {bundle.expires_at}")
    return BundleVerification(True, None, bundle)


def verify_bundle_document(
    raw: Any,
    *,
    trusted_keys: TrustedKeys,
    now: datetime | None = None,
    require_current_key: bool = False,
    trust_domain: str = TRUST_DOMAIN_TENANT,
) -> BundleVerification:
    try:
        bundle = ImmunityBundle.from_dict(raw)
    except (AntibodySchemaError, TypeError, ValueError) as exc:
        return BundleVerification(False, f"malformed bundle ({type(exc).__name__})")
    return verify_bundle(
        bundle,
        trusted_keys=trusted_keys,
        now=now,
        require_current_key=require_current_key,
        trust_domain=trust_domain,
    )


def verify_global_bundle(
    bundle: ImmunityBundle,
    *,
    global_keyring: MeshKeyring | None = None,
    now: datetime | None = None,
    require_current_key: bool = True,
    environ: Mapping[str, str] | None = None,
) -> BundleVerification:
    """Verify a cross-tenant GLOBAL bundle against the dedicated global root.

    No fallback: ``global_keyring`` is used when given, else
    ``$SHIELD_MESH_GLOBAL_KEYRING``. If neither is configured the result is a
    refusal -- the tenant keyring is never consulted, and a malformed global
    keyring is a refusal too, not an empty trust set.

    ``require_current_key`` defaults to True (acceptance): a global rule reaches
    many tenants, so a retired or expired key must not mint one. Pass False to
    audit an old global bundle at its signed ``created_at``.
    """
    ring = global_keyring
    if ring is None:
        try:
            ring = load_global_keyring_from_env(environ=environ)
        except KeyringError as exc:
            return BundleVerification(False, f"global mesh keyring is unusable: {exc}")
    if ring is None:
        return BundleVerification(False, "no global mesh keyring is configured")
    return verify_bundle(
        bundle,
        trusted_keys=ring,
        now=now,
        require_current_key=require_current_key,
        trust_domain=TRUST_DOMAIN_GLOBAL,
    )


class BundleCache:
    """Tenant-scoped, file-backed immunity-bundle cache with atomic swap and rollback.

    Layout::

        <root>/<tenant_id>/current.json
        <root>/<tenant_id>/previous.json

    ``install`` is fail-closed: an unsigned, expired, malformed or stale (version not
    greater than the active one) bundle never replaces the active bundle. Every swap
    is an atomic ``os.replace`` so a crash leaves either the old or the new document,
    never a torn one. On POSIX the files are 0600 in a 0700 directory; on Windows,
    where modes do not exist, the inherited ACL applies and hardening is best-effort
    (see :mod:`shield.immunity.fsutil`).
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
        trusted_keys: TrustedKeys,
        now: datetime | None = None,
    ) -> BundleVerification:
        try:
            candidate = bundle if isinstance(bundle, ImmunityBundle) else ImmunityBundle.from_dict(bundle)
        except (AntibodySchemaError, TypeError, ValueError) as exc:
            return BundleVerification(False, f"malformed bundle ({type(exc).__name__})")
        # Admission, not audit: a backdated bundle from a retired/expired key
        # must not enter the herd even though its created_at was in-window.
        verification = verify_bundle(
            candidate, trusted_keys=trusted_keys, now=now, require_current_key=True
        )
        if not verification.verified:
            return verification
        active = self.current()
        if active is not None and candidate.version <= active.version:
            return BundleVerification(
                False, f"stale bundle version {candidate.version} <= active {active.version}"
            )
        if active is not None:
            atomic_write(self.previous_path, canonical_bytes(active.to_dict()))
        atomic_write(self.current_path, canonical_bytes(candidate.to_dict()))
        return verification

    def rollback(self) -> ImmunityBundle | None:
        """Swap current and previous. Returns the newly active bundle, or None."""
        active = self.current()
        stale = self.previous()
        if stale is None:
            return None
        atomic_write(self.current_path, canonical_bytes(stale.to_dict()))
        if active is not None:
            atomic_write(self.previous_path, canonical_bytes(active.to_dict()))
        return stale


SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Fields that describe behavior. Everything else in a descriptor (privacy salt, SLM
#: evidence, schema tag) is per-endpoint noise and must not fragment a herd cluster.
BEHAVIOR_FIELDS: tuple[str, ...] = (
    "behavior_class",
    "capabilities",
    "target_classes",
    "lineage_shape",
    "flow",
    "agent",
    "taint",
)

_ORDERED_BEHAVIOR_FIELDS = frozenset({"capabilities", "target_classes", "lineage_shape"})


def behavior_document(descriptor: BehaviorDescriptor) -> dict[str, Any]:
    """The behavior-relevant projection of a descriptor, stable across endpoints."""
    raw = descriptor.to_dict()
    document: dict[str, Any] = {}
    for key in BEHAVIOR_FIELDS:
        value = raw.get(key)
        if key in _ORDERED_BEHAVIOR_FIELDS and isinstance(value, (list, tuple)):
            value = sorted(str(item) for item in value)
        document[key] = value
    return document


def behavior_hash(descriptor: BehaviorDescriptor) -> str:
    """Cluster key: same behavior, regardless of privacy salt or SLM confidence.

    Never equal for different ``behavior_class`` values, because that field is part of
    the projection.
    """
    return hashlib.sha256(canonical_bytes(behavior_document(descriptor))).hexdigest()


def token_set_similarity(left: set[str], right: set[str]) -> float:
    """Weighted Jaccard overlap of two class-token sets, in [0, 1]."""
    if not left or not right:
        return 0.0
    intersection = sum(_token_weight(token) for token in left & right)
    union = sum(_token_weight(token) for token in left | right)
    return intersection / union if union else 0.0


def descriptor_pair_similarity(left: BehaviorDescriptor, right: BehaviorDescriptor) -> float:
    """Weighted Jaccard overlap of two descriptors' class tokens, in [0, 1].

    A different behavior class scores 0, mirroring :func:`descriptor_similarity`: fuzzy
    clustering may generalize secondary attributes, never the behavior itself.
    """
    if left.behavior_class != right.behavior_class:
        return 0.0
    return token_set_similarity(descriptor_tokens(left), descriptor_tokens(right))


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


_TOKEN_WEIGHTS: dict[str, float] = {
    "behavior": 3.0,
    "taint_source": 1.5,
    "taint_sink": 1.5,
    "capability": 1.0,
    "target": 1.0,
    "agent": 1.0,
    "tool": 1.0,
    "dest": 0.75,
    "flow": 0.5,
    "port": 0.5,
    "lineage": 0.25,
    "model": 0.25,
}


def _token_weight(token: str) -> float:
    return _TOKEN_WEIGHTS.get(token.split(":", 1)[0], 0.5)


def descriptor_tokens(descriptor: BehaviorDescriptor) -> set[str]:
    """Class tokens for similarity. Content-free by construction."""
    tokens = {
        f"behavior:{descriptor.behavior_class}",
        f"agent:{descriptor.agent.kind}",
        f"tool:{descriptor.agent.tool_class}",
        f"model:{descriptor.agent.model_class}",
        f"taint_source:{descriptor.taint.source}",
        f"taint_sink:{descriptor.taint.sink}",
        f"flow:{descriptor.flow.direction}",
        f"dest:{descriptor.flow.dest_class}",
        f"port:{descriptor.flow.port_class}",
    }
    tokens |= {f"capability:{value}" for value in descriptor.capabilities}
    tokens |= {f"target:{value}" for value in descriptor.target_classes}
    tokens |= {f"lineage:{value}" for value in descriptor.lineage_shape}
    return tokens


def rule_tokens(rule: BundleRule) -> set[str]:
    """The criteria a rule actually constrains."""
    match = rule.match
    tokens: set[str] = set()
    if "behavior_class" in match:
        tokens.add(f"behavior:{match['behavior_class']}")
    for value in match.get("capabilities_all", ()):
        tokens.add(f"capability:{value}")
    for value in match.get("target_classes_all", ()):
        tokens.add(f"target:{value}")
    for key, prefix in (
        ("agent_kind", "agent"),
        ("tool_class", "tool"),
        ("taint_source", "taint_source"),
        ("taint_sink", "taint_sink"),
        ("dest_class", "dest"),
    ):
        if key in match:
            tokens.add(f"{prefix}:{match[key]}")
    return tokens


def descriptor_similarity(rule: BundleRule, descriptor: BehaviorDescriptor) -> float:
    """Weighted coverage of the rule's criteria by the descriptor, in [0, 1].

    A different behavior class scores 0 regardless of other overlap: fuzzy matching
    may generalize secondary attributes, never the behavior itself. Extra descriptor
    attributes do not lower the score -- that is what lets a variant still match.
    """
    criteria = rule_tokens(rule)
    if not criteria:
        return 0.0
    declared = rule.match.get("behavior_class")
    if declared is not None and declared != descriptor.behavior_class:
        return 0.0
    available = descriptor_tokens(descriptor)
    earned = sum(_token_weight(token) for token in criteria & available)
    total = sum(_token_weight(token) for token in criteria)
    return earned / total if total else 0.0


def match_descriptor(
    descriptor: BehaviorDescriptor,
    bundle: ImmunityBundle,
    *,
    fuzzy_threshold: float | None = None,
) -> BundleRule | None:
    """Return the best matching rule, or None. Rules can never allow.

    Exact matching always runs first. ``fuzzy_threshold`` in (0, 1] enables a
    similarity fallback for rules that declare a behavior class; ``None`` or <= 0
    keeps exact-only semantics.
    """
    matched = [rule for rule in bundle.rules if rule_matches(rule, descriptor)]
    if matched:
        return max(matched, key=lambda rule: (SEVERITY_RANK.get(rule.severity, 0), rule.confidence))
    if fuzzy_threshold is None or not 0 < float(fuzzy_threshold) <= 1:
        return None
    scored = [
        (descriptor_similarity(rule, descriptor), rule)
        for rule in bundle.rules
        if rule.match.get("behavior_class") == descriptor.behavior_class
    ]
    scored = [(score, rule) for score, rule in scored if score >= float(fuzzy_threshold)]
    if not scored:
        return None
    return max(
        scored,
        key=lambda item: (item[0], SEVERITY_RANK.get(item[1].severity, 0), item[1].confidence),
    )[1]


__all__ = [
    "BUNDLE_SIGNATURE_SUITE",
    "BundleCache",
    "BundleVerification",
    "BEHAVIOR_FIELDS",
    "SEVERITY_RANK",
    "behavior_document",
    "behavior_hash",
    "bundle_id_for",
    "bundle_signing_bytes",
    "descriptor_pair_similarity",
    "descriptor_similarity",
    "descriptor_tokens",
    "descriptor_tokens",
    "match_descriptor",
    "rule_id_for",
    "rule_matches",
    "rule_tokens",
    "sign_bundle",
    "token_set_similarity",
    "verify_bundle",
    "verify_bundle_document",
    "verify_bundle_signature",
    "verify_global_bundle",
]
