"""Cross-tenant (global) sharing gates.

Tenant-only sharing is the v1 default and stays the default here: global sharing is
off unless an operator enables it and each tenant explicitly opts in. This module is
the technical half of ``docs/design/cross-tenant-privacy-review.md``:

- **Consent.** Opt-in per tenant, default off, withdrawable. Checked when a global
  aggregate is compiled, never inferred from an earlier contribution.
- **k-anonymity.** An aggregate needs at least ``min_tenants`` distinct tenants,
  ``min_reporters`` distinct reporters and ``k_min`` subjects. One tenant cannot
  reach a global rule alone.
- **Differential privacy.** Published counts are Laplace-noised and charged to every
  contributing tenant's epsilon budget. Budget exhaustion suppresses the aggregate.
- **Tenant stripping.** A global rule carries class-only match criteria, a synthetic
  antibody id and a deterministic rule id derived from the behavior key. No tenant
  id, salt, DID or reporter id is copied into it.
- **Trust domain.** Global bundles are signed only with a ``mesh-global-`` key id and
  verified only against global keys. A tenant mesh key is never accepted here.
- **Retraction and expiry.** A global bundle is a full snapshot with a 90-day TTL; a
  withdrawal compiles a superseding version (an empty bundle is the tombstone).

The aggregate is deliberately conservative: capabilities/targets are the union of
the contributing rules (never broader than any one of them), and the action,
severity and confidence are the minimum across tenants. If two tenants disagree on a
scalar criterion, the behavior is not shared at all.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Iterable, Mapping

from ..immunity.bundle import (
    sign_bundle,
    verify_bundle,
)
from ..immunity.privacy import UniformRandom, laplace_noise
from ..schemas.antibody import (
    MIN_K_ANONYMITY,
    BundleProvenance,
    BundleRule,
    ImmunityBundle,
)
from .mesh_store import MeshStore

#: Key-id namespace of the global trust domain. A global bundle is signed and
#: verified only with keys in this namespace; tenant mesh keys never qualify.
GLOBAL_KEY_PREFIX = "mesh-global-"

GLOBAL_TTL_DAYS = 90
GLOBAL_MIN_TENANTS = 3
GLOBAL_MIN_REPORTERS = 10
GLOBAL_EPSILON_PER_TENANT = 0.5
GLOBAL_EPSILON_BUDGET = 1.0
GLOBAL_WINDOW_SECONDS = 3600

_ACTION_RANK = {"observe": 0, "escalate": 1, "contain": 2}
_SEVERITY_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
_SCALAR_MATCH_FIELDS = ("behavior_class", "agent_kind", "tool_class", "taint_source", "taint_sink", "dest_class")
_LIST_MATCH_FIELDS = ("capabilities_all", "target_classes_all")


class GlobalSharingError(ValueError):
    """A global aggregate or bundle was refused. Never weakens local enforcement."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _window_start(moment: datetime, window_seconds: int) -> str:
    epoch = int(moment.timestamp())
    start = epoch - (epoch % int(window_seconds))
    return _iso(datetime.fromtimestamp(start, tz=timezone.utc))


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class GlobalSharingPolicy:
    """Operator policy for cross-tenant sharing. Default: off, no tenant allowed."""

    enabled: bool = False
    allowed_tenants: frozenset[str] = frozenset()
    min_tenants: int = GLOBAL_MIN_TENANTS
    min_reporters: int = GLOBAL_MIN_REPORTERS
    k_min: int = MIN_K_ANONYMITY
    bundle_ttl_days: int = GLOBAL_TTL_DAYS
    epsilon_per_tenant: float = GLOBAL_EPSILON_PER_TENANT
    epsilon_budget: float = GLOBAL_EPSILON_BUDGET
    window_seconds: int = GLOBAL_WINDOW_SECONDS

    def __post_init__(self) -> None:
        if int(self.min_tenants) < GLOBAL_MIN_TENANTS:
            raise GlobalSharingError(f"min_tenants must be >= {GLOBAL_MIN_TENANTS}")
        if int(self.min_reporters) < 1 or int(self.k_min) < MIN_K_ANONYMITY:
            raise GlobalSharingError(f"min_reporters must be >= 1 and k_min >= {MIN_K_ANONYMITY}")
        if not 0.0 < float(self.epsilon_per_tenant) <= float(self.epsilon_budget):
            raise GlobalSharingError("epsilon_per_tenant must be in (0, epsilon_budget]")
        if int(self.bundle_ttl_days) < 1 or int(self.window_seconds) < 1:
            raise GlobalSharingError("bundle_ttl_days and window_seconds must be >= 1")

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "GlobalSharingPolicy":
        source = os.environ if env is None else env
        tenants = frozenset(
            item.strip() for item in str(source.get("SHIELD_MESH_GLOBAL_TENANTS", "")).split(",") if item.strip()
        )
        return cls(
            enabled=_truthy(source.get("SHIELD_MESH_GLOBAL_SHARING", "off")) or source.get("SHIELD_MESH_GLOBAL_SHARING") == "1",
            allowed_tenants=tenants,
            epsilon_per_tenant=float(source.get("SHIELD_MESH_GLOBAL_EPSILON", GLOBAL_EPSILON_PER_TENANT)),
            epsilon_budget=float(source.get("SHIELD_MESH_DP_BUDGET", GLOBAL_EPSILON_BUDGET)),
        )

    def tenant_opted_in(self, tenant_id: str) -> bool:
        return bool(self.enabled and tenant_id in self.allowed_tenants)


@dataclass(frozen=True)
class GlobalAggregate:
    """One cross-tenant behavior group before noising."""

    behavior_key: str
    behavior_class: str
    match: Mapping[str, Any]
    action: str
    severity: str
    confidence: float
    tenant_ids: tuple[str, ...]
    reporter_count: int
    sources: tuple[str, ...]


def _merge_match(rules: list[BundleRule]) -> dict[str, Any] | None:
    """Conservative intersection of rule criteria; None when tenants contradict."""
    merged: dict[str, Any] = {}
    for field_name in _SCALAR_MATCH_FIELDS:
        values = {rule.match[field_name] for rule in rules if field_name in rule.match}
        if len(values) > 1:
            return None
        if values:
            merged[field_name] = values.pop()
    for field_name in _LIST_MATCH_FIELDS:
        combined: list[str] = []
        for rule in rules:
            for value in rule.match.get(field_name, ()):
                if value not in combined:
                    combined.append(value)
        if combined:
            merged[field_name] = sorted(combined)
    return merged


def aggregate_global_rules(
    rows: Iterable[Mapping[str, Any]],
    *,
    policy: GlobalSharingPolicy,
) -> list[GlobalAggregate]:
    """Group active tenant promotions by behavior and apply the k/tenant gates.

    Pure function over stored rows (each row: tenant_id, behavior_hash,
    descriptor_hash, rule_id, rule_json). No DP here -- see compile_global_bundle.
    """
    groups: dict[str, list[tuple[str, BundleRule]]] = {}
    for row in rows:
        try:
            rule = BundleRule.from_dict(json.loads(str(row["rule_json"])))
        except (TypeError, ValueError):
            continue
        key = str(row.get("behavior_hash") or f"descriptor:{row.get('descriptor_hash')}")
        groups.setdefault(key, []).append((str(row["tenant_id"]), rule))

    aggregates: list[GlobalAggregate] = []
    for key, members in sorted(groups.items()):
        rules = [rule for _tenant, rule in members]
        match = _merge_match(rules)
        if match is None:
            continue
        per_tenant_reporters: dict[str, int] = {}
        for tenant, rule in members:
            per_tenant_reporters[tenant] = max(
                per_tenant_reporters.get(tenant, 0), int(rule.provenance.reporter_count)
            )
        tenants = tuple(sorted(per_tenant_reporters))
        reporters = sum(per_tenant_reporters.values())
        behavior_class = str(match.get("behavior_class") or "")
        if not behavior_class:
            continue
        if len(tenants) < policy.min_tenants or reporters < policy.min_reporters or reporters < policy.k_min:
            continue
        aggregates.append(
            GlobalAggregate(
                behavior_key=key,
                behavior_class=behavior_class,
                match=match,
                action=min((rule.action for rule in rules), key=lambda value: _ACTION_RANK.get(value, 9)),
                severity=min((rule.severity for rule in rules), key=lambda value: _SEVERITY_RANK.get(value, 9)),
                confidence=min(float(rule.confidence) for rule in rules),
                tenant_ids=tenants,
                reporter_count=reporters,
                sources=tuple(sorted({source for rule in rules for source in rule.provenance.sources})),
            )
        )
    return aggregates


def _global_rule_id(behavior_key: str) -> str:
    digest = hashlib.sha256(f"global:{behavior_key}".encode("utf-8")).hexdigest()
    return f"mesh-r-{digest[:16]}"


def _global_antibody_id(behavior_key: str) -> str:
    return hashlib.sha256(f"global-antibody:{behavior_key}".encode("utf-8")).hexdigest()


def _global_bundle_id(rule_ids: Iterable[str], version: int) -> str:
    material = f"global:{int(version)}:" + ",".join(sorted(rule_ids))
    return "bnd-global-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:20]


def _noised(
    true_count: int,
    *,
    epsilon: float,
    rng: UniformRandom,
) -> int:
    return max(0, int(round(true_count + laplace_noise(epsilon=epsilon, rng=rng))))


def compile_global_bundle(
    store: MeshStore,
    *,
    policy: GlobalSharingPolicy,
    signer_keypair: Any,
    signer_key_id: str,
    decay_days: int = 30,
    rng: UniformRandom | None = None,
    clock: Callable[[], datetime] | None = None,
) -> ImmunityBundle | None:
    """Compile the next global bundle from opted-in tenants, or None.

    Every gate is enforced here, again, at compile time: policy enabled, tenant
    allowlist, stored opt-in, trust domain, k/tenant floors and epsilon budget.
    Returns the tombstone (an empty signed bundle) when rules disappeared.
    """
    if not policy.enabled:
        raise GlobalSharingError("global sharing is disabled by the operator")
    if not str(signer_key_id).startswith(GLOBAL_KEY_PREFIX):
        raise GlobalSharingError(f"global bundles require a {GLOBAL_KEY_PREFIX}* signer key")
    if signer_keypair is None:
        raise GlobalSharingError("global bundles require a global signer key")
    moment = (clock or _utcnow)()
    random_source = rng if rng is not None else random.SystemRandom()

    consented = [tenant for tenant in store.global_consent_tenants() if policy.tenant_opted_in(tenant)]
    since = _iso(moment - timedelta(days=max(1, int(decay_days))))
    rows = store.global_promotion_rows(tenant_ids=consented, since_iso=since)
    aggregates = aggregate_global_rules(rows, policy=policy)

    window = _window_start(moment, policy.window_seconds)
    rules: list[BundleRule] = []
    for aggregate in aggregates:
        # Charge every contributing tenant once. Any tenant without budget
        # suppresses the aggregate: one tenant's spend can never cover another's.
        spent = all(
            store.try_spend_privacy_budget(
                tenant_id=tenant,
                window_start=window,
                epsilon=float(policy.epsilon_per_tenant),
                budget=float(policy.epsilon_budget),
            )
            for tenant in aggregate.tenant_ids
        )
        if not spent:
            continue
        half = float(policy.epsilon_per_tenant) / 2.0
        noised_reporters = _noised(aggregate.reporter_count, epsilon=half, rng=random_source)
        noised_tenants = _noised(len(aggregate.tenant_ids), epsilon=half, rng=random_source)
        if noised_reporters < policy.k_min:
            continue  # fail closed: the noised count no longer proves a crowd
        provenance = BundleProvenance(
            antibody_ids=(_global_antibody_id(aggregate.behavior_key),),
            reporter_count=noised_reporters,
            tenants=max(1, noised_tenants),
            sources=aggregate.sources or ("tier1",),
            privacy_mechanism="laplace",
            privacy_epsilon=float(policy.epsilon_per_tenant),
        )
        rules.append(
            BundleRule(
                rule_id=_global_rule_id(aggregate.behavior_key),
                match=dict(aggregate.match),
                action=aggregate.action,
                severity=aggregate.severity,
                confidence=aggregate.confidence,
                provenance=provenance,
            )
        )

    latest = store.latest_global_bundle()
    if not rules and latest is None:
        return None
    version = store.next_global_bundle_version()
    bundle = ImmunityBundle(
        bundle_id=_global_bundle_id([rule.rule_id for rule in rules], version),
        version=version,
        created_at=_iso(moment),
        expires_at=_iso(moment + timedelta(days=int(policy.bundle_ttl_days))),
        rules=tuple(sorted(rules, key=lambda item: item.rule_id)),
    )
    bundle = sign_bundle(bundle, signer_keypair, key_id=signer_key_id)
    store.save_global_bundle(bundle=bundle)
    return bundle


def verify_global_bundle(
    bundle: ImmunityBundle,
    *,
    global_keys: Mapping[str, str],
    now: datetime | None = None,
    require_current_key: bool = True,
) -> bool:
    """Verify a global bundle inside the global trust domain only.

    Fail closed: a tenant key id, a tenant key in the mapping, or a missing global
    keyring all refuse. Acceptance additionally requires a current (non-retired) key.
    """
    key_id = bundle.signature.key_id if bundle.signature is not None else ""
    if not key_id.startswith(GLOBAL_KEY_PREFIX):
        return False
    if any(not key.startswith(GLOBAL_KEY_PREFIX) for key in global_keys):
        return False
    if key_id not in global_keys:
        return False
    return verify_bundle(
        bundle, trusted_keys=global_keys, now=now, require_current_key=require_current_key
    ).verified


def assert_tenant_stripped(bundle: ImmunityBundle, tenant_ids: Iterable[str]) -> None:
    """Refuse a global bundle that still carries tenant-identifying material."""
    document = json.dumps(bundle.to_dict(), sort_keys=True)
    for tenant in tenant_ids:
        if tenant and tenant in document:
            raise GlobalSharingError("global bundle contains a contributing tenant id")
    for marker in ("did:", "salt", "reporter_id", "reporter-"):
        if marker in document:
            raise GlobalSharingError(f"global bundle contains identifier material {marker!r}")


def global_status(store: MeshStore, policy: GlobalSharingPolicy) -> dict[str, Any]:
    """Operator view. Aggregate only: no tenant ids cross this boundary."""
    latest = store.latest_global_bundle()
    return {
        "enabled": policy.enabled,
        "allowed_tenants": len(policy.allowed_tenants),
        "opted_in_tenants": len(store.global_consent_tenants()),
        "min_tenants": policy.min_tenants,
        "min_reporters": policy.min_reporters,
        "k_min": policy.k_min,
        "mechanism": "laplace",
        "epsilon_per_tenant": policy.epsilon_per_tenant,
        "epsilon_budget": policy.epsilon_budget,
        "bundle_ttl_days": policy.bundle_ttl_days,
        "latest_bundle": (
            None
            if latest is None
            else {
                "version": latest["version"],
                "created_at": latest["created_at"],
                "expires_at": latest["expires_at"],
                "rules": len(latest["bundle"].get("rules", [])),
            }
        ),
    }


__all__ = [
    "GLOBAL_KEY_PREFIX",
    "GLOBAL_MIN_REPORTERS",
    "GLOBAL_MIN_TENANTS",
    "GlobalAggregate",
    "GlobalSharingError",
    "GlobalSharingPolicy",
    "aggregate_global_rules",
    "assert_tenant_stripped",
    "compile_global_bundle",
    "global_status",
    "verify_global_bundle",
]
