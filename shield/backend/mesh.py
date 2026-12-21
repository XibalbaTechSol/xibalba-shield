"""Shield Mesh control plane: intake, corroboration, promotion and bundle compilation.

The rules implemented here are the v1 safety floor from
``docs/superpowers/plans/2026-12-20-shield-mesh-v1.md``:

- An antibody is accepted only for the authenticated tenant, under
  ``tenant_shared`` consent, with a verified Ed25519 signature from a trusted
  reporter, a fresh nonce, and within the per-reporter rate limit.
- A behavior cluster is promotable only after corroboration by at least three
  independent reporters (and a minimum weighted count) inside the decay window.
- Advisory-only evidence (Tier 2) additionally requires explicit operator approval.
- v1 promotes ``observe``/``escalate`` rules only; ``contain`` waits for measured
  false-positive rates in a later bundle.
- Bundles are signed with a mesh key that is a separate trust domain from policy
  and release signing.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from ..immunity.antibody import verify_antibody_signature
from ..immunity.bundle import (
    BundleVerification,
    bundle_id_for,
    descriptor_tokens,
    rule_id_for,
    sign_bundle,
    token_set_similarity,
    verify_global_bundle,
)
from ..immunity.keyring import (
    TRUST_DOMAIN_GLOBAL,
    TRUST_DOMAIN_TENANT,
    KeyringError,
    MeshKeyring,
    key_id_domain,
)
from ..immunity.privacy import (
    DEFAULT_EPSILON_BUDGET,
    DEFAULT_EPSILON_PER_QUERY,
    DEFAULT_WINDOW_SECONDS,
    MECHANISM_NONE,
    MECHANISM_SUPPRESSED,
    PrivacyAccountant,
    PrivateCount,
    UniformRandom,
)
from ..schemas.antibody import Antibody, BehaviorDescriptor, BundleProvenance, BundleRule, ImmunityBundle
from .global_sharing import (
    GlobalSharingError,
    GlobalSharingPolicy,
    compile_global_bundle as _compile_global_bundle,
    global_status as _global_status,
    verify_global_bundle as _verify_global_bundle,
)
from .mesh_store import MeshStore

logger = logging.getLogger("shield.backend.mesh")

_STRONG_EVIDENCE = frozenset({"tier1", "tier3", "operator"})

#: Automatic promotion modes. ``off`` does nothing, ``shadow`` measures and audits
#: what it *would* promote, ``enforce`` promotes only when every threshold passes.
AUTO_PROMOTE_MODES: tuple[str, ...] = ("off", "shadow", "enforce")
AUTO_PROMOTE_APPROVER = "automatic:measured-precision"
AUTO_PROMOTE_ROLLBACK_APPROVER = "automatic:precision-regression"


def _truthy(value: Any) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def _env_float(environ: Mapping[str, str], name: str, default: float) -> float:
    raw = environ.get(name)
    return float(raw) if raw not in (None, "") else float(default)


def _env_int(environ: Mapping[str, str], name: str, default: int) -> int:
    raw = environ.get(name)
    return int(raw) if raw not in (None, "") else int(default)


@dataclass(frozen=True)
class AutoPromotionPolicy:
    """Settings for the automatic promotion gate.

    Defaults are deliberately conservative: the feature is off, and when enabled
    it needs 95% estimated precision over at least five labeled observations with
    at most a 5% false-positive rate. The corroboration quorum is *not* duplicated
    here -- it is the control plane's existing ``corroboration_min_reporters`` /
    ``corroboration_min_weight``.

    ``kill_switch`` forces :attr:`effective_mode` to ``off`` regardless of
    ``mode``; it is the runtime brake (see ``MeshControlPlane.disable_auto_promotion``).
    """

    mode: str = "off"
    min_precision: float = 0.95
    max_fp_rate: float = 0.05
    min_samples: int = 5
    action: str = "escalate"
    severity: str = "medium"
    confidence: float = 0.7
    kill_switch: bool = False

    def __post_init__(self) -> None:
        mode = str(self.mode or "off").strip().lower()
        if mode not in AUTO_PROMOTE_MODES:
            raise ValueError(f"unknown auto-promotion mode {mode!r}; expected one of {list(AUTO_PROMOTE_MODES)}")
        object.__setattr__(self, "mode", mode)
        for name in ("min_precision", "max_fp_rate"):
            value = float(getattr(self, name))
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be in [0, 1]")
            object.__setattr__(self, name, value)
        if int(self.min_samples) < 1:
            raise ValueError("min_samples must be >= 1")
        object.__setattr__(self, "min_samples", int(self.min_samples))
        if self.action not in ("observe", "escalate", "contain"):
            raise ValueError(f"unknown auto-promotion action {self.action!r}")
        confidence = float(self.confidence)
        if not 0.0 <= confidence <= 1.0:
            raise ValueError("confidence must be in [0, 1]")
        object.__setattr__(self, "confidence", confidence)
        object.__setattr__(self, "kill_switch", bool(self.kill_switch))

    @property
    def effective_mode(self) -> str:
        return "off" if self.kill_switch else self.mode

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "effective_mode": self.effective_mode,
            "kill_switch": self.kill_switch,
            "min_precision": round(self.min_precision, 6),
            "max_fp_rate": round(self.max_fp_rate, 6),
            "min_samples": self.min_samples,
            "action": self.action,
            "severity": self.severity,
            "confidence": round(self.confidence, 6),
        }

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> "AutoPromotionPolicy":
        env = os.environ if environ is None else environ
        return cls(
            mode=env.get("SHIELD_MESH_AUTO_PROMOTE", "off"),
            min_precision=_env_float(env, "SHIELD_MESH_AUTO_PROMOTE_MIN_PRECISION", 0.95),
            max_fp_rate=_env_float(env, "SHIELD_MESH_AUTO_PROMOTE_MAX_FP_RATE", 0.05),
            min_samples=_env_int(env, "SHIELD_MESH_AUTO_PROMOTE_MIN_SAMPLES", 5),
            action=env.get("SHIELD_MESH_AUTO_PROMOTE_ACTION", "escalate"),
            severity=env.get("SHIELD_MESH_AUTO_PROMOTE_SEVERITY", "medium"),
            confidence=_env_float(env, "SHIELD_MESH_AUTO_PROMOTE_CONFIDENCE", 0.7),
            kill_switch=_truthy(env.get("SHIELD_MESH_AUTO_PROMOTE_KILL_SWITCH")),
        )


@dataclass(frozen=True)
class PromotionMetrics:
    """Measured outcome counts for one tenant/behavior cluster.

    ``precision`` is :func:`estimate_promotion_metrics`' estimate, not ground
    truth; see that function and the design doc for what the labels can and
    cannot prove.
    """

    tenant_id: str
    behavior_hash: str
    samples: int
    true_positive: int
    false_positive: int
    precision: float
    updated_at: str

    @property
    def false_positive_rate(self) -> float:
        """False positives over all labeled observations (0 when none)."""
        return self.false_positive / self.samples if self.samples else 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "behavior_hash": self.behavior_hash,
            "samples": self.samples,
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "precision": round(self.precision, 6),
            "false_positive_rate": round(self.false_positive_rate, 6),
            "updated_at": self.updated_at,
        }


def estimate_promotion_metrics(
    rows: list[Mapping[str, Any]],
    *,
    tenant_id: str,
    behavior_hash: str,
    updated_at: str,
) -> PromotionMetrics:
    """Estimate cluster precision from stored antibody labels.

    Estimator (deliberately simple and auditable): within the decay window, one
    stored antibody is one observation. ``label == "malicious"`` counts as a true
    positive, ``label == "benign"`` as a false positive, and ``label ==
    "suspicious"`` is unlabeled and excluded from both. Thus::

        samples   = true_positive + false_positive
        precision = true_positive / samples        (0 when samples == 0)
        fp_rate   = false_positive / samples       (derived, not stored)

    Limitation, stated plainly: these labels are what reporters asserted when
    they contributed, not verified post-deployment outcomes. The mesh store has
    no closed-loop ground-truth signal (no confirmed "this rule was wrong" feed),
    so this estimator measures agreement among contributing labels, not validated
    accuracy. A cluster of unanimous malicious labels scores 1.0 by construction;
    the ``min_samples`` threshold and the operator retraction path exist because
    that number can flatter a small or colluding sample.
    """
    true_positive = 0
    false_positive = 0
    for row in rows:
        label = str(row.get("label") or "")
        if label == "malicious":
            true_positive += 1
        elif label == "benign":
            false_positive += 1
    samples = true_positive + false_positive
    precision = (true_positive / samples) if samples else 0.0
    return PromotionMetrics(
        tenant_id=tenant_id,
        behavior_hash=behavior_hash,
        samples=samples,
        true_positive=true_positive,
        false_positive=false_positive,
        precision=precision,
        updated_at=updated_at,
    )


class MeshError(ValueError):
    """A contribution or promotion was refused."""


class MeshReplayError(MeshError):
    pass


class MeshRateLimitError(MeshError):
    pass


class MeshPromotionError(MeshError):
    pass


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _unit(value: Any, *, default: float, name: str) -> float:
    if value is None or value == "":
        return default
    parsed = float(value)
    if not 0.0 < parsed <= 1.0:
        raise ValueError(f"{name} must be in (0, 1]")
    return parsed


@dataclass(frozen=True)
class PromotionCandidate:
    tenant_id: str
    descriptor_hash: str
    reporter_count: int
    weighted_reporters: float
    sources: tuple[str, ...]
    antibody_ids: tuple[str, ...]
    label: str
    descriptor: Mapping[str, Any]
    eligible: bool
    reason: str
    behavior_hash: str = ""
    cluster_mode: str = "exact"
    cluster_threshold: float = 1.0
    member_descriptor_hashes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "descriptor_hash": self.descriptor_hash,
            "behavior_hash": self.behavior_hash,
            "cluster_mode": self.cluster_mode,
            "cluster_threshold": round(self.cluster_threshold, 4),
            "member_descriptor_hashes": list(self.member_descriptor_hashes),
            "reporter_count": self.reporter_count,
            "weighted_reporters": round(self.weighted_reporters, 4),
            "sources": list(self.sources),
            "antibody_ids": list(self.antibody_ids),
            "label": self.label,
            "behavior_class": str(self.descriptor.get("behavior_class") or ""),
            "eligible": self.eligible,
            "reason": self.reason,
        }


class MeshControlPlane:
    def __init__(
        self,
        store: MeshStore,
        *,
        trusted_reporter_keys: Mapping[str, str] | None = None,
        corroboration_min_reporters: int = 3,
        corroboration_min_weight: float = 2.0,
        decay_days: int = 30,
        max_antibodies_per_reporter_per_hour: int = 60,
        bundle_ttl_days: int = 30,
        signer_keypair: Any = None,
        signer_key_id: str = "mesh-root-1",
        signer_keyring: MeshKeyring | None = None,
        global_signer_keypair: Any = None,
        global_signer_key_id: str = "mesh-global-1",
        global_signer_keyring: MeshKeyring | None = None,
        clustering: str | None = None,
        fuzzy_threshold: float | None = None,
        adaptive_floor: float | None = None,
        adaptive_ceiling: float | None = None,
        cluster_candidate_limit: int = 200,
        clock: Callable[[], datetime] | None = None,
        privacy: PrivacyAccountant | None = None,
        epsilon_per_query: float | None = None,
        epsilon_budget: float | None = None,
        privacy_window_seconds: int | None = None,
        privacy_rng: UniformRandom | None = None,
        auto_promotion: AutoPromotionPolicy | None = None,
        global_policy: GlobalSharingPolicy | None = None,
        global_signer_keypair: Any = None,
        global_signer_key_id: str = "mesh-global-1",
    ) -> None:
        self.store = store
        self._clock = clock or _utcnow
        self.trusted_reporter_keys = dict(trusted_reporter_keys or {})
        self.corroboration_min_reporters = max(1, int(corroboration_min_reporters))
        self.corroboration_min_weight = max(0.0, float(corroboration_min_weight))
        self.decay_days = max(1, int(decay_days))
        self.max_antibodies_per_reporter_per_hour = max(1, int(max_antibodies_per_reporter_per_hour))
        self.bundle_ttl_days = max(1, int(bundle_ttl_days))
        self.signer_keypair = signer_keypair
        self.signer_key_id = signer_key_id
        self.signer_keyring = signer_keyring
        # The global trust root is a separate domain: its own key, its own keyring,
        # its own key-id namespace. It is never derived from the tenant signer.
        if key_id_domain(signer_key_id) != TRUST_DOMAIN_TENANT:
            raise ValueError(
                f"tenant mesh signer key id {signer_key_id!r} must not use the global namespace"
            )
        if key_id_domain(global_signer_key_id) != TRUST_DOMAIN_GLOBAL:
            raise ValueError(
                f"global mesh signer key id {global_signer_key_id!r} must start with 'mesh-global-'"
            )
        if global_signer_keyring is not None and global_signer_keyring.domain != TRUST_DOMAIN_GLOBAL:
            raise ValueError("global_signer_keyring must be a global-domain keyring")
        if (
            global_signer_keypair is not None
            and signer_keypair is not None
            and global_signer_keypair.public_bytes() == signer_keypair.public_bytes()
        ):
            raise ValueError("global mesh signer must not reuse the tenant mesh signer key")
        self.global_signer_keypair = global_signer_keypair
        self.global_signer_key_id = global_signer_key_id
        self.global_signer_keyring = global_signer_keyring
        # Clustering is a setting: exact (default), fuzzy, or adaptive. Adaptive picks a
        # threshold per query from the observed similarity distribution, clamped to
        # [floor, ceiling] -- the bounds are the security parameter, not the quantile.
        self.clustering = str(clustering or os.environ.get("SHIELD_MESH_CLUSTERING", "exact")).strip().lower()
        if self.clustering not in {"exact", "fuzzy", "adaptive"}:
            raise ValueError(f"unknown clustering mode {self.clustering!r}")
        self.fuzzy_threshold = _unit(
            fuzzy_threshold if fuzzy_threshold is not None else os.environ.get("SHIELD_MESH_FUZZY_THRESHOLD"),
            default=0.85,
            name="fuzzy_threshold",
        )
        self.adaptive_floor = _unit(
            adaptive_floor if adaptive_floor is not None else os.environ.get("SHIELD_MESH_ADAPTIVE_FLOOR"),
            default=0.80,
            name="adaptive_floor",
        )
        self.adaptive_ceiling = _unit(
            adaptive_ceiling if adaptive_ceiling is not None else os.environ.get("SHIELD_MESH_ADAPTIVE_CEILING"),
            default=0.95,
            name="adaptive_ceiling",
        )
        if self.adaptive_floor > self.adaptive_ceiling:
            raise ValueError("adaptive_floor must not exceed adaptive_ceiling")
        self.cluster_candidate_limit = max(2, int(cluster_candidate_limit))
        # Auto-promotion is a setting, like clustering: off unless opted in. The
        # policy is held on the instance so the kill switch and tests can change it.
        self.auto_promotion = auto_promotion if auto_promotion is not None else AutoPromotionPolicy.from_env()
        # Published aggregates are noised; the promotion gate below is not. The
        # accountant is injectable, and its ledger lives in the mesh store.
        self.privacy = privacy if privacy is not None else PrivacyAccountant(
            store,
            epsilon_per_query=(
                epsilon_per_query
                if epsilon_per_query is not None
                else float(os.environ.get("SHIELD_MESH_DP_EPSILON", DEFAULT_EPSILON_PER_QUERY))
            ),
            epsilon_budget=(
                epsilon_budget
                if epsilon_budget is not None
                else float(os.environ.get("SHIELD_MESH_DP_BUDGET", DEFAULT_EPSILON_BUDGET))
            ),
            window_seconds=(
                privacy_window_seconds
                if privacy_window_seconds is not None
                else int(os.environ.get("SHIELD_MESH_DP_WINDOW_SECONDS", DEFAULT_WINDOW_SECONDS))
            ),
            rng=privacy_rng,
            clock=self._clock,
        )
        # Cross-tenant sharing is a separate trust domain and a separate opt-in:
        # disabled unless the operator enables it and a tenant consents.
        self.global_policy = global_policy or GlobalSharingPolicy.from_env()
        self.global_signer_keypair = global_signer_keypair
        self.global_signer_key_id = global_signer_key_id
        self._global_rng = privacy_rng

    # --- cross-tenant (global) sharing --------------------------------------------

    def set_global_sharing(self, *, tenant_id: str, enabled: bool, approved_by: str = "") -> dict[str, Any]:
        """Record a tenant's opt-in or withdrawal. Refused unless the operator
        enabled global sharing and allowlisted the tenant."""
        if enabled and not self.global_policy.tenant_opted_in(tenant_id):
            raise GlobalSharingError("global sharing is not enabled for this tenant")
        if not approved_by and enabled:
            raise GlobalSharingError("enabling global sharing requires approved_by")
        record = self.store.set_global_consent(
            tenant_id=tenant_id,
            enabled=bool(enabled),
            approved_by=approved_by,
            now=_iso(self._clock()),
        )
        logger.info("mesh global consent tenant=%s enabled=%s", tenant_id, enabled)
        return record

    def compile_global_bundle(self) -> ImmunityBundle | None:
        """Compile the next cross-tenant bundle. Every gate is re-checked here."""
        return _compile_global_bundle(
            self.store,
            policy=self.global_policy,
            signer_keypair=self.global_signer_keypair,
            signer_key_id=self.global_signer_key_id,
            decay_days=self.decay_days,
            rng=self._global_rng,
            clock=self._clock,
        )

    def global_status(self) -> dict[str, Any]:
        return _global_status(self.store, self.global_policy)

    def verify_global_bundle(self, bundle: ImmunityBundle, *, global_keys: Mapping[str, str]) -> bool:
        return _verify_global_bundle(bundle, global_keys=global_keys, now=self._clock())

    # --- intake -------------------------------------------------------------------

    def contribute(self, *, tenant_id: str, antibody: Antibody) -> dict[str, Any]:
        if not tenant_id:
            raise MeshError("tenant_id is required")
        if antibody.tenant_ref != tenant_id:
            raise MeshError("antibody tenant_ref does not match the authenticated tenant")
        if antibody.consent_scope != "tenant_shared":
            raise MeshError("antibody is not shareable under v1 consent")

        public_key = self.trusted_reporter_keys.get(antibody.reporter_id)
        if public_key is None:
            raise MeshError("reporter is not trusted")
        if not verify_antibody_signature(antibody, public_key):
            raise MeshError("antibody signature does not verify")

        now = self._clock()
        since = _iso(now - timedelta(hours=1))
        if self.store.count_recent_antibodies(
            tenant_id=tenant_id, reporter_id=antibody.reporter_id, since_iso=since
        ) >= self.max_antibodies_per_reporter_per_hour:
            raise MeshRateLimitError("reporter exceeded the antibody rate limit")

        if not self.store.consume_nonce(
            tenant_id=tenant_id,
            reporter_id=antibody.reporter_id,
            nonce=antibody.nonce,
            expires_at=_iso(now + timedelta(days=1)),
            consumed_at=_iso(now),
        ):
            raise MeshReplayError("antibody nonce was already consumed")

        stored = self.store.record_antibody(tenant_id=tenant_id, antibody=antibody, received_at=_iso(now))
        descriptor_hash = antibody.descriptor.descriptor_hash()
        return {
            "antibody_id": antibody.antibody_id(),
            "descriptor_hash": descriptor_hash,
            "stored": stored,
            "corroboration": self.corroboration(tenant_id=tenant_id, descriptor_hash=descriptor_hash),
        }

    # --- corroboration ------------------------------------------------------------

    def _adaptive_threshold(self, similarities: list[float]) -> float:
        """Upper-quartile similarity, clamped to the configured bounds.

        The bounds, not the observed distribution, decide what is safe: an attacker can
        shape the pool, but cannot move the threshold below the floor or above the
        ceiling. With no comparable pairs, stay at the ceiling (group nothing extra).
        """
        if not similarities:
            return self.adaptive_ceiling
        ordered = sorted(similarities)
        index = min(len(ordered) - 1, int(round(0.75 * (len(ordered) - 1))))
        return min(self.adaptive_ceiling, max(self.adaptive_floor, ordered[index]))

    def _cluster_component(
        self, *, tenant_id: str, descriptor_hash: str, anchor: BehaviorDescriptor, since_iso: str
    ) -> tuple[list[dict[str, Any]], str, float]:
        """Rows in the anchor's similarity component, plus (mode, threshold) used."""
        if self.clustering == "exact":
            return [], "exact", 1.0
        rows = self.store.cluster_rows(
            tenant_id=tenant_id,
            behavior_class=anchor.behavior_class,
            since_iso=since_iso,
            limit=self.cluster_candidate_limit,
        )
        parsed: list[tuple[dict[str, Any], BehaviorDescriptor]] = []
        for row in rows:
            try:
                parsed.append((row, BehaviorDescriptor.from_dict(json.loads(str(row["descriptor_json"])))))
            except (TypeError, ValueError):
                continue
        if not parsed:
            return [], self.clustering, 1.0

        tokens = [descriptor_tokens(item[1]) for item in parsed]
        pairs = [
            (i, j, token_set_similarity(tokens[i], tokens[j]))
            for i in range(len(parsed))
            for j in range(i + 1, len(parsed))
        ]
        threshold = (
            self.fuzzy_threshold
            if self.clustering == "fuzzy"
            else self._adaptive_threshold([similarity for _i, _j, similarity in pairs])
        )

        parent = list(range(len(parsed)))

        def find(index: int) -> int:
            while parent[index] != index:
                parent[index] = parent[parent[index]]
                index = parent[index]
            return index

        def union(left: int, right: int) -> None:
            left_root, right_root = find(left), find(right)
            if left_root != right_root:
                parent[right_root] = left_root

        for i, j, similarity in pairs:
            if similarity >= threshold:
                union(i, j)

        anchor_index = next(
            (index for index, (row, _descriptor) in enumerate(parsed) if row["descriptor_hash"] == descriptor_hash),
            None,
        )
        if anchor_index is None:
            return [], self.clustering, threshold
        root = find(anchor_index)
        return [row for index, (row, _descriptor) in enumerate(parsed) if find(index) == root], self.clustering, threshold

    @staticmethod
    def _split(value: Any) -> list[str]:
        return [item for item in str(value or "").split(",") if item]

    def _candidate(self, *, tenant_id: str, descriptor_hash: str) -> PromotionCandidate:
        since = _iso(self._clock() - timedelta(days=self.decay_days))
        cluster_hash = self.store.behavior_hash_of(tenant_id=tenant_id, descriptor_hash=descriptor_hash) or ""
        exact_rows = (
            self.store.corroboration_rows(tenant_id=tenant_id, behavior_hash=cluster_hash, since_iso=since)
            if cluster_hash
            else []
        )

        selected = exact_rows
        mode, threshold = "exact", 1.0
        if exact_rows:
            try:
                anchor = BehaviorDescriptor.from_dict(json.loads(str(exact_rows[0]["descriptor_json"])))
            except (TypeError, ValueError):
                anchor = None
            if anchor is not None:
                clustered, mode, threshold = self._cluster_component(
                    tenant_id=tenant_id, descriptor_hash=descriptor_hash, anchor=anchor, since_iso=since
                )
                if clustered:
                    selected = clustered

        # One entry per reporter: a reporter that filed several variants of the same
        # behavior counts once, at its highest trust weight. Clustering must never
        # inflate a quorum.
        reporters: dict[str, dict[str, Any]] = {}
        for row in selected:
            reporter = str(row["reporter_id"])
            entry = reporters.setdefault(reporter, {"weight": 0.0, "sources": set(), "antibody_ids": set()})
            entry["weight"] = max(entry["weight"], float(row["trust_weight"]))
            entry["sources"].update(self._split(row["evidence_sources"]))
            entry["antibody_ids"].update(self._split(row.get("antibody_ids") or row.get("antibody_id")))

        weighted = sum(entry["weight"] for entry in reporters.values())
        sources = sorted({source for entry in reporters.values() for source in entry["sources"]})
        antibody_ids = sorted({item for entry in reporters.values() for item in entry["antibody_ids"]})
        descriptor: Mapping[str, Any] = json.loads(str(exact_rows[0]["descriptor_json"])) if exact_rows else {}
        label = str(exact_rows[0]["label"]) if exact_rows else ""

        member_hashes: set[str] = set()
        for row in selected:
            member_hashes.update(self._split(row.get("descriptor_hashes") or row.get("descriptor_hash")))

        quorum = len(reporters) >= self.corroboration_min_reporters and weighted >= self.corroboration_min_weight
        if not quorum:
            eligible, reason = False, "insufficient corroboration"
        elif mode != "exact":
            eligible, reason = True, f"quorum met across a {mode} cluster; operator approval required"
        elif set(sources) & _STRONG_EVIDENCE:
            eligible, reason = True, "quorum met with strong evidence"
        else:
            eligible, reason = True, "quorum met; advisory-only evidence requires operator approval"

        return PromotionCandidate(
            tenant_id=tenant_id,
            descriptor_hash=descriptor_hash,
            reporter_count=len(reporters),
            weighted_reporters=weighted,
            sources=tuple(sources),
            antibody_ids=tuple(antibody_ids),
            label=label,
            descriptor=descriptor,
            eligible=eligible,
            reason=reason,
            behavior_hash=cluster_hash,
            cluster_mode=mode,
            cluster_threshold=threshold,
            member_descriptor_hashes=tuple(sorted(member_hashes)),
        )

    def corroboration(self, *, tenant_id: str, descriptor_hash: str) -> dict[str, Any]:
        candidate = self._candidate(tenant_id=tenant_id, descriptor_hash=descriptor_hash)
        return {
            "descriptor_hash": descriptor_hash,
            "behavior_hash": candidate.behavior_hash,
            "cluster_mode": candidate.cluster_mode,
            "cluster_threshold": round(candidate.cluster_threshold, 4),
            "member_descriptors": len(candidate.member_descriptor_hashes),
            "reporter_count": candidate.reporter_count,
            "weighted_reporters": round(candidate.weighted_reporters, 4),
            "sources": list(candidate.sources),
            "antibody_count": len(candidate.antibody_ids),
            "eligible": candidate.eligible,
            "reason": candidate.reason,
        }

    def candidates(self, *, tenant_id: str, limit: int = 100) -> list[PromotionCandidate]:
        since = _iso(self._clock() - timedelta(days=self.decay_days))
        hashes = self.store.candidate_descriptor_hashes(tenant_id=tenant_id, since_iso=since, limit=limit)
        return [self._candidate(tenant_id=tenant_id, descriptor_hash=value) for value in hashes]

    # --- private publication of aggregates ----------------------------------------

    def _publish_count(self, true_count: int, *, tenant_id: str) -> PrivateCount:
        """Noise one externally visible aggregate; the gate never calls this."""
        if self.privacy is None:  # pragma: no cover - constructor always wires one
            return PrivateCount(
                value=int(true_count),
                suppressed=False,
                mechanism=MECHANISM_NONE,
                epsilon=None,
                reason="privacy not configured",
            )
        return self.privacy.publish_count(true_count, tenant_id=tenant_id)

    def _privacy_metadata(self, *, tenant_id: str, suppressed_fields: list[str] | None = None) -> dict[str, Any]:
        if self.privacy is None:  # pragma: no cover - constructor always wires one
            return {"mechanism": MECHANISM_NONE, "epsilon": None, "suppressed_fields": list(suppressed_fields or [])}
        metadata = self.privacy.metadata(tenant_id=tenant_id)
        metadata["suppressed_fields"] = list(suppressed_fields or [])
        return metadata

    def status(self, *, tenant_id: str) -> dict[str, Any]:
        """Tenant status with every count noised (or suppressed), plus metadata."""
        raw = self.store.status(tenant_id=tenant_id)
        published: dict[str, Any] = {"tenant_id": raw.get("tenant_id", tenant_id)}
        suppressed_fields: list[str] = []
        for key in ("antibodies", "reporters", "promotions", "retracted", "bundles"):
            result = self._publish_count(int(raw.get(key, 0)), tenant_id=tenant_id)
            published[key] = result.value
            if result.suppressed:
                suppressed_fields.append(key)
        published["privacy"] = self._privacy_metadata(tenant_id=tenant_id, suppressed_fields=suppressed_fields)
        return published

    def queue(self, *, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Promotion candidates with noised published counts.

        ``eligible``/``reason`` still come from the true-count gate, so a noised
        number can never change eligibility.
        """
        entries: list[dict[str, Any]] = []
        for candidate in self.candidates(tenant_id=tenant_id, limit=limit):
            document = candidate.to_dict()
            result = self._publish_count(candidate.reporter_count, tenant_id=tenant_id)
            document["reporter_count"] = result.value
            document["privacy"] = result.to_dict()
            entries.append(document)
        return entries

    # --- promotion / bundles ------------------------------------------------------

    def promote(
        self,
        *,
        tenant_id: str,
        descriptor_hash: str,
        approved_by: str = "",
        action: str = "escalate",
        severity: str = "medium",
        confidence: float = 0.7,
    ) -> BundleRule:
        if action not in ("observe", "escalate"):
            raise MeshPromotionError("v1 only promotes observe/escalate rules; contain requires a later bundle floor")
        candidate = self._candidate(tenant_id=tenant_id, descriptor_hash=descriptor_hash)
        if candidate.reporter_count < self.corroboration_min_reporters or candidate.weighted_reporters < self.corroboration_min_weight:
            raise MeshPromotionError("corroboration quorum not met")
        if candidate.cluster_mode != "exact" and not approved_by:
            raise MeshPromotionError("clustered evidence requires operator approval")
        strong = bool(set(candidate.sources) & _STRONG_EVIDENCE)
        if not strong and not approved_by:
            raise MeshPromotionError("advisory-only evidence requires operator approval")

        behavior_class = str(candidate.descriptor.get("behavior_class") or "unknown_activity")
        match: dict[str, Any] = {"behavior_class": behavior_class}
        capabilities = candidate.descriptor.get("capabilities") or []
        if capabilities:
            match["capabilities_all"] = list(capabilities)
        agent = candidate.descriptor.get("agent") or {}
        if agent.get("kind") and agent.get("kind") != "unknown":
            match["agent_kind"] = agent["kind"]

        # The rule is the herd artifact; its provenance count is a published
        # aggregate, so it is noised (or suppressed) -- never the raw count.
        published = self._publish_count(candidate.reporter_count, tenant_id=tenant_id)
        # A provenance count of zero is not a count: the schema only accepts it as
        # the suppressed marker, so a noised value below one is suppressed too.
        suppressed = published.suppressed or published.value is None or published.value < 1
        rule = BundleRule(
            rule_id=rule_id_for(descriptor_hash, action),
            match=match,
            action=action,
            severity=severity,
            confidence=min(1.0, max(0.0, float(confidence))),
            provenance=BundleProvenance(
                antibody_ids=candidate.antibody_ids,
                reporter_count=0 if suppressed else int(published.value),
                tenants=1,
                sources=tuple(candidate.sources) or ("tier2_advisory",),
                privacy_mechanism=MECHANISM_SUPPRESSED if suppressed else published.mechanism,
                privacy_epsilon=published.epsilon,
                suppressed=suppressed,
            ),
        )
        self.store.record_promotion(
            tenant_id=tenant_id,
            descriptor_hash=descriptor_hash,
            behavior_hash=candidate.behavior_hash,
            rule=rule,
            approved_by=approved_by or "automatic:strong-evidence",
            created_at=_iso(self._clock()),
            detail={
                "behavior_hash": candidate.behavior_hash,
                "cluster_mode": candidate.cluster_mode,
                "cluster_threshold": round(candidate.cluster_threshold, 4),
                "member_descriptors": len(candidate.member_descriptor_hashes),
            },
        )
        logger.info("mesh promotion recorded tenant=%s rule=%s reporters=%d", tenant_id, rule.rule_id, candidate.reporter_count)
        return rule

    def compile_bundle(self, *, tenant_id: str, force: bool = False) -> ImmunityBundle | None:
        rules = tuple(self.store.promoted_rules(tenant_id=tenant_id))
        if not rules and not force:
            return None
        now = self._clock()
        version = self.store.next_bundle_version(tenant_id=tenant_id)
        bundle = ImmunityBundle(
            bundle_id=bundle_id_for(tenant_id=tenant_id, version=version, rule_ids=[rule.rule_id for rule in rules]),
            version=version,
            created_at=_iso(now),
            expires_at=_iso(now + timedelta(days=self.bundle_ttl_days)),
            rules=rules,
        )
        if self.signer_keypair is not None:
            if self.signer_keyring is not None:
                try:
                    self.signer_keyring.resolve(self.signer_key_id, at=now)
                except KeyringError as exc:
                    raise MeshError(f"mesh signer key is not usable: {exc}") from exc
            bundle = sign_bundle(bundle, self.signer_keypair, key_id=self.signer_key_id)
        self.store.save_bundle(tenant_id=tenant_id, bundle=bundle)
        return bundle

    def retract(self, *, tenant_id: str, rule_id: str, approved_by: str) -> bool:
        """Retract an active promotion. The caller compiles the next bundle."""
        if not approved_by:
            raise MeshPromotionError("approved_by is required to retract a rule")
        removed = self.store.record_retraction(
            tenant_id=tenant_id, rule_id=rule_id, approved_by=approved_by, created_at=_iso(self._clock())
        )
        if not removed:
            raise MeshPromotionError("no active promotion with that rule_id")
        logger.info("mesh promotion retracted tenant=%s rule=%s", tenant_id, rule_id)
        return True

    # --- automatic promotion ------------------------------------------------------

    def set_auto_promotion(self, policy: AutoPromotionPolicy) -> None:
        self.auto_promotion = policy

    def disable_auto_promotion(self) -> None:
        """Engage the runtime kill switch: the next evaluation is a no-op."""
        self.auto_promotion = replace(self.auto_promotion, kill_switch=True)

    def _signer_is_current(self, at: datetime) -> tuple[bool, str]:
        """Whether a usable signing key exists *now*.

        A signer keypair is required to sign the next bundle. If a keyring is
        configured, its entry for the signer key id must also be trusted at
        ``at`` -- a retired or expired entry blocks automatic promotion even
        though the private key is still on disk.
        """
        if self.signer_keypair is None:
            return False, "no mesh signer key is configured"
        if self.signer_keyring is not None:
            try:
                self.signer_keyring.resolve(self.signer_key_id, at=at)
            except KeyringError as exc:
                return False, str(exc)
        return True, ""

    def _auto_decision(
        self,
        candidate: PromotionCandidate,
        *,
        policy: AutoPromotionPolicy,
        metrics: PromotionMetrics | None,
        outcome: str,
        reason: str,
        rule_id: str | None = None,
    ) -> dict[str, Any]:
        return {
            "tenant_id": candidate.tenant_id,
            "descriptor_hash": candidate.descriptor_hash,
            "behavior_hash": candidate.behavior_hash,
            "mode": policy.effective_mode,
            "outcome": outcome,
            "reason": reason,
            "rule_id": rule_id,
            "metrics": metrics.to_dict() if metrics is not None else None,
        }

    def _auto_audit(
        self,
        candidate: PromotionCandidate,
        *,
        policy: AutoPromotionPolicy,
        metrics: PromotionMetrics | None,
        event_type: str,
        rule_id: str | None,
        reason: str,
        now: datetime,
    ) -> None:
        self.store.audit_event(
            tenant_id=candidate.tenant_id,
            event_type=event_type,
            detail={
                "descriptor_hash": candidate.descriptor_hash,
                "behavior_hash": candidate.behavior_hash,
                "rule_id": rule_id,
                "reason": reason,
                "cluster_mode": candidate.cluster_mode,
                "cluster_threshold": round(candidate.cluster_threshold, 4),
                "reporter_count": candidate.reporter_count,
                "weighted_reporters": round(candidate.weighted_reporters, 4),
                "sources": list(candidate.sources),
                "metrics": metrics.to_dict() if metrics is not None else None,
                "thresholds": policy.to_dict(),
            },
            created_at=_iso(now),
        )

    def evaluate_auto_promotion(self, *, tenant_id: str, limit: int = 100) -> list[dict[str, Any]]:
        """Evaluate candidates under the auto-promotion policy.

        ``off`` (the default, and what the kill switch forces) returns nothing and
        writes nothing. ``shadow`` records metrics and an audit row but never
        promotes. ``enforce`` promotes only when every gate passes, and rolls an
        existing automatic rule back if its measured precision regressed.

        The gate, in order, refuses: ``contain``, widened (non-exact) clusters,
        advisory-only evidence, missing quorum, a signer key that is not current,
        too little observation volume, low precision, and a high false-positive
        rate. Corroboration reuses the control plane's existing quorum settings.
        """
        policy = self.auto_promotion
        if policy.effective_mode == "off":
            return []
        now = self._clock()
        decisions: list[dict[str, Any]] = []
        for candidate in self.candidates(tenant_id=tenant_id, limit=limit):
            decision = self._evaluate_auto_candidate(candidate, policy=policy, now=now)
            if decision is not None:
                decisions.append(decision)
        return decisions

    def _evaluate_auto_candidate(
        self,
        candidate: PromotionCandidate,
        *,
        policy: AutoPromotionPolicy,
        now: datetime,
    ) -> dict[str, Any] | None:
        if not candidate.behavior_hash:
            return None

        since = _iso(now - timedelta(days=self.decay_days))
        rows = self.store.promotion_label_rows(
            tenant_id=candidate.tenant_id,
            behavior_hash=candidate.behavior_hash,
            since_iso=since,
        )
        metrics = estimate_promotion_metrics(
            rows,
            tenant_id=candidate.tenant_id,
            behavior_hash=candidate.behavior_hash,
            updated_at=_iso(now),
        )
        self.store.record_promotion_metrics(
            tenant_id=metrics.tenant_id,
            behavior_hash=metrics.behavior_hash,
            samples=metrics.samples,
            true_positive=metrics.true_positive,
            false_positive=metrics.false_positive,
            precision=metrics.precision,
            updated_at=metrics.updated_at,
        )
        rule_id = rule_id_for(candidate.descriptor_hash, policy.action)

        # Regression rollback: an existing automatic rule for this cluster whose
        # measured precision/FP now fails the policy is retracted before any new
        # decision. Volume loss alone is not treated as a regression.
        regressed = [
            row
            for row in self.store.auto_promoted_rules(tenant_id=candidate.tenant_id)
            if (row.get("behavior_hash") or row["descriptor_hash"])
            == (candidate.behavior_hash or candidate.descriptor_hash)
        ]
        if regressed and metrics.samples and (
            metrics.precision < policy.min_precision
            or metrics.false_positive_rate > policy.max_fp_rate
        ):
            reason = (
                f"precision regression: precision {metrics.precision:.4f} < {policy.min_precision:.4f} "
                f"or false-positive rate {metrics.false_positive_rate:.4f} > {policy.max_fp_rate:.4f}"
            )
            for row in regressed:
                self.rollback_auto_promotion(
                    tenant_id=candidate.tenant_id,
                    rule_id=str(row["rule_id"]),
                    reason=reason,
                )
            return self._auto_decision(
                candidate,
                policy=policy,
                metrics=metrics,
                outcome="rolled_back",
                reason=reason,
                rule_id=str(regressed[0]["rule_id"]),
            )

        def refuse(reason: str) -> dict[str, Any]:
            return self._auto_decision(
                candidate, policy=policy, metrics=metrics, outcome="refused", reason=reason, rule_id=rule_id
            )

        if policy.action == "contain":
            return refuse("automatic promotion of contain is refused")
        if policy.action not in ("observe", "escalate"):
            return refuse(f"automatic promotion of action {policy.action!r} is refused")
        if candidate.cluster_mode != "exact":
            return refuse(
                f"widened {candidate.cluster_mode} cluster requires operator approval; automatic promotion is refused"
            )
        if not set(candidate.sources) & _STRONG_EVIDENCE:
            return refuse("advisory-only evidence requires operator approval")
        if (
            candidate.reporter_count < self.corroboration_min_reporters
            or candidate.weighted_reporters < self.corroboration_min_weight
        ):
            return refuse("corroboration quorum not met")
        signer_ok, signer_reason = self._signer_is_current(now)
        if not signer_ok:
            return refuse(f"mesh signer key is not current: {signer_reason}")
        if metrics.samples < policy.min_samples:
            return refuse(f"observation volume {metrics.samples} < min_samples {policy.min_samples}")
        if metrics.precision < policy.min_precision:
            return refuse(f"estimated precision {metrics.precision:.4f} < min_precision {policy.min_precision:.4f}")
        if metrics.false_positive_rate > policy.max_fp_rate:
            return refuse(
                f"false-positive rate {metrics.false_positive_rate:.4f} > max_fp_rate {policy.max_fp_rate:.4f}"
            )

        if policy.effective_mode == "shadow":
            self._auto_audit(
                candidate,
                policy=policy,
                metrics=metrics,
                event_type="auto_promote_shadow",
                rule_id=rule_id,
                reason="all thresholds met; shadow mode promoted nothing",
                now=now,
            )
            return self._auto_decision(
                candidate,
                policy=policy,
                metrics=metrics,
                outcome="would_promote",
                reason="all thresholds met; shadow mode promoted nothing",
                rule_id=rule_id,
            )

        try:
            rule = self.promote(
                tenant_id=candidate.tenant_id,
                descriptor_hash=candidate.descriptor_hash,
                approved_by=AUTO_PROMOTE_APPROVER,
                action=policy.action,
                severity=policy.severity,
                confidence=policy.confidence,
            )
        except MeshPromotionError as exc:
            return refuse(str(exc))
        self._auto_audit(
            candidate,
            policy=policy,
            metrics=metrics,
            event_type="auto_promote_promoted",
            rule_id=rule.rule_id,
            reason="all thresholds met",
            now=now,
        )
        return self._auto_decision(
            candidate,
            policy=policy,
            metrics=metrics,
            outcome="promoted",
            reason="all thresholds met",
            rule_id=rule.rule_id,
        )

    def rollback_auto_promotion(
        self,
        *,
        tenant_id: str,
        rule_id: str,
        reason: str,
        approved_by: str = AUTO_PROMOTE_ROLLBACK_APPROVER,
    ) -> bool:
        """Retract one *automatically* promoted rule and audit why.

        Operator promotions are refused: only a rule whose approver starts with
        ``automatic:`` can be rolled back here. The caller compiles the next
        bundle, exactly like the operator retraction path.
        """
        active = {row["rule_id"]: row for row in self.store.auto_promoted_rules(tenant_id=tenant_id)}
        if rule_id not in active:
            raise MeshPromotionError("no active automatic promotion with that rule_id")
        if not approved_by:
            raise MeshPromotionError("approved_by is required to roll back a rule")
        now = self._clock()
        if not self.store.record_retraction(
            tenant_id=tenant_id, rule_id=rule_id, approved_by=approved_by, created_at=_iso(now)
        ):
            raise MeshPromotionError("no active promotion with that rule_id")
        self.store.audit_event(
            tenant_id=tenant_id,
            event_type="auto_promote_rolled_back",
            detail={
                "rule_id": rule_id,
                "descriptor_hash": active[rule_id]["descriptor_hash"],
                "approved_by": approved_by,
                "reason": reason,
            },
            created_at=_iso(now),
        )
        logger.info("mesh automatic promotion rolled back tenant=%s rule=%s reason=%s", tenant_id, rule_id, reason)
        return True

    def latest_bundle(self, *, tenant_id: str) -> dict[str, Any] | None:
        return self.store.latest_bundle(tenant_id=tenant_id)

    def trusted_bundle_keys(self) -> Mapping[str, str] | MeshKeyring:
        if self.signer_keyring is not None:
            return self.signer_keyring
        if self.signer_keypair is None:
            return {}
        import base64

        return {self.signer_key_id: base64.b64encode(self.signer_keypair.public_bytes()).decode("ascii")}

    def trusted_global_bundle_keys(self) -> MeshKeyring | None:
        """The global trust root, or None. Never falls back to the tenant signer."""
        return self.global_signer_keyring

    def verify_global_bundle(
        self,
        bundle: ImmunityBundle,
        *,
        now: datetime | None = None,
        require_current_key: bool = True,
    ) -> BundleVerification:
        """Verify a GLOBAL bundle against the global root only.

        With no global keyring configured this refuses; it never borrows the
        tenant mesh keyring.
        """
        return verify_global_bundle(
            bundle,
            global_keyring=self.global_signer_keyring,
            now=now,
            require_current_key=require_current_key,
        )


__all__ = [
    "AUTO_PROMOTE_MODES",
    "AutoPromotionPolicy",
    "MeshControlPlane",
    "MeshError",
    "MeshPromotionError",
    "MeshRateLimitError",
    "MeshReplayError",
    "PromotionCandidate",
    "PromotionMetrics",
    "estimate_promotion_metrics",
]
