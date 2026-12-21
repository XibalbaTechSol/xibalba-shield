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
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from ..immunity.antibody import verify_antibody_signature
from ..immunity.bundle import bundle_id_for, rule_id_for, sign_bundle
from ..immunity.keyring import KeyringError, MeshKeyring
from ..schemas.antibody import Antibody, BundleProvenance, BundleRule, ImmunityBundle
from .mesh_store import MeshStore

logger = logging.getLogger("shield.backend.mesh")

_STRONG_EVIDENCE = frozenset({"tier1", "tier3", "operator"})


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

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "descriptor_hash": self.descriptor_hash,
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
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.store = store
        self.trusted_reporter_keys = dict(trusted_reporter_keys or {})
        self.corroboration_min_reporters = max(1, int(corroboration_min_reporters))
        self.corroboration_min_weight = max(0.0, float(corroboration_min_weight))
        self.decay_days = max(1, int(decay_days))
        self.max_antibodies_per_reporter_per_hour = max(1, int(max_antibodies_per_reporter_per_hour))
        self.bundle_ttl_days = max(1, int(bundle_ttl_days))
        self.signer_keypair = signer_keypair
        self.signer_key_id = signer_key_id
        self.signer_keyring = signer_keyring
        self._clock = clock or _utcnow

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

    def _rows(self, *, tenant_id: str, descriptor_hash: str) -> list[dict[str, Any]]:
        since = _iso(self._clock() - timedelta(days=self.decay_days))
        return self.store.corroboration_rows(tenant_id=tenant_id, descriptor_hash=descriptor_hash, since_iso=since)

    def _candidate(self, *, tenant_id: str, descriptor_hash: str) -> PromotionCandidate:
        rows = self._rows(tenant_id=tenant_id, descriptor_hash=descriptor_hash)
        reporters = {str(row["reporter_id"]) for row in rows}
        weighted = sum(float(row["trust_weight"]) for row in rows)
        sources = sorted(
            {
                source
                for row in rows
                for source in str(row["evidence_sources"]).split(",")
                if source
            }
        )
        antibody_ids = sorted(
            {
                antibody_id
                for row in rows
                for antibody_id in str(row["antibody_ids"]).split(",")
                if antibody_id
            }
        )
        descriptor: Mapping[str, Any] = json.loads(str(rows[0]["descriptor_json"])) if rows else {}
        label = str(rows[0]["label"]) if rows else ""

        quorum = len(reporters) >= self.corroboration_min_reporters and weighted >= self.corroboration_min_weight
        if not quorum:
            eligible, reason = False, "insufficient corroboration"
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
        )

    def corroboration(self, *, tenant_id: str, descriptor_hash: str) -> dict[str, Any]:
        candidate = self._candidate(tenant_id=tenant_id, descriptor_hash=descriptor_hash)
        return {
            "descriptor_hash": descriptor_hash,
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

        rule = BundleRule(
            rule_id=rule_id_for(descriptor_hash, action),
            match=match,
            action=action,
            severity=severity,
            confidence=min(1.0, max(0.0, float(confidence))),
            provenance=BundleProvenance(
                antibody_ids=candidate.antibody_ids,
                reporter_count=candidate.reporter_count,
                tenants=1,
                sources=tuple(candidate.sources) or ("tier2_advisory",),
            ),
        )
        self.store.record_promotion(
            tenant_id=tenant_id,
            descriptor_hash=descriptor_hash,
            rule=rule,
            approved_by=approved_by or "automatic:strong-evidence",
            created_at=_iso(self._clock()),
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

    def latest_bundle(self, *, tenant_id: str) -> dict[str, Any] | None:
        return self.store.latest_bundle(tenant_id=tenant_id)

    def trusted_bundle_keys(self) -> Mapping[str, str] | MeshKeyring:
        if self.signer_keyring is not None:
            return self.signer_keyring
        if self.signer_keypair is None:
            return {}
        import base64

        return {self.signer_key_id: base64.b64encode(self.signer_keypair.public_bytes()).decode("ascii")}


__all__ = [
    "MeshControlPlane",
    "MeshError",
    "MeshPromotionError",
    "MeshRateLimitError",
    "MeshReplayError",
    "PromotionCandidate",
]
