"""Install verified mesh facts into OPA and read the matched rule back.

This is the OPA half of the mesh's Tier-1 path. ``shield.immunity.policy.bundle_facts``
already produced the data document; this module is what actually puts it in front of the
enforcement engine:

- ``data.shield.mesh.bundles.<bundle_id>`` -- one fact document per accepted bundle,
  written through OPA's data API and pruned when a bundle is retracted or superseded.
- ``shield.mesh.overlay`` -- a Rego package (``shield/immunity/rego/mesh_overlay.rego``)
  that matches a content-free descriptor against those facts and returns the winning
  rule.

The split matters: OPA decides *which* rule matched, and
``shield.immunity.policy.mesh_overlay`` still owns the precedence invariants (never
weaken deny/contain, never produce allow, defer contain to escalate). The facts are
installed only from bundles the endpoint already verified and accepted -- this module
does not verify signatures, and it never sees raw telemetry.

Failure posture: every transport/HTTP/parse failure raises :class:`MeshOpaError`. The
router already treats a broken mesh provider as "keep the Tier-1 decision", so the mesh
can never turn an OPA outage into an allow or a crash.
"""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from ..schemas.antibody import CLUSTER_MODES, BundleRule, ImmunityBundle, MeshContext
from ..transport_security import secure_urlopen
from .policy import MeshRuleMatch, bundle_facts, mesh_context_for_rule, mesh_namespace

#: Policy id OPA stores the overlay under. It deliberately does not share the
#: ``integrity-pack/`` prefix ``OpaClient.install`` owns, so reinstalling the base pack
#: never deletes the mesh overlay.
MESH_POLICY_ID = "shield-mesh/overlay.rego"

#: Base-data root. Facts live under it, one document per bundle id segment.
MESH_DATA_ROOT = ("shield", "mesh", "bundles")

OVERLAY_REGO_PATH = Path(__file__).resolve().parent / "rego" / "mesh_overlay.rego"

_HTTP_ERROR_BODY_LIMIT = 2000


class MeshOpaError(RuntimeError):
    """OPA could not be driven to the state the mesh needs. Never fatal to Tier 1."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class MeshOpaMatch:
    """The rule OPA selected. Facts only -- the typed rule comes from the bundle."""

    bundle_id: str
    rule_id: str
    action: str
    severity: str
    confidence: float

    @classmethod
    def from_document(cls, raw: Mapping[str, Any]) -> "MeshOpaMatch":
        return cls(
            bundle_id=str(raw.get("bundle_id") or ""),
            rule_id=str(raw.get("rule_id") or ""),
            action=str(raw.get("action") or ""),
            severity=str(raw.get("severity") or ""),
            confidence=float(raw.get("confidence") or 0.0),
        )


def overlay_rego() -> str:
    """The overlay module source. Read once per install; shipped as package data."""
    return OVERLAY_REGO_PATH.read_text(encoding="utf-8")


class MeshOpaPolicy:
    """Push accepted bundle facts to OPA and query the overlay.

    ``install`` is atomic from the caller's point of view: on any failure it drops its
    rule index and raises, so a later ``provider()`` call matches nothing rather than
    returning a rule whose fact may no longer be in OPA.
    """

    def __init__(self, opa_url: str, *, timeout_seconds: float = 2.0):
        base = str(opa_url).strip().rstrip("/")
        if not base.startswith(("http://", "https://")):
            raise ValueError("opa_url must be http(s)")
        if float(timeout_seconds) <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.opa_url = base
        self.timeout_seconds = float(timeout_seconds)
        self._lock = threading.Lock()
        self._rules: dict[tuple[str, str], BundleRule] = {}
        self._installed: frozenset[str] = frozenset()
        # Bundle metadata for context annotation: the accepted documents themselves
        # (never event data) and bundle ids an operator has since retracted.
        self._bundles: dict[str, ImmunityBundle] = {}
        self._retracted: set[str] = set()

    # ------------------------------------------------------------------ transport ---

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        *,
        content_type: str = "application/json",
    ) -> Any:
        request = urllib.request.Request(self.opa_url + path, data=body, method=method)
        if body is not None:
            request.add_header("Content-Type", content_type)
        try:
            # secure_urlopen: transport policy + no redirects + no env proxies.
            with secure_urlopen(request, timeout=self.timeout_seconds, purpose="OPA mesh policy") as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                detail = exc.read().decode("utf-8", "replace").strip()
            except (OSError, ValueError):
                pass
            raise MeshOpaError("MESH_OPA_HTTP_ERROR", f"{method} {path} returned {exc.code}: {detail[:_HTTP_ERROR_BODY_LIMIT]}") from exc
        except (urllib.error.URLError, OSError) as exc:
            raise MeshOpaError("MESH_OPA_UNAVAILABLE", f"{method} {path}: {exc}") from exc
        except ValueError as exc:
            # shield.transport_security refused the URL (e.g. plain http off loopback in prod).
            raise MeshOpaError("MESH_OPA_INSECURE_TRANSPORT", f"{method} {path}: {exc}") from exc
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except ValueError as exc:
            raise MeshOpaError("MESH_OPA_MALFORMED_RESPONSE", f"{method} {path} returned non-JSON") from exc

    def _data_path(self, segment: str | None = None) -> str:
        parts = MESH_DATA_ROOT if segment is None else (*MESH_DATA_ROOT, segment)
        return "/v1/data/" + "/".join(parts)

    # -------------------------------------------------------------------- install ---

    def install(self, bundles: Iterable[ImmunityBundle]) -> None:
        """Replace OPA's mesh facts with exactly ``bundles``.

        Callers pass bundles that already passed signature, tenant and expiry
        verification (``shield.immunity.bundle.verify_bundle`` /
        ``BundleCache.install``). Validating them again here would duplicate that
        trust decision, not strengthen it.
        """
        indexed: dict[str, tuple[ImmunityBundle, dict[str, BundleRule]]] = {}
        for bundle in bundles:
            segment = _segment(bundle)
            if segment in indexed:
                raise ValueError(f"duplicate mesh bundle id {bundle.bundle_id!r}")
            indexed[segment] = (bundle, {rule.rule_id: rule for rule in bundle.rules})

        with self._lock:
            self._rules = {}
            self._installed = frozenset()
            self._bundles = {}
            self._request("PUT", f"/v1/policies/{MESH_POLICY_ID}", overlay_rego().encode("utf-8"), content_type="text/plain")

            existing = self._request("GET", self._data_path())
            current = existing.get("result") if isinstance(existing, dict) else None
            stale = sorted(set(current or {}) - set(indexed))
            for segment in stale:
                self._request("DELETE", self._data_path(segment))
            for segment, (bundle, _rules) in indexed.items():
                body = json.dumps(bundle_facts(bundle), sort_keys=True).encode("utf-8")
                self._request("PUT", self._data_path(segment), body)

            rules = {
                (segment, rule_id): rule
                for segment, (_bundle, bundle_rules) in indexed.items()
                for rule_id, rule in bundle_rules.items()
            }
            self._rules = rules
            self._installed = frozenset(bundle.bundle_id for bundle, _rules in indexed.values())
            # Keyed by OPA data segment: that is what a MeshOpaMatch reports, and it is
            # the sanitized form of the bundle id, not the canonical id itself.
            self._bundles = {segment: bundle for segment, (bundle, _rules) in indexed.items()}

    def clear(self) -> None:
        """Remove every installed fact document (the overlay itself stays)."""
        self.install(())

    @property
    def installed_bundle_ids(self) -> frozenset[str]:
        """Bundle ids whose facts are currently installed in OPA."""
        return self._installed

    # ---------------------------------------------------------------------- match ---

    def match(self, descriptor: Mapping[str, Any]) -> MeshOpaMatch | None:
        """Ask OPA which rule matches ``descriptor``, or None. Raises on OPA failure."""
        body = json.dumps({"input": dict(descriptor)}, sort_keys=True).encode("utf-8")
        response = self._request("POST", "/v1/data/shield/mesh/overlay/rule", body)
        result = response.get("result") if isinstance(response, dict) else None
        if not isinstance(result, Mapping):
            return None
        return MeshOpaMatch.from_document(result)

    def rule(self, match: MeshOpaMatch | None) -> BundleRule | None:
        """Resolve an OPA match back to the typed rule from the accepted bundle."""
        if match is None:
            return None
        return self._rules.get((match.bundle_id, match.rule_id))

    def mark_retracted(self, bundle_id: str) -> None:
        """Note that ``bundle_id`` was retracted after it was installed.

        Retraction normally republishes and reinstalls the bundle set, which
        removes the fact document and therefore the match itself. This exists for
        the window where a caller still holds an old match and wants the
        annotation to say the source bundle is no longer authoritative.
        """
        with self._lock:
            self._retracted.add(str(bundle_id))

    def context_for(
        self,
        match: MeshOpaMatch,
        rule: BundleRule,
        *,
        cluster_mode: str = "exact",
        now: datetime | None = None,
    ) -> MeshContext:
        """Content-free herd context for one matched rule. Annotation only.

        Reads only the accepted bundle document and the typed rule: no event,
        process, agent or identifier data enters the result. An unparseable
        expiry is reported as expired (fail-closed for annotation honesty).
        """
        with self._lock:
            bundle = self._bundles.get(match.bundle_id)
            canonical_id = bundle.bundle_id if bundle is not None else None
            retracted = canonical_id is not None and canonical_id in self._retracted
        expired = False
        if bundle is not None:
            try:
                expires = datetime.fromisoformat(bundle.expires_at.replace("Z", "+00:00")).astimezone(timezone.utc)
                expired = expires <= (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
            except (TypeError, ValueError):
                expired = True
        return mesh_context_for_rule(
            rule,
            # A segment that resolves to no accepted bundle stays unnamed rather than
            # leaking the sanitized OPA path as if it were a bundle id.
            bundle_id=canonical_id,
            cluster_mode=cluster_mode,
            bundle_retracted=retracted,
            bundle_expired=expired,
        )

    def provider(
        self,
        descriptor_for: Callable[[Any], Mapping[str, Any] | None],
    ) -> "MeshRuleProvider":
        """Adapter for ``EventRouter(mesh_rule_provider=...)``."""
        return MeshRuleProvider(self, descriptor_for)


class MeshRuleProvider:
    """Turn an event into the matched :class:`BundleRule`, or None.

    ``descriptor_for`` is the caller's descriptor compiler (usually
    ``DescriptorCompiler(...).compile`` wrapped to return ``descriptor.to_dict()``).
    A descriptor that cannot be compiled means no mesh rule -- never a guess.
    """

    def __init__(
        self,
        policy: MeshOpaPolicy,
        descriptor_for: Callable[[Any], Mapping[str, Any] | None],
        *,
        cluster_mode: str = "exact",
    ):
        if cluster_mode not in CLUSTER_MODES:
            raise ValueError(f"cluster_mode must be one of {CLUSTER_MODES}")
        self.policy = policy
        self._descriptor_for = descriptor_for
        # The OPA overlay matches a rule's declared criteria exactly; fuzzy token
        # matching stays in Python and is off by default. A caller using it labels
        # the context rather than having the provider guess.
        self.cluster_mode = cluster_mode

    def __call__(self, event: Any) -> MeshRuleMatch | None:
        descriptor = self._descriptor_for(event)
        if descriptor is None:
            return None
        match = self.policy.match(descriptor)
        rule = self.policy.rule(match)
        if match is None or rule is None:
            return None
        return MeshRuleMatch(rule, self.policy.context_for(match, rule, cluster_mode=self.cluster_mode))


def _segment(bundle: ImmunityBundle) -> str:
    """OPA data segment for a bundle: the last component of its mesh namespace."""
    namespace = mesh_namespace(bundle)
    return namespace.rsplit(".", 1)[-1]


__all__ = [
    "MESH_DATA_ROOT",
    "MESH_POLICY_ID",
    "MeshOpaError",
    "MeshOpaMatch",
    "MeshOpaPolicy",
    "MeshRuleProvider",
    "overlay_rego",
]
