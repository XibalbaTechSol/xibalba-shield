"""Composition of immunity-bundle rules with the local cascade.

The mesh is **not** a tier. :func:`mesh_overlay` composes with whatever Tier 1
already decided:

- an existing ``deny``/``contain`` is never weakened;
- a mesh rule can only ``escalate`` or turn a would-be ``allow`` into ``log_only``;
- a mesh rule can never produce ``allow``;
- a bundle ``contain`` rule is applied as ``escalate`` in v1 (promotion refuses
  ``contain`` until measured false-positive rates exist).

:func:`bundle_facts` emits the OPA data document for
``data.shield.mesh.bundles.<bundle_id>``; :mod:`shield.immunity.opa` installs those
documents into OPA and the ``shield.mesh.overlay`` Rego package does the matching there.
The base policy pack stays hash-pinned and untouched: mesh facts are separate runtime
data, signed by the mesh trust domain, not files folded into the pack.
"""

from __future__ import annotations

import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Any

from ..schemas.antibody import BundleRule, ImmunityBundle
from ..schemas.events import MeshContext, PolicyDecision

_DECISION_SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
_SEVERITY_TO_DECISION = {
    "informational": "low",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def mesh_namespace(bundle: ImmunityBundle) -> str:
    """Rego data namespace for one bundle's facts: ``shield.mesh.bundles.<segment>``."""
    segment = re.sub(r"[^A-Za-z0-9_]", "_", bundle.bundle_id)
    return f"shield.mesh.bundles.{segment}"


def bundle_facts(bundle: ImmunityBundle) -> dict[str, Any]:
    """OPA data document for ``data.shield.mesh.bundles.<bundle_id>`` (facts only).

    No signature and no provenance: OPA matches content-free predicates, and the
    typed rule is resolved back from the verified bundle in Python.
    """
    return {
        "bundle_id": bundle.bundle_id,
        "version": int(bundle.version),
        "created_at": bundle.created_at,
        "expires_at": bundle.expires_at,
        "rules": {
            rule.rule_id: {
                "action": rule.action,
                "severity": rule.severity,
                "confidence": float(rule.confidence),
                "match": dict(rule.match),
            }
            for rule in bundle.rules
        },
    }


@dataclass(frozen=True)
class MeshRuleMatch:
    """A matched mesh rule plus the content-free context a Tier-3 escalation may carry.

    ``EventRouter(mesh_rule_provider=...)`` accepts either this or a bare
    :class:`BundleRule`; a bare rule is annotated with whatever context can be
    derived from the rule alone (no bundle id, unknown cluster mode).
    """

    rule: BundleRule
    context: MeshContext | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.rule, BundleRule):
            raise TypeError("mesh match rule must be a BundleRule")
        if self.context is not None and not isinstance(self.context, MeshContext):
            raise TypeError("mesh match context must be a MeshContext or None")


def mesh_context_for_rule(
    rule: BundleRule,
    *,
    bundle_id: str | None = None,
    cluster_mode: str = "unknown",
    bundle_retracted: bool = False,
    bundle_expired: bool = False,
) -> MeshContext:
    """Project one typed rule onto the content-free context vocabulary.

    Only fields already present on the bundle rule are read -- match classes and
    provenance counts -- so no event, process, agent or path data can reach it.
    """
    behavior_class = rule.match.get("behavior_class")
    return MeshContext(
        bundle_id=bundle_id,
        rule_id=rule.rule_id,
        behavior_class=behavior_class if isinstance(behavior_class, str) else None,
        reporter_count=int(rule.provenance.reporter_count),
        tenant_count=int(rule.provenance.tenants),
        sources=tuple(rule.provenance.sources),
        cluster_mode=cluster_mode,
        bundle_retracted=bundle_retracted,
        bundle_expired=bundle_expired,
    )


def bundle_exemplars(bundle: ImmunityBundle, *, limit: int = 6) -> tuple[str, ...]:
    """Class-level one-line examples for the Tier-2 SLM prompt, from one bundle.

    Every value comes from a schema-validated enum (``BundleRule.match``), so a line
    can never carry telemetry text. Sorted by rule id and capped: the same bundle
    always renders the same prompt fragments, and a huge bundle cannot flood the
    model's context.
    """
    lines: list[str] = []
    for rule in sorted(bundle.rules, key=lambda item: item.rule_id):
        match = rule.match
        parts: list[str] = []
        if "behavior_class" in match:
            parts.append(f"behavior_class={match['behavior_class']}")
        for key in ("capabilities_all", "target_classes_all"):
            if key in match:
                parts.append(f"{key}={','.join(str(value) for value in match[key])}")
        for key in ("agent_kind", "tool_class", "taint_source", "taint_sink", "dest_class"):
            if key in match:
                parts.append(f"{key}={match[key]}")
        parts.append(f"action={rule.action}")
        parts.append(f"severity={rule.severity}")
        lines.append("; ".join(parts))
    return tuple(lines[: max(0, int(limit))])


def mesh_overlay(base: PolicyDecision, rule: BundleRule) -> PolicyDecision:
    """Return a copy of ``base`` adjusted by one mesh rule, never weakened.

    The returned decision keeps the base ``rule`` reference and ``tier``: the mesh
    contributes evidence, not a new decision tier.
    """
    out = deepcopy(base)
    out.decision.evidence.append(f"mesh rule {rule.rule_id}: {rule.action} ({rule.severity})")

    if out.decision.action in ("deny", "contain"):
        return out

    if rule.action == "observe":
        if out.decision.action == "allow":
            out.decision.action = "log_only"
            out.decision.reason = f"MESH_OBSERVE: {out.decision.reason}"
    elif rule.action == "contain":
        # v1 never introduces containment through the mesh; escalate instead.
        out.decision.action = "escalate"
        out.decision.reason = f"MESH_CONTAIN_DEFERRED({rule.rule_id}): {out.decision.reason}"
    else:
        out.decision.action = "escalate"
        out.decision.reason = f"MESH_ESCALATE({rule.rule_id}): {out.decision.reason}"

    mapped = _SEVERITY_TO_DECISION.get(rule.severity, "low")
    if _DECISION_SEVERITY_RANK.get(mapped, 0) > _DECISION_SEVERITY_RANK.get(out.decision.severity, 0):
        out.decision.severity = mapped
    return out


__all__ = [
    "MeshRuleMatch",
    "bundle_exemplars",
    "bundle_facts",
    "mesh_context_for_rule",
    "mesh_namespace",
    "mesh_overlay",
]
