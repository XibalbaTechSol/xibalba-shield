"""Projection of Shield Mesh records onto the unified Xibalba ontology (``xb:``; v0.7 pin).

The ontology is owned by ``xibalba-ontology``; Shield must not mint new ``xb:`` terms.
This module only *reuses* existing terms:

- subject/identity (v0.6 axis, current in v0.7): ``xb:Agent``, ``xb:Subject``, ``xb:Identity``,
  ``xb:hasSubject``, ``xb:activeIdentity``, ``xb:identityDid``, ``xb:currentDid``,
  ``xb:didClass`` (``xb:SubjectId`` / ``xb:LegacyKeyId``);
- principal/control: ``xb:Principal``, ``xb:controlledBy``, ``xb:actsFor``;
- instance and placement: ``xb:AgentInstance``, ``xb:instanceOf``, ``xb:runsOn``,
  ``xb:deploymentScope``, ``xb:Host``;
- fleet membership: ``xb:FleetMembership``, ``xb:memberAgent``, ``xb:memberOf``,
  ``xb:registrationState``, ``xb:observedOn``, ``xb:assertedBy``, ``xb:livenessState``;
- account/workspace: ``xb:Account``, ``xb:represents``, ``xb:AccountMembership``,
  ``xb:membershipAccount``, ``xb:membershipTenant``, ``xb:membershipRole``,
  ``xb:Workspace``, ``xb:workspaceOf``;
- the antibody record as an episodic memory with the five axes:
  ``xb:EpisodicMemory``, ``xb:ownedBy``, ``xb:epistemicClass``,
  ``xb:lifecycleStatus``, ``xb:visibilityScope``, ``xb:contentHash``,
  ``xb:hasBitemporalInterval``, ``xb:BitemporalInterval``, ``xb:txFrom``,
  ``xb:validFrom``;
- policy semantics: ``xb:ActionClass`` (``Read``/``Escalate``/``Execute``) and
  ``xb:ControlZone`` (``GreenZone``/``YellowZone``/``RedZone``).

Mesh-specific vocabulary (``behavior_class``, capability classes, bundle rules)
stays Shield-internal until the ontology owner extends the shared model. The DID
binding stays endpoint-side: the mesh-side record never asserts ``xb:did`` for a
pseudonymous reporter.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Iterable

from ..schemas.antibody import Antibody, ImmunityBundle

XB = "https://ontology.xibalba.solutions/ns#"
XBI = "https://ontology.xibalba.solutions/instances#"
RDF_TYPE = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type"
PROV_ATTRIBUTED_TO = "http://www.w3.org/ns/prov#wasAttributedTo"

# Every `xb:` term this module is allowed to use. New terms require a change in
# xibalba-ontology first, not a change here.
TERMS: frozenset[str] = frozenset(
    {
        # actors and identity
        "Agent",
        "SoftwareAgent",
        "Device",
        "Tenant",
        "Host",
        "FleetMembership",
        "Subject",
        "Identity",
        "hasSubject",
        "activeIdentity",
        "identityDid",
        "currentDid",
        "Principal",
        "controlledBy",
        "actsFor",
        "AgentInstance",
        "instanceOf",
        "didClass",
        "DidClass",
        "SubjectId",
        "LegacyKeyId",
        "runsOn",
        "deploymentScope",
        "DedicatedLocal",
        "SharedCloud",
        "registrationState",
        "observedOn",
        "assertedBy",
        "livenessState",
        "LivenessState",
        "LivenessActive",
        "LivenessIdle",
        "LivenessEnforcing",
        "LivenessQuarantined",
        "LivenessUnknown",
        "memberAgent",
        "memberOf",
        "Registered",
        "hostName",
        # account / workspace
        "Account",
        "represents",
        "AccountMembership",
        "membershipAccount",
        "membershipTenant",
        "membershipRole",
        "OperatorRole",
        "Workspace",
        "workspaceOf",
        # memory record and axes
        "EpisodicMemory",
        "ownedBy",
        "epistemicClass",
        "lifecycleStatus",
        "visibilityScope",
        "contentHash",
        "hasBitemporalInterval",
        "BitemporalInterval",
        "txFrom",
        "validFrom",
        "EpistemicObservation",
        "EpistemicInference",
        "LifecycleActive",
        "VisibilityPrivate",
        "VisibilityTenant",
        "VisibilityShared",
        # policy semantics
        "ActionClass",
        "Read",
        "Escalate",
        "Execute",
        "ControlZone",
        "GreenZone",
        "YellowZone",
        "RedZone",
    }
)

_VISIBILITY_BY_CONSENT = {
    "local_only": "VisibilityPrivate",
    "tenant_shared": "VisibilityTenant",
    "global_anonymized": "VisibilityShared",
}
_ACTION_CLASS_BY_RULE = {"observe": "Read", "escalate": "Escalate", "contain": "Execute"}
_CONTROL_ZONE_BY_SEVERITY = {
    "informational": "GreenZone",
    "low": "GreenZone",
    "medium": "YellowZone",
    "high": "RedZone",
    "critical": "RedZone",
}

# v0.5 fleet/control axis. A membership must name the evidence that asserted it,
# not just the UI surface that displayed it.
ASSERTION_SOURCES_V05: tuple[str, ...] = (
    "local-control-plane",
    "oracle-directory",
    "shield-store",
    "cortex-roster",
    "userapi-ownership",
)
_LIVENESS_STATES = {
    "active": "LivenessActive",
    "idle": "LivenessIdle",
    "enforcing": "LivenessEnforcing",
    "quarantined": "LivenessQuarantined",
    "unknown": "LivenessUnknown",
}
_SUBJECT_DID_PREFIX = "did:integrity:agent:"


def xb(local: str) -> str:
    if local not in TERMS:
        raise ValueError(f"{local!r} is not an allowlisted unified-ontology term")
    return f"{XB}{local}"


@dataclass(frozen=True)
class Triple:
    subject: str
    predicate: str
    object: str
    object_is_literal: bool = False

    def to_turtle(self) -> str:
        obj = json.dumps(self.object) if self.object_is_literal else f"<{self.object}>"
        return f"<{self.subject}> <{self.predicate}> {obj} ."


def to_turtle(triples: Iterable[Triple]) -> str:
    lines = [triple.to_turtle() for triple in triples]
    return "\n".join(lines) + ("\n" if lines else "")


def tenant_iri(tenant_id: str) -> str:
    value = str(tenant_id or "").strip()
    if not value or "/" in value or "#" in value:
        raise ValueError("tenant_id must be a non-empty token without '/' or '#'")
    return f"{XBI}tenant/{value}"


def did_class_for(did: str) -> str:
    """DID trust model (v0.6 axis, current in v0.7): durable subject vs key pointer.

    ``did:integrity:agent:<base32>`` is a subject that survives rotation;
    ``did:integrity:<hex>`` is a key pointer and is never silently promoted.
    """
    return xb("SubjectId") if str(did).startswith(_SUBJECT_DID_PREFIX) else xb("LegacyKeyId")


def visibility_scope_for_consent(consent_scope: str) -> str:
    local = _VISIBILITY_BY_CONSENT.get(str(consent_scope))
    if local is None:
        raise ValueError(f"unknown consent scope {consent_scope!r}")
    return xb(local)


def epistemic_class_for_sources(evidence_sources: Iterable[str]) -> str:
    """SLM-only evidence is an inference; anything corroborated by a deterministic
    tier or an operator is an observation."""
    sources = set(evidence_sources)
    if sources and sources <= {"tier2_advisory"}:
        return xb("EpistemicInference")
    return xb("EpistemicObservation")


def action_class_for_rule(action: str) -> str:
    local = _ACTION_CLASS_BY_RULE.get(str(action))
    if local is None:
        raise ValueError(f"unknown bundle rule action {action!r}")
    return xb(local)


def control_zone_for_severity(severity: str) -> str:
    local = _CONTROL_ZONE_BY_SEVERITY.get(str(severity))
    if local is None:
        raise ValueError(f"unknown severity {severity!r}")
    return xb(local)


def actor_class_for_agent_kind(kind: str) -> str:
    """Shield's agent kinds are internal *roles*; the ontology actor class is
    always a software agent (or a device shipper)."""
    return xb("Device") if str(kind) == "device" else xb("SoftwareAgent")


def fleet_membership_triples(
    *,
    agent_did: str,
    tenant_id: str,
    surface: str = "shield",
    host_name: str | None = None,
    deployment_scope: str | None = None,
    registration_state: str = "Registered",
    asserted_by: str = "oracle-directory",
    liveness_state: str | None = None,
    did_class: str | None = None,
) -> list[Triple]:
    """Project one agent into the ontology's fleet shape (mirrors
    ``shield/build_fleet_snapshot.py`` but emits triples instead of a TTL file).

    v0.5 requires a DID class and an assertion source on every membership;
    ``livenessState`` is optional because absence means unknown, never active.
    """
    did = str(agent_did or "")
    if not did.startswith("did:"):
        raise ValueError("agent_did must be a DID")
    if asserted_by not in ASSERTION_SOURCES_V05:
        raise ValueError(f"asserted_by must be one of {ASSERTION_SOURCES_V05}")
    if liveness_state is not None and liveness_state not in _LIVENESS_STATES:
        raise ValueError(f"liveness_state must be one of {tuple(_LIVENESS_STATES)}")
    resolved_class = did_class or did_class_for(did)
    if resolved_class not in (xb("SubjectId"), xb("LegacyKeyId")):
        raise ValueError("did_class must be xb:SubjectId or xb:LegacyKeyId")

    tenant = tenant_iri(tenant_id)
    membership = f"{XBI}membership/{surface}/{hashlib.sha256(did.encode('utf-8')).hexdigest()[:16]}"
    tail = hashlib.sha256(did.encode("utf-8")).hexdigest()[:16]
    subject = f"{XBI}subject/{tail}"
    identity = f"{XBI}identity/{tail}"
    triples = [
        Triple(did, RDF_TYPE, xb("Agent")),
        Triple(subject, RDF_TYPE, xb("Subject")),
        Triple(did, xb("hasSubject"), subject),
        Triple(identity, RDF_TYPE, xb("Identity")),
        Triple(identity, xb("hasSubject"), subject),
        Triple(identity, xb("identityDid"), did, object_is_literal=True),
        Triple(identity, xb("didClass"), resolved_class),
        Triple(did, xb("activeIdentity"), identity),
        Triple(did, xb("currentDid"), did, object_is_literal=True),
        Triple(membership, RDF_TYPE, xb("FleetMembership")),
        Triple(membership, xb("memberAgent"), did),
        Triple(membership, xb("memberOf"), tenant),
        Triple(membership, xb("registrationState"), xb(registration_state)),
        Triple(membership, xb("observedOn"), surface, object_is_literal=True),
        Triple(membership, xb("assertedBy"), asserted_by, object_is_literal=True),
    ]
    if liveness_state is not None:
        triples.append(Triple(membership, xb("livenessState"), xb(_LIVENESS_STATES[liveness_state])))
    if host_name:
        host = f"{XBI}host/{str(host_name).strip().replace(' ', '-').lower()}"
        instance = f"{XBI}instance/{tail}"
        triples.extend(
            [
                Triple(host, RDF_TYPE, xb("Host")),
                Triple(host, xb("hostName"), str(host_name), object_is_literal=True),
                Triple(instance, RDF_TYPE, xb("AgentInstance")),
                Triple(instance, xb("instanceOf"), did),
                Triple(instance, xb("runsOn"), host),
            ]
        )
        if deployment_scope:
            triples.append(Triple(instance, xb("deploymentScope"), xb(deployment_scope)))
    elif deployment_scope:
        # deploymentScope is also allowed on the durable agent when no
        # running instance is known.
        triples.append(Triple(did, xb("deploymentScope"), xb(deployment_scope)))
    return triples


def memory_record_triples(
    antibody: Antibody,
    *,
    tenant_id: str,
    received_at: str,
    record_iri: str | None = None,
) -> list[Triple]:
    """Project an antibody as an ``xb:EpisodicMemory`` with the five axes.

    Deliberately asserts no agent DID: ``reporter_id`` is a keyed pseudonym and the
    DID binding stays on the endpoint.
    """
    record = record_iri or f"{XBI}shield/mesh/antibody/{antibody.antibody_id()}"
    interval = f"{record}#interval"
    reporter = f"{XBI}shield/mesh/reporter/{antibody.reporter_id}"
    return [
        Triple(record, RDF_TYPE, xb("EpisodicMemory")),
        Triple(record, xb("ownedBy"), tenant_iri(tenant_id)),
        Triple(record, xb("epistemicClass"), epistemic_class_for_sources(antibody.evidence_sources)),
        Triple(record, xb("lifecycleStatus"), xb("LifecycleActive")),
        Triple(record, xb("visibilityScope"), visibility_scope_for_consent(antibody.consent_scope)),
        Triple(record, xb("contentHash"), f"sha256:{antibody.descriptor.descriptor_hash()}", object_is_literal=True),
        Triple(record, xb("hasBitemporalInterval"), interval),
        Triple(interval, RDF_TYPE, xb("BitemporalInterval")),
        Triple(interval, xb("txFrom"), str(received_at), object_is_literal=True),
        Triple(interval, xb("validFrom"), antibody.created_at, object_is_literal=True),
        Triple(record, PROV_ATTRIBUTED_TO, reporter),
    ]


def bundle_semantics(bundle: ImmunityBundle) -> dict[str, dict[str, str]]:
    """Ontology mappings for each bundle rule (Shield-internal rule ids kept)."""
    return {
        rule.rule_id: {
            "action_class": action_class_for_rule(rule.action),
            "control_zone": control_zone_for_severity(rule.severity),
        }
        for rule in bundle.rules
    }


__all__ = [
    "PROV_ATTRIBUTED_TO",
    "RDF_TYPE",
    "TERMS",
    "Triple",
    "XB",
    "XBI",
    "action_class_for_rule",
    "actor_class_for_agent_kind",
    "bundle_semantics",
    "control_zone_for_severity",
    "epistemic_class_for_sources",
    "fleet_membership_triples",
    "memory_record_triples",
    "tenant_iri",
    "to_turtle",
    "visibility_scope_for_consent",
    "xb",
]
