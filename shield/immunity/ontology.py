"""Projection of Shield Mesh records onto the unified Xibalba ontology (``xb:``; v0.8 pin).

The ontology is owned by ``xibalba-ontology``; Shield must not mint new ``xb:`` terms.
Fleet/mesh projections delegate to the canonical ``xibalba_ontology.adapters``
(``membership_to_graph``, ``antibody_to_graph``, ``bundle_to_graph``); this module
keeps the Shield-side contracts (content-free mesh records, pseudonymous reporter,
bitemporal received/created stamps) as thin wrappers around them. Terms reused:

- subject/identity (v0.8: an Agent *is* its Subject): ``xb:Agent``, ``xb:Subject``,
  ``xb:Identity``, ``xb:hasSubject``, ``xb:hasIdentity``, ``xb:activeIdentity``,
  ``xb:identityDid``, ``xb:currentDid``, ``xb:didClass``
  (``xb:DidClassSubject`` / ``xb:DidClassKey``);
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
is first-class in the ontology since v0.8 (``ontology/immunity.ttl``); Shield's
schema remains the content-free source. The DID binding stays endpoint-side: the
mesh-side record never asserts a DID for a pseudonymous reporter.
"""

from __future__ import annotations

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
        "hasIdentity",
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
        "DidClassSubject",
        "DidClassKey",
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
        "RegistrationStateRegistered",
        "RegistrationStatePendingVerification",
        "RegistrationStateExpired",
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
        # immunity mesh (v0.8 first-class vocabulary; emitted via the canonical
        # antibody_to_graph / bundle_to_graph adapters)
        "Antibody",
        "antibodyDescriptor",
        "antibodyLabel",
        "AntibodyLabelMalicious",
        "antibodyNonce",
        "BehaviorDescriptor",
        "behaviorClass",
        "BehaviorClassReverseShell",
        "hasCapability",
        "CapabilityNetworkEgress",
        "CapabilitySpawnShell",
        "hasTargetClass",
        "TargetClassSystemBinary",
        "hasLineageToken",
        "LineageTokenAgentRuntime",
        "LineageTokenChild",
        "LineageTokenShell",
        "flowDirection",
        "flowDestClass",
        "flowPortClass",
        "descriptorAgentKind",
        "descriptorToolClass",
        "descriptorModelClass",
        "taintSource",
        "taintSink",
        "slmConfidence",
        "descriptorSaltId",
        "descriptorKMin",
        "evidenceSource",
        "EvidenceSourceTier1",
        "decisionAction",
        "DecisionActionContain",
        "decisionTier",
        "DecisionTierTier1",
        "decisionRuleId",
        "reporterId",
        "meshConsentScope",
        "MeshConsentScopeTenantShared",
        "ImmunityBundle",
        "bundleId",
        "bundleVersion",
        "bundleExpiresAt",
        "hasBundleRule",
        "BundleRule",
        "ruleId",
        "ruleAction",
        "ruleSeverity",
        "SeverityMedium",
        "ruleConfidence",
        "ruleMatchBehaviorClass",
        "ruleProvenance",
        "BundleProvenance",
        "provenanceAntibodyId",
        "provenanceReporterCount",
        "provenanceTenantCount",
        "provenanceSource",
        # remaining canonical mesh individuals an adapter may emit for other
        # valid Shield records (same immunity.ttl vocabulary)
        "AntibodyLabelSuspicious",
        "AntibodyLabelBenign",
        "EvidenceSourceTier2Advisory",
        "EvidenceSourceTier3",
        "EvidenceSourceOperator",
        "EvidenceSourceEdr",
        "DecisionActionAllow",
        "DecisionActionDeny",
        "DecisionActionEscalate",
        "DecisionActionLogOnly",
        "DecisionTierTier2",
        "DecisionTierTier2Unresolved",
        "DecisionTierTier3",
        "MeshConsentScopeLocalOnly",
        "MeshConsentScopeGlobalAnonymized",
        "SeverityInformational",
        "SeverityLow",
        "SeverityHigh",
        "SeverityCritical",
        "BehaviorClassUnknownActivity",
        "CapabilityReadSensitive",
        "TargetClassConfigStore",
        "LineageTokenUnknown",
        "privacyMechanism",
        "PrivacyMechanismNone",
        "clusterMode",
        "ClusterModeUnknown",
        "signature",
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
    """DID trust model (v0.8): durable subject vs key pointer.

    ``did:integrity:agent:<base32>`` is a subject that survives rotation;
    ``did:integrity:<hex>`` is a key pointer and is never silently promoted.
    """
    return xb("DidClassSubject") if str(did).startswith(_SUBJECT_DID_PREFIX) else xb("DidClassKey")


# Legacy (pre-v0.8) labels accepted at the Shield boundary and mapped onto the
# canonical individuals; removed terms are never emitted.
_DID_CLASS_ALIASES = {
    "subjectid": "DidClassSubject",
    "didclasssubject": "DidClassSubject",
    "legacykeyid": "DidClassKey",
    "didclasskey": "DidClassKey",
}
_REGISTRATION_STATE_LABELS = {
    "registered": "registered",
    "registrationstateregistered": "registered",
    "pendingverification": "pending_verification",
    "pending_verification": "pending_verification",
    "registrationstatependingverification": "pending_verification",
    "expired": "expired",
    "registrationstateexpired": "expired",
}


def _graph_triples(graph: object) -> list[Triple]:
    """Convert an rdflib graph from a canonical adapter into Shield Triples."""
    from rdflib import Literal

    return [
        Triple(str(s), str(p), str(o), isinstance(o, Literal))
        for s, p, o in graph  # type: ignore[attr-defined]
    ]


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
    registration_state: str = "RegistrationStateRegistered",
    asserted_by: str = "oracle-directory",
    liveness_state: str | None = None,
    did_class: str | None = None,
) -> list[Triple]:
    """Project one agent into the ontology's fleet shape via the canonical
    ``membership_to_graph`` adapter (v0.8: Agent *is* its Subject, the Identity
    credential links back with ``hasSubject``, states are ``RegistrationState*``
    individuals, tenancy is FleetMembership only).

    Legacy bare state labels (``Registered``/``PendingVerification``/``Expired``)
    and legacy DID-class labels are accepted and mapped to canonical terms.
    A DID class that contradicts the DID form is rejected, never promoted.
    ``livenessState`` is optional because absence means unknown, never active.
    """
    from xibalba_ontology.adapters import membership_to_graph

    did = str(agent_did or "")
    if not did.startswith("did:"):
        raise ValueError("agent_did must be a DID")
    if asserted_by not in ASSERTION_SOURCES_V05:
        raise ValueError(f"asserted_by must be one of {ASSERTION_SOURCES_V05}")
    if liveness_state is not None and liveness_state not in _LIVENESS_STATES:
        raise ValueError(f"liveness_state must be one of {tuple(_LIVENESS_STATES)}")
    if did_class is not None:
        label = str(did_class).rsplit("#", 1)[-1].rsplit(":", 1)[-1].strip().lower()
        canonical = _DID_CLASS_ALIASES.get(label)
        if canonical is None or xb(canonical) != did_class_for(did):
            raise ValueError("did_class must be xb:DidClassSubject or xb:DidClassKey for this DID")
    state_key = str(registration_state or "").strip().lower().replace("-", "").replace(" ", "")
    state_label = _REGISTRATION_STATE_LABELS.get(state_key) or _REGISTRATION_STATE_LABELS.get(
        str(registration_state or "").strip().lower()
    )
    if state_label is None:
        raise ValueError(f"unknown registration_state {registration_state!r}")

    agent: dict[str, object] = {
        "did": did,
        "registration_state": state_label,
    }
    if host_name:
        agent["runs_on"] = str(host_name)
    if deployment_scope:
        agent["deployment_scope"] = str(deployment_scope)
    if liveness_state is not None:
        agent["liveness_state"] = liveness_state
        # membership_to_graph keys liveness by the bare label; _LIVENESS_STATES
        # is kept for the allowlist validation above.
    graph = membership_to_graph(
        [agent], tenant=tenant_iri(tenant_id), surface=surface, asserted_by=asserted_by
    )
    return _graph_triples(graph)


def memory_record_triples(
    antibody: Antibody,
    *,
    tenant_id: str,
    received_at: str,
    record_iri: str | None = None,
) -> list[Triple]:
    """Project an antibody as an ``xb:Antibody``/``xb:EpisodicMemory`` with the
    five axes via the canonical ``antibody_to_graph`` adapter (v0.8).

    Shield contracts preserved on top of the adapter:
    - the record IRI is the stable mesh antibody id (adapter ``uri`` override);
    - ``contentHash`` is the descriptor hash, ``sha256:<descriptor_hash>``;
    - the epistemic class follows Shield's evidence rule (SLM-only = inference);
    - bitemporal stamps keep their meaning: ``txFrom`` = mesh ``received_at``,
      ``validFrom`` = antibody ``created_at`` (the adapter stamps only txFrom
      from ``created_at``, so the interval is corrected here);
    - deliberately asserts no agent DID: ``reporter_id`` is a keyed pseudonym,
      attributed via a reporter IRI, and the DID binding stays on the endpoint.
      The adapter's ``reporterId`` is that same pseudonym literal, never a DID.
    """
    from xibalba_ontology.adapters import antibody_to_graph

    record = record_iri or f"{XBI}shield/mesh/antibody/{antibody.antibody_id()}"
    reporter = f"{XBI}shield/mesh/reporter/{antibody.reporter_id}"
    # Validate the tenant token the same way tenant_iri did before delegation.
    tenant = tenant_iri(tenant_id)
    payload = antibody.to_dict()
    payload["uri"] = record
    payload["content_hash"] = f"sha256:{antibody.descriptor.descriptor_hash()}"
    payload["epistemic_class"] = (
        "inference"
        if epistemic_class_for_sources(antibody.evidence_sources) == xb("EpistemicInference")
        else "observation"
    )
    graph = antibody_to_graph(payload, tenant=tenant, owner=reporter)
    triples = _graph_triples(graph)
    # Correct the bitemporal interval to Shield's received/valid semantics.
    interval_subjects = {
        t.object for t in triples if t.predicate == xb("hasBitemporalInterval")
    }
    triples = [
        t for t in triples
        if not (t.predicate == xb("txFrom") and t.subject in interval_subjects)
    ]
    for interval in sorted(interval_subjects):
        triples.append(Triple(interval, xb("txFrom"), str(received_at), object_is_literal=True))
        triples.append(Triple(interval, xb("validFrom"), antibody.created_at, object_is_literal=True))
    return triples


def bundle_triples(bundle: ImmunityBundle) -> list[Triple]:
    """Project a signed bundle via the canonical ``bundle_to_graph`` adapter
    (v0.8 first-class mesh vocabulary; closed descriptor/rule shapes)."""
    from xibalba_ontology.adapters import bundle_to_graph

    return _graph_triples(bundle_to_graph(bundle.to_dict()))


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
    "bundle_triples",
    "control_zone_for_severity",
    "epistemic_class_for_sources",
    "fleet_membership_triples",
    "memory_record_triples",
    "tenant_iri",
    "to_turtle",
    "visibility_scope_for_consent",
    "xb",
]
