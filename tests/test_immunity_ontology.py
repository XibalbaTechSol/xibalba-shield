"""Ontology alignment tests: Shield Mesh projections use existing xb: terms only."""

from __future__ import annotations

import re

import pytest

from shield.immunity.ontology import (
    PROV_ATTRIBUTED_TO,
    RDF_TYPE,
    TERMS,
    XB,
    XBI,
    Triple,
    action_class_for_rule,
    bundle_semantics,
    control_zone_for_severity,
    did_class_for,
    epistemic_class_for_sources,
    fleet_membership_triples,
    memory_record_triples,
    tenant_iri,
    to_turtle,
    visibility_scope_for_consent,
    xb,
)
from tests.mesh_test_support import antibody, bundle

_XB_TERM = re.compile(re.escape(XB) + r"([A-Za-z0-9]+)")
_DID = "did:integrity:" + "a" * 64
_SUBJECT_DID = "did:integrity:agent:g6r7tjfcwabqa4wgt6w5gdgxtu"


def test_tenant_iri_matches_the_fleet_snapshot_shape():
    assert tenant_iri("tenant-a") == f"{XBI}tenant/tenant-a"
    with pytest.raises(ValueError):
        tenant_iri("../escape")


def test_visibility_scope_mapping():
    assert visibility_scope_for_consent("local_only") == xb("VisibilityPrivate")
    assert visibility_scope_for_consent("tenant_shared") == xb("VisibilityTenant")
    assert visibility_scope_for_consent("global_anonymized") == xb("VisibilityShared")
    with pytest.raises(ValueError):
        visibility_scope_for_consent("public")


def test_epistemic_class_mapping():
    assert epistemic_class_for_sources(("tier1",)) == xb("EpistemicObservation")
    assert epistemic_class_for_sources(("tier3",)) == xb("EpistemicObservation")
    assert epistemic_class_for_sources(("tier2_advisory",)) == xb("EpistemicInference")
    assert epistemic_class_for_sources(("tier2_advisory", "tier1")) == xb("EpistemicObservation")


def test_policy_semantics_mapping():
    assert action_class_for_rule("observe") == xb("Read")
    assert action_class_for_rule("escalate") == xb("Escalate")
    assert action_class_for_rule("contain") == xb("Execute")
    assert control_zone_for_severity("low") == xb("GreenZone")
    assert control_zone_for_severity("medium") == xb("YellowZone")
    assert control_zone_for_severity("critical") == xb("RedZone")
    with pytest.raises(ValueError):
        action_class_for_rule("allow")


def test_xb_refuses_terms_outside_the_shared_allowlist():
    with pytest.raises(ValueError):
        xb("ThreatActor")


def test_fleet_membership_uses_did_identity():
    triples = fleet_membership_triples(
        agent_did=_DID,
        tenant_id="tenant-a",
        host_name="Workstation 1",
        deployment_scope="DedicatedLocal",
        liveness_state="enforcing",
    )
    ttl = to_turtle(triples)
    assert f'<{XB}currentDid> "{_DID}"' in ttl
    assert f"<{XB}Agent>" in ttl
    assert f"<{XB}hasSubject>" in ttl
    assert f"<{XB}activeIdentity>" in ttl
    assert f'<{XB}identityDid> "{_DID}"' in ttl
    assert f"<{XB}didClass> <{XB}DidClassKey>" in ttl
    # Removed pre-v0.8 terms are never emitted.
    assert "LegacyKeyId" not in ttl and "SubjectId" not in ttl
    assert f"<{XB}registrationState> <{XB}RegistrationStateRegistered>" in ttl
    assert f"<{XB}memberOf> <{XBI}tenant/tenant-a>" in ttl
    assert f'<{XB}observedOn> "shield"' in ttl
    assert f'<{XB}assertedBy> "oracle-directory"' in ttl
    assert f"<{XB}livenessState> <{XB}LivenessEnforcing>" in ttl
    # The instance, not the durable agent, carries placement.
    assert f"<{XB}instanceOf> <{_DID}>" in ttl
    assert f"<{XB}deploymentScope> <{XB}DedicatedLocal>" in ttl
    assert f"<{XB}runsOn> <{XBI}host/workstation-1>" in ttl
    with pytest.raises(ValueError):
        fleet_membership_triples(agent_did="agent-1", tenant_id="tenant-a")


def test_did_class_distinguishes_subject_from_legacy_key():
    assert did_class_for(_DID) == xb("DidClassKey")
    assert did_class_for(_SUBJECT_DID) == xb("DidClassSubject")
    ttl = to_turtle(fleet_membership_triples(agent_did=_SUBJECT_DID, tenant_id="tenant-a"))
    assert f"<{XB}didClass> <{XB}DidClassSubject>" in ttl


def test_fleet_membership_rejects_unknown_assertion_source():
    with pytest.raises(ValueError, match="asserted_by"):
        fleet_membership_triples(agent_did=_DID, tenant_id="tenant-a", asserted_by="vibes")


def test_memory_record_projection_uses_the_axes_without_asserting_a_did():
    record = antibody()
    triples = memory_record_triples(record, tenant_id="tenant-1", received_at="2026-12-20T10:01:00Z")
    ttl = to_turtle(triples)
    assert f"<{XB}EpisodicMemory>" in ttl
    assert f"<{XB}ownedBy> <{XBI}tenant/tenant-1>" in ttl
    assert f"<{XB}epistemicClass> <{XB}EpistemicObservation>" in ttl
    assert f"<{XB}lifecycleStatus> <{XB}LifecycleActive>" in ttl
    assert f"<{XB}visibilityScope> <{XB}VisibilityTenant>" in ttl
    assert f"<{XB}hasBitemporalInterval>" in ttl
    assert f'<{XB}txFrom> "2026-12-20T10:01:00Z"' in ttl
    assert f'<{XB}validFrom> "{record.created_at}"' in ttl
    assert f"<{PROV_ATTRIBUTED_TO}>" in ttl
    # The reporter is a keyed pseudonym; the DID binding stays endpoint-side.
    assert f"<{XB}did>" not in ttl
    assert record.descriptor.descriptor_hash() in ttl


def test_every_projected_term_exists_in_the_shared_allowlist():
    triples = fleet_membership_triples(agent_did=_DID, tenant_id="tenant-a", host_name="h", deployment_scope="SharedCloud")
    triples += memory_record_triples(antibody(), tenant_id="tenant-a", received_at="2026-12-20T10:01:00Z")
    from shield.immunity.ontology import bundle_triples

    triples += bundle_triples(bundle())
    assert all("SubjectId" not in t.object and "LegacyKeyId" not in t.object for t in triples)
    used: set[str] = set()
    for triple in triples:
        for value in (triple.subject, triple.predicate, triple.object):
            used.update(_XB_TERM.findall(value))
    assert used
    assert used <= TERMS


def test_bundle_semantics_maps_rules_to_action_class_and_zone():
    immunity = bundle()
    semantics = bundle_semantics(immunity)
    rule = immunity.rules[0]
    assert semantics[rule.rule_id] == {
        "action_class": xb("Escalate"),
        "control_zone": xb("YellowZone"),
    }


def test_turtle_serialization_escapes_literals():
    triple = Triple("urn:s", RDF_TYPE, 'quote " and \\ slash', object_is_literal=True)
    assert triple.to_turtle() == f'<urn:s> <{RDF_TYPE}> "quote \\" and \\\\ slash" .'
