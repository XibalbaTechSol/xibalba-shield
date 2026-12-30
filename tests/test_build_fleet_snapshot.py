"""Fleet snapshot generation (unified ontology, v0.8): subject, credential, instance and evidence."""

from __future__ import annotations

from rdflib import Literal, Namespace, URIRef
from rdflib.namespace import RDF

from shield.build_fleet_snapshot import build_snapshot_graph

XB = Namespace("https://ontology.xibalba.solutions/ns#")
XBI = Namespace("https://ontology.xibalba.solutions/instances#")

LEGACY_DID = "did:integrity:" + "a" * 64
SUBJECT_DID = "did:integrity:agent:g6r7tjfcwabqa4wgt6w5gdgxtu"


def _graph():
    oracle_agents = [
        {"handle": "shield.local.pc", "id": LEGACY_DID, "name": "shield.local.pc", "created_at": "2026-01-01T00:00:00Z"},
        {"handle": "shield.cloud", "id": SUBJECT_DID, "name": "shield.cloud"},
    ]
    config = {
        "tenants": {
            "tenant-a": {
                "agents": [
                    {"handle": "shield.local.pc", "deployment_scope": "DedicatedLocal", "runs_on": "ws-1"},
                    {"did": SUBJECT_DID, "deployment_scope": "SharedCloud"},
                ]
            }
        }
    }
    graph, errors = build_snapshot_graph(oracle_agents, config)
    assert errors == []
    return graph


def test_snapshot_separates_subject_credential_and_instance():
    graph = _graph()
    for did in (LEGACY_DID, SUBJECT_DID):
        agent = URIRef(did)
        identity = graph.value(agent, XB.activeIdentity)
        assert identity is not None
        assert str(graph.value(agent, XB.currentDid)) == did
        assert str(graph.value(identity, XB.identityDid)) == did
        assert graph.value(identity, XB.hasSubject) is not None
        # v0.8: the Agent *is* its Subject -- no separate subject node; the
        # Identity credential links back to the agent itself.
        assert (agent, RDF.type, XB.Subject) in graph
        assert graph.value(identity, XB.hasSubject) == agent
        assert list(graph.triples((agent, XB.hasSubject, None))) == []

    assert (graph.value(URIRef(LEGACY_DID), XB.activeIdentity), XB.didClass, XB.DidClassKey) in graph
    assert (graph.value(URIRef(SUBJECT_DID), XB.activeIdentity), XB.didClass, XB.DidClassSubject) in graph


def test_snapshot_instance_carries_host_and_scope():
    graph = _graph()
    agent = URIRef(LEGACY_DID)
    instances = list(graph.subjects(XB.instanceOf, agent))
    assert len(instances) == 1
    instance = instances[0]
    assert (instance, RDF.type, XB.AgentInstance) in graph
    assert (instance, XB.runsOn, XBI["host/ws-1"]) in graph
    assert (instance, XB.deploymentScope, XB.DedicatedLocal) in graph

    # The cloud agent has no known running instance: scope stays on the agent.
    assert list(graph.subjects(XB.instanceOf, URIRef(SUBJECT_DID))) == []
    assert (URIRef(SUBJECT_DID), XB.deploymentScope, XB.SharedCloud) in graph


def test_snapshot_has_no_deprecated_direct_identity_edges():
    graph = _graph()
    assert list(graph.triples((None, XB.withinTenant, None))) == []
    assert list(graph.triples((None, XB.did, None))) == []


def test_snapshot_memberships_keep_evidence_source():
    graph = _graph()
    memberships = list(graph.subjects(RDF.type, XB.FleetMembership))
    assert len(memberships) == 2
    for membership in memberships:
        assert (membership, XB.memberOf, XBI["tenant/tenant-a"]) in graph
        assert (membership, XB.assertedBy, Literal("oracle-directory")) in graph
        assert (membership, XB.observedOn, Literal("shield")) in graph
        assert (membership, XB.registrationState, XB.RegistrationStateRegistered) in graph


def test_snapshot_deduplicates_memberships_by_agent_and_tenant():
    graph = _graph()
    pairs = {
        (graph.value(node, XB.memberAgent), graph.value(node, XB.memberOf))
        for node in graph.subjects(RDF.type, XB.FleetMembership)
    }
    assert len(pairs) == 2
