"""v0.5 fleet snapshot generation: DID class and assertion evidence are explicit."""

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


def test_snapshot_marks_did_class_and_assertion_source():
    graph = _graph()
    assert (URIRef(LEGACY_DID), XB.didClass, XB.LegacyKeyId) in graph
    assert (URIRef(SUBJECT_DID), XB.didClass, XB.SubjectId) in graph

    memberships = list(graph.subjects(RDF.type, XB.FleetMembership))
    assert len(memberships) == 2
    for membership in memberships:
        assert (membership, XB.assertedBy, Literal("oracle-directory")) in graph
        assert (membership, XB.observedOn, Literal("shield")) in graph
        assert (membership, XB.registrationState, XB.Registered) in graph


def test_snapshot_keeps_tenant_and_host_placement():
    graph = _graph()
    assert (URIRef(LEGACY_DID), XB.withinTenant, XBI["tenant/tenant-a"]) in graph
    assert (URIRef(LEGACY_DID), XB.runsOn, XBI["host/ws-1"]) in graph
    assert (URIRef(SUBJECT_DID), XB.withinTenant, XBI["tenant/tenant-a"]) in graph


def test_snapshot_deduplicates_memberships_by_agent_and_tenant():
    graph = _graph()
    pairs = {
        (graph.value(node, XB.memberAgent), graph.value(node, XB.memberOf))
        for node in graph.subjects(RDF.type, XB.FleetMembership)
    }
    assert len(pairs) == 2
