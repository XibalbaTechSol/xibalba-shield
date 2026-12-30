"""The ops snapshot must be derivable from the control plane, not a second
hand-written roster. These tests pin the merge-by-DID behaviour, the scope
inference, honest registration states, and the round trip into the projection
with no Oracle at all."""

from __future__ import annotations

import json

from rdflib import Literal, Namespace, URIRef
from rdflib.namespace import RDF

from shield.backend.fleet_projection import load_snapshot_memberships
from shield.build_fleet_snapshot import (
    build_snapshot_graph,
    control_plane_config,
    load_control_plane,
    merge_configs,
)

XB = Namespace("https://ontology.xibalba.solutions/ns#")

SUBJECT = "did:integrity:agent:g6r7tjfcwabqa4wgt6w5gdgxtu"
QUANT = "did:integrity:agent:6cwn63l7hnuc23hrtmy4xirgzi"
LEGACY = "did:integrity:" + "a" * 64
CLOUD = "did:integrity:" + "b" * 64


def _control_plane(tmp_path):
    payload = {
        # same agent under a profile key and a claimed handle
        "agy": {"did": SUBJECT, "handle": "agy", "name": "Xibalba AGY", "kind": "agy", "registered": True},
        "xibalba.agy": {"did": SUBJECT, "handle": "xibalba.agy", "name": "Xibalba AGY", "kind": "agy", "registered": True},
        "shield.cloud": {"did": CLOUD, "handle": "shield.cloud.v2", "kind": "shield-cloud", "registered": True},
        "shield.local": {"did": LEGACY, "handle": "shield.local.v2", "kind": "shield-local", "registered": True},
        "quant": {"did": QUANT, "handle": "quant", "kind": "hermes-profile", "registered": False},
        # a pseudonym is not a DID and must not enter the fleet
        "Cindy": {"did": "pseudonym:da846aef7cfe71b6e993fc6568b67a57"},
    }
    path = tmp_path / "agents.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_load_control_plane_merges_by_did_and_skips_pseudonyms(tmp_path):
    entries = load_control_plane(_control_plane(tmp_path))
    by_did = {entry["did"]: entry for entry in entries}
    assert set(by_did) == {SUBJECT, CLOUD, LEGACY, QUANT}
    assert by_did[SUBJECT]["handle"] == "xibalba.agy"  # dotted XNS handle wins
    assert by_did[SUBJECT]["aliases"] == ["agy", "xibalba.agy"]
    assert by_did[CLOUD]["deployment_scope"] == "SharedCloud"
    assert by_did[LEGACY]["deployment_scope"] == "DedicatedLocal"
    assert by_did[QUANT]["registered"] is False


def test_control_plane_config_assigns_every_agent_to_each_tenant(tmp_path):
    entries = load_control_plane(_control_plane(tmp_path))
    config = control_plane_config(entries, ["tenant-a", "tenant-rachel"], host="ws-1")
    for tenant in ("tenant-a", "tenant-rachel"):
        assert len(config["tenants"][tenant]["agents"]) == len(entries)
    local = next(a for a in config["tenants"]["tenant-a"]["agents"] if a["did"] == LEGACY)
    assert local["runs_on"] == "ws-1"
    cloud = next(a for a in config["tenants"]["tenant-a"]["agents"] if a["did"] == CLOUD)
    assert "runs_on" not in cloud


def test_snapshot_from_control_plane_needs_no_oracle(tmp_path):
    entries = load_control_plane(_control_plane(tmp_path))
    config = control_plane_config(entries, ["tenant-a"], host="ws-1")
    graph, errors = build_snapshot_graph([], config)
    assert errors == []

    memberships = list(graph.subjects(RDF.type, XB.FleetMembership))
    assert len(memberships) == len(entries)
    for membership in memberships:
        assert (membership, XB.assertedBy, Literal("local-control-plane")) in graph
        assert (membership, XB.memberOf, URIRef("https://ontology.xibalba.solutions/instances#tenant/tenant-a")) in graph

    quant_membership = next(
        m for m in memberships if graph.value(m, XB.memberAgent) == URIRef(QUANT)
    )
    # Unregistered is reported, never defaulted to Registered.
    assert (quant_membership, XB.registrationState, XB.RegistrationStatePendingVerification) in graph


def test_snapshot_round_trips_into_projection_without_oracle(tmp_path):
    entries = load_control_plane(_control_plane(tmp_path))
    config = control_plane_config(entries, ["tenant-a"], host="ws-1")
    graph, errors = build_snapshot_graph([], config)
    assert errors == []
    path = tmp_path / "fleet.ttl"
    path.write_text(graph.serialize(format="turtle"), encoding="utf-8")

    memberships, status = load_snapshot_memberships(str(path))
    assert status["available"] is True
    assert status["membership_count"] == len(entries)
    by_did = {m["agent_id"]: m for m in memberships}
    assert by_did[SUBJECT]["handle"] == "xibalba.agy"
    assert by_did[SUBJECT]["asserted_by"] == "local-control-plane"
    assert by_did[QUANT]["registration_state"] == "RegistrationStatePendingVerification"


def test_explicit_config_overrides_control_plane_scope(tmp_path):
    entries = load_control_plane(_control_plane(tmp_path))
    base = control_plane_config(entries, ["tenant-a"], host="ws-1")
    override = {"tenants": {"tenant-a": {"agents": [{"did": CLOUD, "deployment_scope": "DedicatedLocal"}]}}}
    merged = merge_configs(base, override)
    cloud = next(a for a in merged["tenants"]["tenant-a"]["agents"] if a["did"] == CLOUD)
    assert cloud["deployment_scope"] == "DedicatedLocal"
    # an entry the override does not mention is preserved
    assert any(a["did"] == SUBJECT for a in merged["tenants"]["tenant-a"]["agents"])
