"""The ops snapshot generator must round-trip through the fleet projection
parser, place the shared cloud agent under every tenant that lists it, and
fail closed (no graph) when a configured agent is not in the Oracle."""

from __future__ import annotations

from shield.backend.fleet_projection import build_fleet_projection, load_snapshot_memberships
from shield.backend.store import ShieldStore
from shield.build_fleet_snapshot import build_snapshot_graph

CLOUD = "did:integrity:" + "b" * 64
LOCAL_PC = "did:integrity:" + "a" * 64


def _oracle():
    return [
        {"id": CLOUD, "handle": "shield.cloud.v2", "name": None, "verification_tier": 1,
         "created_at": "2026-12-15T23:46:19Z", "erc8004_binding_status": "verified"},
        {"id": LOCAL_PC, "handle": "shield.local.pc", "name": None, "verification_tier": 1,
         "created_at": "2026-12-15T23:46:19Z", "erc8004_binding_status": "verified"},
    ]


def _config():
    return {
        "tenants": {
            "tenant-a": {"agents": [
                {"handle": "shield.cloud.v2", "deployment_scope": "SharedCloud"},
                {"handle": "shield.local.pc", "deployment_scope": "DedicatedLocal",
                 "runs_on": "xibalba-workstation"},
            ]},
            "tenant-rachel": {"agents": [
                {"handle": "shield.cloud.v2", "deployment_scope": "SharedCloud"},
            ]},
        }
    }


def test_snapshot_round_trips_into_projection(tmp_path):
    graph, errors = build_snapshot_graph(_oracle(), _config())
    assert errors == []
    path = tmp_path / "fleet.ttl"
    path.write_text(graph.serialize(format="turtle"))

    memberships, status = load_snapshot_memberships(str(path))
    assert status["available"] is True and status["membership_count"] == 3

    store = ShieldStore(tmp_path / "shield.sqlite3")
    try:
        mine = build_fleet_projection(store, tenant_id="tenant-a", memberships=memberships)
        by_did = {a["agent_id"]: a for a in mine["agents"]}
        assert set(by_did) == {CLOUD, LOCAL_PC}
        assert by_did[CLOUD]["deployment_scope"] == "SharedCloud"
        assert by_did[LOCAL_PC]["hosts"][0]["host_name"] == "xibalba-workstation"

        hers = build_fleet_projection(store, tenant_id="tenant-rachel", memberships=memberships)
        # Shared cloud serves her tenant too; this PC's dedicated local does not.
        # shield.local.rachel has no membership (and no DID) yet, so she is absent.
        assert [a["agent_id"] for a in hers["agents"]] == [CLOUD]
    finally:
        store.close()


def test_unresolvable_agent_fails_closed():
    config = _config()
    config["tenants"]["tenant-rachel"]["agents"].append({"handle": "shield.local.rachel"})
    _graph, errors = build_snapshot_graph(_oracle(), config)
    assert errors and "shield.local.rachel" in errors[0]


def test_unknown_scope_is_an_error():
    config = _config()
    config["tenants"]["tenant-a"]["agents"][0]["deployment_scope"] = "everywhere"
    _graph, errors = build_snapshot_graph(_oracle(), config)
    assert errors and "deployment_scope" in errors[0]


def test_snapshot_projects_v07_erc8004_credentials(tmp_path):
    erc8004 = {
        CLOUD: {
            "chain_id": 84532,
            "identity_registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
            "agent_token_id": "11367",
            "binding_status": "verified",
            "verified_at": "2026-12-15T23:48:10Z",
            "nft_owner_address": "0xb5831537150ccf80a21b069f8e10a7fb072aa0d4",
            "agent_wallet_address": "0xb5831537150ccf80a21b069f8e10a7fb072aa0d4",
            "registration_sha256": "0" * 64,
        },
        LOCAL_PC: {
            "chain_id": 84532,
            "identity_registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
            "agent_token_id": "11366",
            "binding_status": "transfer_conflict",
        },
    }
    graph, errors = build_snapshot_graph(_oracle(), _config(), oracle_erc8004=erc8004)
    assert errors == []
    path = tmp_path / "fleet-v07.ttl"
    path.write_text(graph.serialize(format="turtle"))

    memberships, status = load_snapshot_memberships(str(path), validate=True)
    assert status["available"] is True
    assert status["validation"]["conforms"] is True, status["validation"]
    assert status["validation"]["shapes"]["erc8004-binding"]["conforms"] is True

    store = ShieldStore(tmp_path / "shield.sqlite3")
    try:
        proj = build_fleet_projection(store, tenant_id="tenant-a", memberships=memberships)
        assert proj["ontology_version"] == "0.7.0"
        by_did = {a["agent_id"]: a for a in proj["agents"]}
        assert by_did[CLOUD]["erc8004"]["token_id"] == "11367"
        assert by_did[CLOUD]["erc8004"]["binding_state"] == "BindingVerified"
        # Revoked/conflict binding is preserved as evidence, never filtered away.
        assert by_did[LOCAL_PC]["erc8004"]["token_id"] == "11366"
        assert by_did[LOCAL_PC]["erc8004"]["binding_state"] == "BindingRevoked"
    finally:
        store.close()
