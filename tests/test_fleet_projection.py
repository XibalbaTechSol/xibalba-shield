"""Account-scoped fleet projection: /api/shield/agents must return only the
signed-in tenant's agents -- enrolled devices/bindings plus ontology
FleetMemberships for that tenant -- enriched by DID. The Oracle's global
directory must never leak into another account's roster, and a planned but
unenrolled per-endpoint agent (shield.local.rachel) must not appear.
"""

from __future__ import annotations

import sys
import threading
from http.server import ThreadingHTTPServer

from shield.backend.api import make_handler
from shield.backend.fleet_projection import (
    build_fleet_projection,
    load_snapshot_memberships,
)
from shield.backend.store import ShieldStore

ADMIN = "test-admin-token"
PC_DID = "did:integrity:" + "a" * 64
CLOUD_DID = "did:integrity:" + "b" * 64
RACHEL_OP_DID = "did:integrity:" + "c" * 64
OTHER_DID = "did:integrity:" + "d" * 64


def _store(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    store.enroll_device(tenant_id="tenant-a", device_id="pc-1", device_role="workstation", base_url="http://test")
    store.bind_integrity_agent(
        tenant_id="tenant-a", device_id="pc-1", agent_id=PC_DID, registration_status="registered"
    )
    return store


def _identities():
    return {
        PC_DID: {
            "did": PC_DID, "on_chain": True, "seen": False,
            "handle": "shield.local.pc", "name": None, "local_label": None,
            "wallet_address": "0x" + "1" * 40, "display_name": "shield.local.pc",
        },
        CLOUD_DID: {
            "did": CLOUD_DID, "on_chain": True, "seen": False,
            "handle": "shield.cloud", "name": None, "local_label": None,
            "wallet_address": None, "display_name": "shield.cloud",
        },
    }


def _snapshot_ttl() -> str:
    # Legacy pre-v0.8 snapshot shape (xb:did, bare Registered, LegacyKeyId):
    # the reader must still parse it and normalize onto canonical v0.8 terms.
    return f"""
@prefix xb: <https://ontology.xibalba.solutions/ns#> .
@prefix xbi: <https://ontology.xibalba.solutions/instances#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<{CLOUD_DID}> a xb:Agent ; xb:did "{CLOUD_DID}" ; xb:didClass xb:LegacyKeyId ; xb:displayName "shield.cloud" ;
    xb:deploymentScope xb:SharedCloud .
<https://ontology.xibalba.solutions/instances#membership/shield/0-{CLOUD_DID[-8:]}> a xb:FleetMembership ;
    xb:memberAgent <{CLOUD_DID}> ; xb:memberOf <https://ontology.xibalba.solutions/instances#tenant/tenant-a> ;
    xb:registrationState xb:Registered ; xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
<https://ontology.xibalba.solutions/instances#membership/shield/1-{CLOUD_DID[-8:]}> a xb:FleetMembership ;
    xb:memberAgent <{CLOUD_DID}> ; xb:memberOf <https://ontology.xibalba.solutions/instances#tenant/tenant-rachel> ;
    xb:registrationState xb:Registered ; xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .

<{PC_DID}> a xb:Agent ; xb:did "{PC_DID}" ; xb:displayName "shield.local.pc" ;
    xb:runsOn <https://ontology.xibalba.solutions/instances#host/xibalba-workstation> ; xb:deploymentScope xb:DedicatedLocal .
<https://ontology.xibalba.solutions/instances#host/xibalba-workstation> a xb:Host ; xb:hostName "xibalba-workstation" .
<https://ontology.xibalba.solutions/instances#membership/shield/2-{PC_DID[-8:]}> a xb:FleetMembership ;
    xb:memberAgent <{PC_DID}> ; xb:memberOf <https://ontology.xibalba.solutions/instances#tenant/tenant-a> ;
    xb:registrationState xb:Registered ; xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .

<{RACHEL_OP_DID}> a xb:Agent ; xb:did "{RACHEL_OP_DID}" ; xb:displayName "nurse.rachel" .
<https://ontology.xibalba.solutions/instances#membership/shield/3-{RACHEL_OP_DID[-8:]}> a xb:FleetMembership ;
    xb:memberAgent <{RACHEL_OP_DID}> ; xb:memberOf <https://ontology.xibalba.solutions/instances#tenant/tenant-rachel> ;
    xb:registrationState xb:Registered ; xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
"""


def test_enrolled_agent_appears_only_for_its_tenant(tmp_path):
    store = _store(tmp_path)
    try:
        mine = build_fleet_projection(store, tenant_id="tenant-a", identities=_identities())
        assert [a["agent_id"] for a in mine["agents"]] == [PC_DID]
        agent = mine["agents"][0]
        assert agent["handle"] == "shield.local.pc"
        assert agent["oracle_registered"] is True
        assert agent["deployment_scope"] == "DedicatedLocal"
        assert agent["did_class"] == "DidClassKey"
        assert agent["asserted_by"] == "shield-store"
        assert agent["harness"] == "DaemonHarness"
        assert agent["agent_role"] == "EndpointEnforcerRole"
        assert agent["devices"][0]["device_id"] == "pc-1"
        assert agent["sources"] == ["enrolled_device"]

        theirs = build_fleet_projection(store, tenant_id="tenant-b")
        assert theirs["agents"] == []
    finally:
        store.close()


def test_unbound_device_and_detached_binding_contribute_no_agent(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    try:
        store.enroll_device(tenant_id="tenant-a", device_id="rachel-endpoint", base_url="http://test")
        # Enrolled device, no agent bound yet: shield.local.rachel is planned,
        # not displayable -- there is no DID minted on that device to show.
        assert build_fleet_projection(store, tenant_id="tenant-a")["agents"] == []

        store.bind_integrity_agent(
            tenant_id="tenant-a", device_id="rachel-endpoint",
            agent_id=OTHER_DID, registration_status="registered",
        )
        assert [a["agent_id"] for a in build_fleet_projection(store, tenant_id="tenant-a")["agents"]] == [OTHER_DID]

        store.set_device_agent_binding_status(
            tenant_id="tenant-a", device_id="rachel-endpoint", agent_id=OTHER_DID, status="detached"
        )
        # Detached history is not a current association and must not reappear.
        assert build_fleet_projection(store, tenant_id="tenant-a")["agents"] == []
    finally:
        store.close()


def test_snapshot_scopes_shared_cloud_and_dedicated_local(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "fleet.ttl"
        path.write_text(_snapshot_ttl())
        memberships, status = load_snapshot_memberships(str(path))
        assert status["available"] is True and status["membership_count"] == 4

        mine = build_fleet_projection(
            store, tenant_id="tenant-a", identities=_identities(),
            memberships=memberships, snapshot_status=status,
        )
        by_did = {a["agent_id"]: a for a in mine["agents"]}
        assert set(by_did) == {PC_DID, CLOUD_DID}  # Rachel's operator agent is not tenant-a's
        assert by_did[CLOUD_DID]["deployment_scope"] == "SharedCloud"
        assert by_did[CLOUD_DID]["sources"] == ["ontology_snapshot"]
        assert by_did[CLOUD_DID]["asserted_by"] == "oracle-directory"
        assert by_did[CLOUD_DID]["observed_on"] == ["shield"]
        assert by_did[CLOUD_DID]["did_class"] == "DidClassKey"
        assert by_did[CLOUD_DID]["agent_role"] == "CloudReasonerRole"
        assert by_did[CLOUD_DID]["harness"] is None
        assert by_did[PC_DID]["agent_role"] == "EndpointEnforcerRole"
        assert by_did[PC_DID]["deployment_scope"] == "DedicatedLocal"
        assert by_did[PC_DID]["hosts"][0]["host_name"] == "xibalba-workstation"
        assert set(by_did[PC_DID]["sources"]) == {"enrolled_device", "ontology_snapshot"}

        hers = build_fleet_projection(store, tenant_id="tenant-rachel", memberships=memberships)
        assert {a["agent_id"] for a in hers["agents"]} == {CLOUD_DID, RACHEL_OP_DID}
        assert {a["agent_id"]: a["deployment_scope"] for a in hers["agents"]}[CLOUD_DID] == "SharedCloud"
    finally:
        store.close()


def _snapshot_v06_ttl() -> str:
    return f"""
@prefix xb: <https://ontology.xibalba.solutions/ns#> .
@prefix xbi: <https://ontology.xibalba.solutions/instances#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<{PC_DID}> a xb:Agent ; xb:currentDid "{PC_DID}" ;
    xb:hasSubject <xbi:subject/s1> ; xb:activeIdentity <xbi:identity/i1> .
<xbi:subject/s1> a xb:Subject .
<xbi:identity/i1> a xb:Identity ; xb:hasSubject <xbi:subject/s1> ;
    xb:identityDid "{PC_DID}" ; xb:didClass xb:LegacyKeyId .
<xbi:instance/run1> a xb:AgentInstance ; xb:instanceOf <{PC_DID}> ;
    xb:runsOn <xbi:host/ws-1> ; xb:deploymentScope xb:DedicatedLocal .
<xbi:host/ws-1> a xb:Host ; xb:hostName "ws-1" .
<xbi:membership/shield/m1> a xb:FleetMembership ; xb:memberAgent <{PC_DID}> ;
    xb:memberOf <xbi:tenant/tenant-a> ; xb:registrationState xb:Registered ;
    xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
"""


def test_v06_snapshot_reads_credential_and_instance(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "fleet-v06.ttl"
        path.write_text(_snapshot_v06_ttl())
        memberships, status = load_snapshot_memberships(str(path))
        assert status["available"] is True
        membership = memberships[0]
        assert membership["agent_id"] == PC_DID
        # Legacy SubjectId/LegacyKeyId and bare Registered labels normalize
        # onto the canonical v0.8 forms at the reader boundary.
        assert membership["did_class"] == "DidClassKey"
        assert membership["registration_state"] == "RegistrationStateRegistered"
        assert membership["host_name"] == "ws-1"
        assert membership["deployment_scope"] == "DedicatedLocal"
        assert membership["asserted_by"] == "oracle-directory"
    finally:
        store.close()


SUBJECT_DID = "did:integrity:agent:" + "a" * 26


def _snapshot_v07_ttl() -> str:
    return f"""
@prefix xb: <https://ontology.xibalba.solutions/ns#> .
@prefix xbi: <https://ontology.xibalba.solutions/instances#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<{SUBJECT_DID}> a xb:Agent ; xb:currentDid "{SUBJECT_DID}" ;
    xb:hasSubject <xbi:subject/s7> ; xb:activeIdentity <xbi:identity/i7> .
<xbi:subject/s7> a xb:Subject .
<xbi:identity/i7> a xb:Identity ; xb:hasSubject <xbi:subject/s7> ;
    xb:identityDid "{SUBJECT_DID}" ; xb:didClass xb:SubjectId .
<xbi:instance/run7> a xb:AgentInstance ; xb:instanceOf <{SUBJECT_DID}> ;
    xb:runsOn <xbi:host/ws-7> ; xb:deploymentScope xb:DedicatedLocal .
<xbi:host/ws-7> a xb:Host ; xb:hostName "ws-7" .
<xbi:membership/shield/m7> a xb:FleetMembership ; xb:memberAgent <{SUBJECT_DID}> ;
    xb:memberOf <xbi:tenant/jacob-v-universe-org> ; xb:registrationState xb:Registered ;
    xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
"""


def test_v07_subject_did_membership_is_tenant_scoped(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "fleet-v07.ttl"
        path.write_text(_snapshot_v07_ttl())
        memberships, status = load_snapshot_memberships(str(path), validate=True)
        assert status["available"] is True and status["membership_count"] == 1
        # The projected membership graph conforms to the shared v0.8 shapes.
        assert status["validation"]["checked"] is True, status["validation"]
        assert status["validation"]["conforms"] is True, status["validation"]
        assert status["validation"]["shapes"]["fleet-projection"]["conforms"] is True
        assert status["validation"]["shapes"]["agent-registration"]["conforms"] is True

        mine = build_fleet_projection(
            store, tenant_id="jacob-v-universe-org",
            memberships=memberships, snapshot_status=status,
        )
        assert [a["agent_id"] for a in mine["agents"]] == [SUBJECT_DID]
        agent = mine["agents"][0]
        assert agent["did_class"] == "DidClassSubject"
        assert agent["deployment_scope"] == "DedicatedLocal"
        assert agent["hosts"][0]["host_name"] == "ws-7"
        # A host named once by IRI and once by hostName is one host, not two.
        assert agent["identity_conflict"] is False

        # A membership for jacob-v-universe-org is not part of tenant-a's fleet.
        theirs = build_fleet_projection(
            store, tenant_id="tenant-a", memberships=memberships, snapshot_status=status,
        )
        assert all(a["agent_id"] != SUBJECT_DID for a in theirs["agents"])
    finally:
        store.close()


def test_validation_reports_unavailable_ontology(tmp_path, monkeypatch):
    path = tmp_path / "fleet.ttl"
    path.write_text(_snapshot_v06_ttl())
    monkeypatch.setitem(sys.modules, "xibalba_ontology", None)
    memberships, status = load_snapshot_memberships(str(path), validate=True)
    assert status["available"] is True and memberships
    assert status["validation"]["checked"] is False
    assert "unavailable" in status["validation"]["reason"]


def test_missing_snapshot_is_reported_not_fatal(tmp_path):
    memberships, status = load_snapshot_memberships(None)
    assert memberships == [] and status["configured"] is False
    memberships, status = load_snapshot_memberships(str(tmp_path / "nope.ttl"))
    assert memberships == [] and status["configured"] is True and status["available"] is False
    assert "error" in status


def test_agents_endpoint_empty_tenant_gets_empty_roster(tmp_path, monkeypatch):
    monkeypatch.setenv("XIBALBA_ORACLE_URL", "http://127.0.0.1:1")
    monkeypatch.delenv("SHIELD_FLEET_SNAPSHOT_FILE", raising=False)
    monkeypatch.delenv("BCC_ONTOLOGY_GRANTS_FILE", raising=False)
    store = ShieldStore(tmp_path / "shield.sqlite3")
    handler = make_handler(store=store, admin_token=ADMIN)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import json
        import urllib.request

        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/api/shield/agents?tenant_id=nobody",
            headers={"Authorization": f"Bearer {ADMIN}"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode())
        assert payload["agents"] == []
        assert payload["tenant_id"] == "nobody"
        assert payload["sources"]["ontology_snapshot"]["configured"] is False
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_agents_endpoint_resolves_the_only_tenant(tmp_path, monkeypatch):
    monkeypatch.delenv("SHIELD_TENANT_ID", raising=False)
    monkeypatch.delenv("SHIELD_FLEET_SNAPSHOT_FILE", raising=False)
    monkeypatch.delenv("BCC_ONTOLOGY_GRANTS_FILE", raising=False)
    store = _store(tmp_path)
    handler = make_handler(store=store, admin_token=ADMIN)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        import json
        import urllib.request

        req = urllib.request.Request(
            f"http://127.0.0.1:{server.server_port}/api/shield/agents",
            headers={"Authorization": f"Bearer {ADMIN}"},
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            payload = json.loads(resp.read().decode())
        # One tenant in the store: an unscoped admin request resolves it
        # instead of returning an empty fleet.
        assert payload["tenant_id"] == "tenant-a"
        assert [a["agent_id"] for a in payload["agents"]] == [PC_DID]
    finally:
        server.shutdown()
        server.server_close()
        store.close()


def test_same_handle_on_two_devices_is_two_instances(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    try:
        store.enroll_device(tenant_id="tenant-a", device_id="pc-1", device_role="workstation", base_url="http://test")
        store.bind_integrity_agent(tenant_id="tenant-a", device_id="pc-1", agent_id=PC_DID, registration_status="registered")
        store.enroll_device(tenant_id="tenant-a", device_id="rachel-1", device_role="nurse-rachel", base_url="http://test")
        store.bind_integrity_agent(tenant_id="tenant-a", device_id="rachel-1", agent_id=RACHEL_OP_DID, registration_status="registered")
        identities = {
            PC_DID: {"did": PC_DID, "handle": "shield.local", "display_name": "shield.local"},
            RACHEL_OP_DID: {"did": RACHEL_OP_DID, "handle": "shield.local", "display_name": "shield.local"},
        }
        projection = build_fleet_projection(store, tenant_id="tenant-a", identities=identities)
        by_did = {agent["agent_id"]: agent for agent in projection["agents"]}
        # Same product handle, different instances: identity is the DID + host, not the name.
        assert by_did[PC_DID]["instance_label"] == "shield.local@pc-1"
        assert by_did[RACHEL_OP_DID]["instance_label"] == "shield.local@rachel-1"
        assert by_did[PC_DID]["harness"] == "DaemonHarness"
        assert by_did[RACHEL_OP_DID]["harness"] == "CustomHarness"
        assert all(agent["identity_conflict"] is False for agent in projection["agents"])
    finally:
        store.close()


def test_one_did_on_two_hosts_is_an_identity_conflict(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "duplicate-hosts.ttl"
        path.write_text(f"""
@prefix xb: <https://ontology.xibalba.solutions/ns#> .
@prefix xbi: <https://ontology.xibalba.solutions/instances#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .

<{PC_DID}> a xb:Agent ; xb:did "{PC_DID}" ;
    xb:runsOn <xbi:host/host-1>, <xbi:host/host-2> .
<xbi:host/host-1> a xb:Host ; xb:hostName "host-1" .
<xbi:host/host-2> a xb:Host ; xb:hostName "host-2" .
<xbi:membership/shield/m1> a xb:FleetMembership ; xb:memberAgent <{PC_DID}> ;
    xb:memberOf <xbi:tenant/tenant-a> ; xb:registrationState xb:Registered ;
    xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
<xbi:membership/shield/m2> a xb:FleetMembership ; xb:memberAgent <{PC_DID}> ;
    xb:memberOf <xbi:tenant/tenant-b> ; xb:registrationState xb:Registered ;
    xb:observedOn "shield" ; xb:assertedBy "oracle-directory" .
""")
        memberships, status = load_snapshot_memberships(str(path))
        assert status["available"] is True
        projection = build_fleet_projection(
            store, tenant_id="tenant-a", memberships=memberships, snapshot_status=status
        )
        agent = next(item for item in projection["agents"] if item["agent_id"] == PC_DID)
        # runsOn is functional in the ontology: two hosts for one DID is a defect, not a merge.
        assert agent["identity_conflict"] is True
        assert {host["host_name"] for host in agent["hosts"]} == {"host-1", "host-2"}
    finally:
        store.close()


def test_shared_cloud_reasoning_scope_spans_member_tenants(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "fleet.ttl"
        path.write_text(_snapshot_ttl())
        memberships, status = load_snapshot_memberships(str(path))
        projection = build_fleet_projection(
            store, tenant_id="tenant-a", identities=_identities(),
            memberships=memberships, snapshot_status=status,
        )
        cloud = {agent["agent_id"]: agent for agent in projection["agents"]}[CLOUD_DID]
        assert cloud["deployment_scope"] == "SharedCloud"
        assert cloud["instance_label"] == "shield.cloud@shared-cloud"
        assert cloud["reasoning_scope"]["tenants"] == ["tenant-a", "tenant-rachel"]
        assert cloud["reasoning_scope"]["derived"] is True
    finally:
        store.close()


def test_dedicated_local_instance_label_uses_snapshot_host(tmp_path):
    store = _store(tmp_path)
    try:
        path = tmp_path / "fleet.ttl"
        path.write_text(_snapshot_ttl())
        memberships, status = load_snapshot_memberships(str(path))
        projection = build_fleet_projection(
            store, tenant_id="tenant-a", identities=_identities(),
            memberships=memberships, snapshot_status=status,
        )
        pc = {agent["agent_id"]: agent for agent in projection["agents"]}[PC_DID]
        assert pc["instance_label"] == "shield.local.pc@xibalba-workstation"
    finally:
        store.close()
