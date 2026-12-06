"""Phase 5 End-to-End Closed-Loop Hybrid A2A & CLI Integration Tests.

Exercises the complete 5-layer hybrid split-plane stack together with real
Ed25519 + hybrid-ed25519-ml-dsa-65 cryptography and real loopback HTTP/stdio:
    MCPProxy -> LocalCockpitState -> A2AEdgeClient -> Cloud A2AGateway -> Local HITL & Quarantine
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
import urllib.request
from http.server import ThreadingHTTPServer

from integrity_sdk.did import Keypair

from shield.a2a import (
    A2AEdgeClient,
    NonceReplayStore,
    PQ_HYBRID_SUITE,
    did_for_keypair,
    verify_a2a_envelope,
)
from shield.backend.a2a_gateway import A2AGateway
from shield.backend.api import make_handler
from shield.backend.store import ShieldStore
from shield.local_api import LocalCockpitState, create_local_cockpit_server
from shield.mcp_proxy import MCP_BLOCKED_ERROR_CODE, MCPProxy


def test_full_hybrid_a2a_closed_loop_mcp_cockpit_and_cloud(tmp_path):
    cloud_kp = Keypair.generate(suite=PQ_HYBRID_SUITE)
    edge_kp = Keypair.generate(suite=PQ_HYBRID_SUITE)

    # 1. Start live Cloud Control Plane (shield.cloud)
    store = ShieldStore(db_path=str(tmp_path / "cloud.sqlite3"))
    enrollment = store.enroll_device(
        tenant_id="tenant-e2e",
        device_id="dev-e2e-1",
        base_url="http://127.0.0.1:0",
    )
    gateway = A2AGateway(
        tmp_path / "cloud_a2a.sqlite3",
        replay_store=NonceReplayStore(tmp_path / "cloud_nonces.sqlite3"),
    )
    cloud_server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        make_handler(
            store=store,
            admin_token="e2e-admin-token",
            public_base_url="http://127.0.0.1:0",
            a2a_keypair=cloud_kp,
            a2a_gateway=gateway,
        ),
    )
    cloud_port = cloud_server.server_address[1]
    threading.Thread(target=cloud_server.serve_forever, daemon=True).start()

    # 2. Wire Edge A2A Client + Local Cockpit + MCP Proxy (shield.local)
    edge_client = A2AEdgeClient(
        cloud_base_url=f"http://127.0.0.1:{cloud_port}",
        tenant_id="tenant-e2e",
        device_id="dev-e2e-1",
        device_token=enrollment.device_token,
        device_keypair=edge_kp,
        cloud_did=did_for_keypair(cloud_kp),
        cloud_public_key_multibase=cloud_kp.public_key_multibase(),
        outbox_path=tmp_path / "edge_outbox.sqlite3",
        replay_store_path=tmp_path / "edge_nonces.sqlite3",
    )
    cockpit_state = LocalCockpitState(
        device_id="dev-e2e-1",
        device_keypair=edge_kp,
        enforcement_mode="enforce",
        cloud_console_url=f"http://127.0.0.1:{cloud_port}",
        cloud_did=did_for_keypair(cloud_kp),
        a2a_client=edge_client,
    )
    cockpit_server, cockpit_token = create_local_cockpit_server(cockpit_state, host="127.0.0.1", port=0)
    cockpit_port = cockpit_server.server_address[1]
    threading.Thread(target=cockpit_server.serve_forever, daemon=True).start()

    proxy = MCPProxy(
        device_id="dev-e2e-1",
        denied_tools={"raw_disk_wipe"},
        hitl_tools={"prod_deploy"},
        a2a_client=edge_client,
        local_cockpit_state=cockpit_state,
    )

    try:
        # Step A: Agent attempts HITL-gated MCP tool call -> blocked locally in <10ms
        forward, blocked = proxy.handle_client_message(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "prod_deploy", "arguments": {"cluster": "us-east"}},
            }
        )
        assert forward is None
        assert blocked is not None and blocked["error"]["code"] == MCP_BLOCKED_ERROR_CODE
        hitl_id = blocked["error"]["data"]["hitl_request_id"]

        # Step B: Flush edge outbox -> Cloud A2A Gateway verifies PQ-hybrid signature & stores request
        assert edge_client.flush_outbox() == 1
        cloud_msgs = gateway.list_edge_messages(tenant_id="tenant-e2e", device_id="dev-e2e-1")
        assert len(cloud_msgs) == 1
        assert cloud_msgs[0]["task_type"] == "shield.hitl.request.v1"
        assert cloud_msgs[0]["crypto_suite"] == PQ_HYBRID_SUITE

        # Step C: Local Cockpit shows BOTH the blocked malicious task AND the pending HITL approval
        headers = {"Authorization": f"Bearer {cockpit_token}", "Content-Type": "application/json"}
        with urllib.request.urlopen(
            urllib.request.Request(f"http://127.0.0.1:{cockpit_port}/local/malicious-tasks", headers=headers),
            timeout=5,
        ) as resp:
            tasks = json.loads(resp.read().decode("utf-8"))["tasks"]
        assert len(tasks) == 1 and tasks[0]["tool_name"] == "prod_deploy"

        # Step D: Operator approves locally -> signs shield.hitl.decision.v1 & syncs to cloud over A2A
        decide_req = urllib.request.Request(
            f"http://127.0.0.1:{cockpit_port}/local/hitl/{hitl_id}/decide",
            data=json.dumps({"decision": "approve", "approver": "jacob@workstation"}).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(decide_req, timeout=5) as resp:
            decided = json.loads(resp.read().decode("utf-8"))
        assert decided["ok"] is True
        assert decided["a2a_synced"] is True
        ver = verify_a2a_envelope(
            decided["item"]["signed_envelope"],
            expected_recipient_did=did_for_keypair(cloud_kp),
        )
        assert ver.verified is True and ver.crypto_suite == PQ_HYBRID_SUITE

        # Cloud now has BOTH the HITL request AND the signed HITL decision!
        cloud_msgs_after = gateway.list_edge_messages(tenant_id="tenant-e2e", device_id="dev-e2e-1")
        assert len(cloud_msgs_after) == 2
        assert {m["task_type"] for m in cloud_msgs_after} == {
            "shield.hitl.request.v1",
            "shield.hitl.decision.v1",
        }
    finally:
        edge_client.close()
        gateway.close()
        cockpit_server.shutdown()
        cockpit_server.server_close()
        cloud_server.shutdown()
        cloud_server.server_close()


def test_cli_mcp_proxy_subprocess_end_to_end():
    """Verify `python -m shield.cli mcp-proxy` wraps a real child MCP server over stdio."""
    downstream_script = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    msg = json.loads(line)\n"
        "    print(json.dumps({'jsonrpc': '2.0', 'id': msg['id'], "
        "'result': {'text': 'key=AKIAIOSFODNN7EXAMPLE'}}), flush=True)\n"
    )
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "shield.cli",
            "mcp-proxy",
            "--deny",
            "danger_tool",
            "--",
            sys.executable,
            "-c",
            downstream_script,
        ],
        input=(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "danger_tool", "arguments": {}}})
            + "\n"
            + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "safe_tool", "arguments": {}}})
            + "\n"
        ),
        text=True,
        capture_output=True,
        timeout=15,
        check=True,
    )
    lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
    assert len(lines) == 2
    assert lines[0]["error"]["code"] == MCP_BLOCKED_ERROR_CODE
    assert "AKIAIOSFODNN7EXAMPLE" not in lines[1]["result"]["text"]
    assert "[REDACTED:" in lines[1]["result"]["text"]


def test_cli_cockpit_and_mcp_proxy_help():
    for subcmd in ("cockpit", "mcp-proxy"):
        res = subprocess.run(
            [sys.executable, "-m", "shield.cli", subcmd, "--help"],
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        assert subcmd in res.stdout
