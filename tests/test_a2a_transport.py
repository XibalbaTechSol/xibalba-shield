"""End-to-end and adversarial tests for Phase 2 Edge<->Cloud A2A Transport."""

from __future__ import annotations

import json
import threading
import time
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest
from integrity_sdk.did import Keypair

from shield.a2a import (
    A2AEdgeClient,
    NonceReplayStore,
    PQ_HYBRID_SUITE,
    TASK_ADJUDICATION,
    TASK_COMMAND,
    TASK_ESCALATION,
    TASK_HITL_DECISION,
    did_for_keypair,
)
from shield.agent_core.tier3_consumer import Tier3Consumer
from shield.backend.a2a_gateway import A2AGateway
from shield.backend.api import make_handler
from shield.backend.store import ShieldStore


class _FakeActionBroker:
    def __init__(self) -> None:
        self.frozen: list[int] = []
        self.resumed: list[int] = []

    def freeze(self, pid: int) -> None:
        self.frozen.append(pid)

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)


def _start_backend(tmp_path, *, cloud_kp: Keypair, max_dev_cmds: int = 10):
    store = ShieldStore(db_path=str(tmp_path / "shield.sqlite3"))
    enrollment = store.enroll_device(
        tenant_id="tenant-a",
        device_id="dev-edge-1",
        base_url="http://127.0.0.1:0",
    )
    gateway = A2AGateway(
        tmp_path / "a2a_gateway.sqlite3",
        replay_store=NonceReplayStore(tmp_path / "cloud_nonces.sqlite3"),
        max_commands_per_device_window=max_dev_cmds,
    )
    handler = make_handler(
        store=store,
        admin_token="admin-secret-token",
        public_base_url="http://127.0.0.1:0",
        a2a_keypair=cloud_kp,
        a2a_gateway=gateway,
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, enrollment, gateway


def _admin_dispatch(port: int, payload: dict) -> tuple[int, dict]:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/api/a2a/dispatch",
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": "Bearer admin-secret-token",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode("utf-8"))


def test_full_closed_loop_escalation_long_poll_adjudication_and_resume(tmp_path):
    cloud_kp = Keypair.generate(suite=PQ_HYBRID_SUITE)
    edge_kp = Keypair.generate()
    server, port, enrollment, gateway = _start_backend(tmp_path, cloud_kp=cloud_kp)
    broker = _FakeActionBroker()
    consumer = Tier3Consumer(
        tmp_path / "tier3.sqlite3",
        action_broker=broker,
        mode="enforce",
        pid_identity=lambda pid: "proc-4242-start-999" if pid == 4242 else None,
        receipt_dir=tmp_path / "tier3_receipts",
    )
    hitl_received: list[dict] = []
    client = A2AEdgeClient(
        cloud_base_url=f"http://127.0.0.1:{port}",
        tenant_id="tenant-a",
        device_id="dev-edge-1",
        device_token=enrollment.device_token,
        device_keypair=edge_kp,
        cloud_did=did_for_keypair(cloud_kp),
        cloud_public_key_multibase=cloud_kp.public_key_multibase(),
        outbox_path=tmp_path / "edge_outbox.sqlite3",
        replay_store_path=tmp_path / "edge_nonces.sqlite3",
        tier3_consumer=consumer,
        action_broker=broker,
        pid_identity=lambda pid: "proc-4242-start-999" if pid == 4242 else None,
        on_hitl_decision=lambda payload, env: hitl_received.append(payload),
    )

    try:
        # 1. Edge sends signed escalation -> cloud verifies & stores
        esc_env = client.send_task(
            TASK_ESCALATION,
            {
                "event_id": "evt-4242",
                "device_id": "dev-edge-1",
                "evidence": {"tool_name": "Bash", "digest": "sha256:deadbeef"},
            },
        )
        assert client.outbox.pending_count() == 0
        stored = gateway.list_edge_messages(tenant_id="tenant-a", device_id="dev-edge-1")
        assert len(stored) == 1
        assert stored[0]["message_id"] == esc_env["message_id"]

        # 2. Edge starts long-poll inbox in background; cloud dispatches signed adjudication -> wakes up immediately
        poll_results: list = []
        poll_started = time.monotonic()

        def _poller():
            poll_results.extend(client.poll_once(wait_seconds=5.0))

        t = threading.Thread(target=_poller, daemon=True)
        t.start()
        time.sleep(0.15)  # let long-poll enter wait state

        status, _ = _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_ADJUDICATION,
                "payload": {
                    "event_id": "evt-4242",
                    "verdict": "release",
                    "reason": "verified benign build script",
                    "pid": 4242,
                    "pid_identity": "proc-4242-start-999",
                },
            },
        )
        assert status == 201
        t.join(timeout=3.0)
        elapsed = time.monotonic() - poll_started
        assert elapsed < 3.0
        assert len(poll_results) == 1
        assert poll_results[0].accepted is True
        assert poll_results[0].applied is True
        assert poll_results[0].reason == "resumed"
        assert broker.resumed == [4242]
        assert consumer.recorded_count() == 1

        # 3. Acked message must not be redelivered on next poll
        assert client.poll_once(wait_seconds=0.0) == []

        # 4. HITL decision delivery over A2A
        status, _ = _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_HITL_DECISION,
                "payload": {"request_id": "hitl-1", "decision": "approve", "approver": "operator@xibalba"},
            },
        )
        assert status == 201
        outcomes = client.poll_once(wait_seconds=0.0)
        assert len(outcomes) == 1 and outcomes[0].applied is True
        assert len(hitl_received) == 1 and hitl_received[0]["request_id"] == "hitl-1"
    finally:
        client.close()
        gateway.close()
        server.shutdown()
        server.server_close()


def test_offline_outbox_durability_and_reconnect_flush(tmp_path):
    cloud_kp = Keypair.generate()
    edge_kp = Keypair.generate()
    # Point at an unreachable local port first
    client = A2AEdgeClient(
        cloud_base_url="http://127.0.0.1:1",
        tenant_id="tenant-a",
        device_id="dev-edge-1",
        device_token="placeholder",
        device_keypair=edge_kp,
        cloud_did=did_for_keypair(cloud_kp),
        cloud_public_key_multibase=cloud_kp.public_key_multibase(),
        outbox_path=tmp_path / "outbox.sqlite3",
        replay_store_path=tmp_path / "nonces.sqlite3",
        timeout_seconds=1.0,
    )
    # Sending while offline must NOT raise and must persist durably
    client.send_task(
        TASK_ESCALATION,
        {"event_id": "evt-offline-1", "device_id": "dev-edge-1", "evidence": {"tool": "Write"}},
    )
    assert client.outbox.pending_count() == 1

    # Now bring cloud online and flush
    server, port, enrollment, gateway = _start_backend(tmp_path, cloud_kp=cloud_kp)
    try:
        client.cloud_base_url = f"http://127.0.0.1:{port}"
        client.device_token = enrollment.device_token
        flushed = client.flush_outbox()
        assert flushed == 1
        assert client.outbox.pending_count() == 0
        assert len(gateway.list_edge_messages(tenant_id="tenant-a")) == 1
    finally:
        client.close()
        gateway.close()
        server.shutdown()
        server.server_close()


def test_remote_command_safety_gates_pid_reuse_kill_switch_and_rate_caps(tmp_path):
    cloud_kp = Keypair.generate()
    edge_kp = Keypair.generate()
    server, port, enrollment, gateway = _start_backend(tmp_path, cloud_kp=cloud_kp, max_dev_cmds=4)
    broker = _FakeActionBroker()
    kill_switch = tmp_path / "disable_remote_cmds"

    live_pids = {5001: "pid-5001-gen-1", 5002: "pid-5002-gen-2"}
    client = A2AEdgeClient(
        cloud_base_url=f"http://127.0.0.1:{port}",
        tenant_id="tenant-a",
        device_id="dev-edge-1",
        device_token=enrollment.device_token,
        device_keypair=edge_kp,
        cloud_did=did_for_keypair(cloud_kp),
        cloud_public_key_multibase=cloud_kp.public_key_multibase(),
        outbox_path=tmp_path / "outbox.sqlite3",
        replay_store_path=tmp_path / "nonces.sqlite3",
        action_broker=broker,
        pid_identity=lambda pid: live_pids.get(pid),
        remote_command_disabled_flag_path=kill_switch,
        remote_command_receipt_dir=tmp_path / "cmd_receipts",
        max_remote_commands_per_window=2,
    )
    try:
        # 1. Valid remote contain with matching PID identity -> freezes & writes receipt
        _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_COMMAND,
                "payload": {
                    "device_id": "dev-edge-1",
                    "action": "contain",
                    "pid": 5001,
                    "pid_identity": "pid-5001-gen-1",
                    "reason": "cross-host c2 correlation",
                },
            },
        )
        res = client.poll_once(wait_seconds=0.0)
        assert len(res) == 1 and res[0].applied is True
        assert broker.frozen == [5001]

        # 2. PID reuse mismatch -> refused fail-closed
        _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_COMMAND,
                "payload": {
                    "device_id": "dev-edge-1",
                    "action": "contain",
                    "pid": 5002,
                    "pid_identity": "pid-5002-OLD-GEN",
                    "reason": "stale pid",
                },
            },
        )
        res2 = client.poll_once(wait_seconds=0.0)
        assert len(res2) == 1 and res2[0].applied is False
        assert res2[0].reason == "pid_identity_mismatch"
        assert broker.frozen == [5001]

        # 3. Local kill switch blocks remote commands independently
        kill_switch.write_text("1", encoding="utf-8")
        _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_COMMAND,
                "payload": {
                    "device_id": "dev-edge-1",
                    "action": "contain",
                    "pid": 5002,
                    "pid_identity": "pid-5002-gen-2",
                    "reason": "blocked by kill switch",
                },
            },
        )
        res3 = client.poll_once(wait_seconds=0.0)
        assert len(res3) == 1 and res3[0].applied is False
        assert res3[0].reason == "remote_command_disabled"
        kill_switch.unlink()

        # 4. Local per-device rate cap (max=2; 2 already consumed above) -> trips
        _admin_dispatch(
            port,
            {
                "tenant_id": "tenant-a",
                "device_id": "dev-edge-1",
                "recipient_did": client.device_did,
                "task_type": TASK_COMMAND,
                "payload": {
                    "device_id": "dev-edge-1",
                    "action": "contain",
                    "pid": 5002,
                    "pid_identity": "pid-5002-gen-2",
                    "reason": "exceeds local cap",
                },
            },
        )
        res4 = client.poll_once(wait_seconds=0.0)
        assert len(res4) == 1 and res4[0].applied is False
        assert res4[0].reason == "remote_command_rate_cap"

        # 5. Cloud-side rate cap (max_dev_cmds=4 already hit) -> HTTP 429
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            _admin_dispatch(
                port,
                {
                    "tenant_id": "tenant-a",
                    "device_id": "dev-edge-1",
                    "recipient_did": client.device_did,
                    "task_type": TASK_COMMAND,
                    "payload": {
                        "device_id": "dev-edge-1",
                        "action": "contain",
                        "pid": 5002,
                        "pid_identity": "pid-5002-gen-2",
                        "reason": "exceeds cloud cap",
                    },
                },
            )
        assert exc_info.value.code == 429
    finally:
        client.close()
        gateway.close()
        server.shutdown()
        server.server_close()
