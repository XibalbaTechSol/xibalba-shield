"""Tests for Phase 3 Small Local Console (loopback API, offline break-glass, HITL, kill switches)."""

from __future__ import annotations

import json
import stat
import threading
import urllib.error
import urllib.request

import pytest
from integrity_sdk.did import Keypair

from shield.a2a import did_for_keypair, verify_a2a_envelope
from shield.local_api import LocalCockpitState, create_local_cockpit_server


class _FakeBroker:
    def __init__(self) -> None:
        self.resumed: list[int] = []
        self.blocked_flows: list[tuple[str, int]] = []

    def resume(self, pid: int) -> None:
        self.resumed.append(pid)

    def block_flow(self, *, dst_ip: str, dst_port: int) -> None:
        self.blocked_flows.append((dst_ip, dst_port))


class _FakeOfflineA2AClient:
    """Simulates a local A2A client whose cloud is offline (queues locally)."""

    def __init__(self) -> None:
        self.queued: list[tuple[str, dict]] = []

    @property
    def outbox(self):
        parent = self

        class _Outbox:
            def pending_count(self) -> int:
                return len(parent.queued)

        return _Outbox()

    def send_task(self, task_type: str, payload: dict, *, flush: bool = True) -> None:
        self.queued.append((task_type, payload))


def test_local_cockpit_refuses_non_loopback_bind():
    kp = Keypair.generate()
    state = LocalCockpitState(device_id="dev-1", device_keypair=kp)
    with pytest.raises(ValueError, match="loopback"):
        create_local_cockpit_server(state, host="0.0.0.0", port=0)


def test_local_cockpit_offline_break_glass_hitl_and_kill_switches(tmp_path):
    kp = Keypair.generate()
    cloud_kp = Keypair.generate()
    broker = _FakeBroker()
    offline_a2a = _FakeOfflineA2AClient()
    t3_flag = tmp_path / "tier3_disabled"
    rc_flag = tmp_path / "remote_cmd_disabled"
    token_file = tmp_path / "cockpit.token"

    proc_states = {4242: "stopped", 9999: "exited"}
    state = LocalCockpitState(
        device_id="dev-workstation-1",
        device_keypair=kp,
        enforcement_mode="enforce",
        cloud_did=did_for_keypair(cloud_kp),
        action_broker=broker,
        a2a_client=offline_a2a,
        tier3_kill_switch_path=t3_flag,
        remote_command_kill_switch_path=rc_flag,
        process_state_reader=lambda pid: proc_states.get(pid, "exited"),
    )
    state.record_frozen_process(pid=4242, name="python3", reason="suspicious exec", event_id="evt-1")
    state.record_frozen_process(pid=9999, name="stale", reason="already gone", event_id="evt-2")
    state.add_hitl_request(
        request_id="hitl-req-1",
        tool_name="Bash",
        params_hash="sha256:abc",
        reason="destructive command",
    )

    server, token = create_local_cockpit_server(state, host="127.0.0.1", port=0, token_path=token_file)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 0. Token file has strict 0600 permissions
        mode = stat.S_IMODE(token_file.stat().st_mode)
        assert mode == 0o600

        # 1. Unauthenticated /local/status -> HTTP 401
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/local/status", timeout=5)
        assert exc_info.value.code == 401

        auth_headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

        # 2. Loopback HTML cockpit renders & /.well-known/agent.json advertises shield.local
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            assert resp.status == 200
            page = resp.read().decode("utf-8")
            assert "__SHIELD_LOCAL_API__" in page
            assert ("Local Device Cockpit" in page) or ("Shield" in page)

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/.well-known/agent.json", timeout=5) as resp:
            card = json.loads(resp.read().decode("utf-8"))
            assert card["agent_id"] == "shield.local"
            assert card["did"] == did_for_keypair(kp)

        # 3. Status reports OS-verified stopped count (only PID 4242, not exited PID 9999)
        req = urllib.request.Request(f"http://127.0.0.1:{port}/local/status", headers=auth_headers)
        with urllib.request.urlopen(req, timeout=5) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        assert st["scope"] == "single_device_local"
        assert st["frozen_count"] == 1
        assert st["pending_hitl_count"] == 1

        # 4. Kill switches write & remove real filesystem flags offline
        ks_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/kill-switch",
            data=json.dumps({"tier3_disabled": True, "remote_commands_disabled": True}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ks_req, timeout=5) as resp:
            ks = json.loads(resp.read().decode("utf-8"))["kill_switches"]
        assert ks == {"tier3_disabled": True, "remote_commands_disabled": True}
        assert t3_flag.exists() and rc_flag.exists()

        # 5. Break-glass local resume works offline
        res_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/frozen/4242/resume",
            data=b"{}",
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(res_req, timeout=5) as resp:
            res_data = json.loads(resp.read().decode("utf-8"))
        assert res_data["ok"] is True
        assert broker.resumed == [4242]

        # 6. Local HITL approval signs a real integrity.a2a/v1 envelope and queues it offline
        hitl_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/hitl/hitl-req-1/decide",
            data=json.dumps({"decision": "approve", "approver": "jacob@local"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(hitl_req, timeout=5) as resp:
            hitl_data = json.loads(resp.read().decode("utf-8"))
        assert hitl_data["ok"] is True
        assert hitl_data["a2a_synced"] is True
        ver = verify_a2a_envelope(
            hitl_data["item"]["signed_envelope"],
            expected_recipient_did=did_for_keypair(cloud_kp),
        )
        assert ver.verified is True
        assert len(offline_a2a.queued) == 1
        assert offline_a2a.queued[0][0] == "shield.hitl.decision.v1"

        # 7. Device protection mode, quarantine, and malicious tasks audit
        state.record_malicious_task(
            task_id="mal-1",
            agent_id="rogue-agent-7",
            tool_name="raw_disk_wipe",
            severity="CRITICAL",
            action_taken="BLOCKED",
            reason="Blocked destructive disk wipe attempt",
            params_hash="sha256:badbeef",
        )
        mt_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/malicious-tasks", headers=auth_headers)
        with urllib.request.urlopen(mt_req, timeout=5) as resp:
            tasks = json.loads(resp.read().decode("utf-8"))["tasks"]
        assert len(tasks) == 1 and tasks[0]["agent_id"] == "rogue-agent-7"

        pm_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/protection-mode",
            data=json.dumps({"mode": "quarantine", "reason": "incident"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(pm_req, timeout=5) as resp:
            pm = json.loads(resp.read().decode("utf-8"))
        assert pm["device_quarantined"] is True

        qa_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/quarantine/agent",
            data=json.dumps({"agent_id": "rogue-agent-7", "reason": "raw_disk_wipe"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(qa_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["ok"] is True

        rel_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/quarantine/release",
            data=json.dumps({"agent_id": "rogue-agent-7"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(rel_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["released"] is True

        # 8. Agent network traffic visibility & 1-click flow block
        state.record_agent_network_flow(
            flow_id="flow-1",
            agent_id="rogue-agent-7",
            pid=4242,
            process_name="python3",
            dst_ip="198.51.100.42",
            dst_port=4444,
            dst_host="c2.evil.invalid",
            severity="CRITICAL",
            verdict="SUSPICIOUS",
            reason="Outbound connection to known reverse-shell port 4444",
        )
        net_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/agent-network", headers=auth_headers)
        with urllib.request.urlopen(net_req, timeout=5) as resp:
            net_data = json.loads(resp.read().decode("utf-8"))
        assert len(net_data["flows"]) == 1 and net_data["flows"][0]["dst_port"] == 4444

        blk_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/agent-network/block",
            data=json.dumps({"dst_ip": "198.51.100.42", "dst_port": 4444, "agent_id": "rogue-agent-7"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(blk_req, timeout=5) as resp:
            blk = json.loads(resp.read().decode("utf-8"))
        assert blk["ok"] is True and blk["broker_applied"] is True
        assert broker.blocked_flows == [("198.51.100.42", 4444)]
        assert state.list_agent_network_flows()[0]["verdict"] == "BLOCKED"

        # 9. Active agents roster, protected paths vault, posture, air-gap, and signed audit export
        state.register_agent(agent_id="claude-worker-2", runtime="claude-code", pid=4242, registered=True)
        state.record_secret_redaction(agent_id="claude-worker-2", secret_kind="AWS_KEY", tool_name="read_env")
        eg_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/agents/egress-profile",
            data=json.dumps({"agent_id": "claude-worker-2", "egress_profile": "air_gapped"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(eg_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["agent"]["egress_profile"] == "air_gapped"

        vt_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/vault/toggle",
            data=json.dumps({"path": "~/.config/google-chrome", "locked": True}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(vt_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["protected_path"]["locked"] is True

        ag_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/air-gap",
            data=json.dumps({"enabled": True}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ag_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["air_gapped"] is True

        exp_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/audit-export", headers=auth_headers)
        with urllib.request.urlopen(exp_req, timeout=5) as resp:
            exported = json.loads(resp.read().decode("utf-8"))
        assert exported["bundle"]["schema"] == "xibalba.shield.local-audit-bundle.v1"
        assert exported["bundle"]["air_gapped"] is True
        assert exported["bundle"]["vault"]["total_redactions"] == 1
        assert exported["signer_public_key"] == kp.public_key_multibase()
        assert len(exported["signature"]) > 20

        # 10. Network port monitor & live activity graphs series
        state.record_monitored_port(
            port=4444, bind_address="0.0.0.0", protocol="TCP", state="LISTEN", pid=5188, process_name="node"
        )
        ports_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/ports", headers=auth_headers)
        with urllib.request.urlopen(ports_req, timeout=5) as resp:
            ports_data = json.loads(resp.read().decode("utf-8"))
        assert ports_data["listening_count"] >= 1
        assert any(p["port"] == 4444 and p["suspicious"] is True for p in ports_data["ports"])

        act_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/activity-series", headers=auth_headers)
        with urllib.request.urlopen(act_req, timeout=5) as resp:
            act_data = json.loads(resp.read().decode("utf-8"))
        assert 1 <= len(act_data["buckets"]) <= 12
        assert act_data["totals"]["blocked"] >= 1
        assert act_data["totals"]["network_flows"] >= 1
        assert act_data["totals"]["redactions"] >= 1

        # 11. Real host PC time-series telemetry (CPU, RAM/Swap, Load, Net I/O, Disk I/O, TCP states, Thermals, Scheduler)
        res_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/resources", headers=auth_headers)
        with urllib.request.urlopen(res_req, timeout=5) as resp:
            res_data = json.loads(resp.read().decode("utf-8"))
        assert 0.0 <= res_data["current"]["cpu_pct"] <= 100.0
        assert 0.0 < res_data["current"]["ram_pct"] <= 100.0
        assert 0.0 <= res_data["current"]["swap_pct"] <= 100.0
        assert res_data["current"]["ram_total_gb"] > 0
        assert res_data["current"]["shield_rss_mb"] > 0
        for key in (
            "load_1m", "load_5m", "load_15m",
            "net_rx_kbps", "net_tx_kbps",
            "disk_read_kbps", "disk_write_kbps",
            "tcp_established", "tcp_listen", "tcp_time_wait",
            "cpu_temp_c", "ctxt_kps", "intr_kps",
        ):
            assert key in res_data["current"], f"missing current telemetry key {key}"
            assert key in res_data["buckets"][-1], f"missing bucket telemetry key {key}"
        assert 1 <= len(res_data["buckets"]) <= 12
    finally:
        server.shutdown()
        server.server_close()


def test_known_harness_catalog_matches_oracle_keepers():
    """Topology graph is built from KNOWN_AGENT_HARNESSES matched on /proc;
    retired identities must not resurrect as graph nodes (2026-12-22 cleanup)."""
    from shield.local_api import KNOWN_AGENT_HARNESSES

    handles = {h["handle"] for h in KNOWN_AGENT_HARNESSES}
    assert handles == {
        "xibalba.shield", "xibalba.hermes", "agy", "quant", "nurse.rachel",
        "xibalba.claude", "xibalba.sovereign.v2", "nurse.rachel (pca-os harness)",
    }
    dids = {h["agent_id"] for h in KNOWN_AGENT_HARNESSES}
    # Deleted / stale DIDs: xibalba.agent, xibalba.agy, xibalba.codex,
    # shield.cloud fixture, stale nurse-rachel fixture.
    for stale in (
        "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861",
        "did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a",
        "did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5",
        "did:integrity:228c2bfa6b1fde21e026115b38f249a492b668125b2efe816d15340e62dc7afa",
        "did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346",
    ):
        assert stale not in dids


def test_local_cockpit_serves_unified_ui_dist_with_context_bootstrap(tmp_path):
    """The unified operator console (ui/dist) is served at 8788 with the
    local-context bootstrap; the legacy inline cockpit's route spellings
    (/local/airgap, /local/ports/block) keep working."""
    dist = tmp_path / "ui-dist"
    assets = dist / "assets"
    assets.mkdir(parents=True)
    (dist / "index.html").write_text(
        "<!doctype html><html><head><title>Shield</title></head><body>app</body></html>",
        encoding="utf-8",
    )
    (assets / "app.js").write_text("console.log('unified');", encoding="utf-8")

    kp = Keypair.generate()
    state = LocalCockpitState(device_id="dev-unified-1", device_keypair=kp)
    state.record_monitored_port(
        port=4444, bind_address="0.0.0.0", protocol="TCP", state="LISTEN", pid=5188, process_name="node"
    )
    server, token = create_local_cockpit_server(state, host="127.0.0.1", port=0, ui_dist_dir=dist)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    auth_headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            page = resp.read().decode("utf-8")
        assert "__SHIELD_LOCAL_API__" in page
        assert token in page
        assert "__SHIELD_UI_CONTEXT__" in page
        assert '"mode": "local"' in page
        assert '"localActions": true' in page
        assert "dev-unified-1" in page

        with urllib.request.urlopen(f"http://127.0.0.1:{port}/assets/app.js", timeout=5) as resp:
            assert resp.status == 200
            assert "unified" in resp.read().decode("utf-8")

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/assets/missing.js", timeout=5)
        assert exc_info.value.code == 404

        # Legacy alias: /local/airgap -> /local/air-gap
        alias_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/airgap",
            data=json.dumps({"enabled": True}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(alias_req, timeout=5) as resp:
            assert json.loads(resp.read().decode("utf-8"))["air_gapped"] is True

        # Legacy inline-cockpit port block resolves via the port snapshot.
        blk_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/ports/block",
            data=json.dumps({"port": 4444, "proto": "tcp"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(blk_req, timeout=5) as resp:
            blocked = json.loads(resp.read().decode("utf-8"))
        assert blocked["ok"] is True
        assert blocked["destination"] == "0.0.0.0:4444"
    finally:
        server.shutdown()
        server.server_close()
