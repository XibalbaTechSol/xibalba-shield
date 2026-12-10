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

        from shield.local_api import _render_cockpit_html
        cockpit_html = _render_cockpit_html(token, "https://cloud.xibalba.io").decode("utf-8")
        assert "Host Hardware Security Posture" in cockpit_html
        assert "hw-posture-body" in cockpit_html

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

        pos_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/posture", headers=auth_headers)
        with urllib.request.urlopen(pos_req, timeout=5) as resp:
            pos_data = json.loads(resp.read().decode("utf-8"))
        assert "hardware" in pos_data
        assert "secure_boot" in pos_data["hardware"]
        assert "disk_encryption" in pos_data["hardware"]
        assert "tpm" in pos_data["hardware"]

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
        assert len(act_data["buckets"]) == 12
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
        assert len(res_data["buckets"]) == 12

        # 12. Network flow block & unblock
        unblock_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/agent-network/unblock",
            data=json.dumps({"dst_ip": "1.2.3.4", "dst_port": 443}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(unblock_req, timeout=5) as resp:
            unblock_data = json.loads(resp.read().decode("utf-8"))
        assert unblock_data["ok"] is True
        assert unblock_data["unblocked"] is True

        # 13. Allowlists CRUD
        cmd_add = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/allowlists/commands/add",
            data=json.dumps({"pattern": "cargo test", "description": "Rust test suite"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(cmd_add, timeout=5) as resp:
            cmd_rec = json.loads(resp.read().decode("utf-8"))
        assert cmd_rec["command"]["pattern"] == "cargo test"

        dom_add = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/allowlists/domains/add",
            data=json.dumps({"domain": "api.tokenlab.amd.com", "description": "AMD Token Lab"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(dom_add, timeout=5) as resp:
            dom_rec = json.loads(resp.read().decode("utf-8"))
        assert dom_rec["domain"]["domain"] == "api.tokenlab.amd.com"

        ign_add = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/allowlists/ignored-paths/add",
            data=json.dumps({"path": "~/.cache", "target_type": "directory", "reason": "temp caches"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ign_add, timeout=5) as resp:
            ign_rec = json.loads(resp.read().decode("utf-8"))
        assert ign_rec["ignored_path"]["path"] == "~/.cache"

        al_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/allowlists", headers=auth_headers)
        with urllib.request.urlopen(al_req, timeout=5) as resp:
            al_data = json.loads(resp.read().decode("utf-8"))
        assert any(c["pattern"] == "cargo test" for c in al_data["commands"])
        assert any(d["domain"] == "api.tokenlab.amd.com" for d in al_data["domains"])
        assert any(p["path"] == "~/.cache" for p in al_data["ignored_paths"])

        # 14. Responders verification in status, posture, and GET /local/responders
        resp_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/responders", headers=auth_headers)
        with urllib.request.urlopen(resp_req, timeout=5) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
        responders = resp_data["responders"]
        assert len(responders) == 4
        keys = [r["key"] for r in responders]
        assert "freeze_process" in keys
        assert "freeze_cgroup" in keys
        assert "kill_process" in keys
        assert "block_flow" in keys
        assert all(r["reported"] is True and r["state"] == "Ready" for r in responders)

        # 15. Localhost UI Settings Toggle
        ui_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/settings/localhost-ui", headers=auth_headers)
        with urllib.request.urlopen(ui_req, timeout=5) as resp:
            ui_conf = json.loads(resp.read().decode("utf-8"))
        assert ui_conf["enabled"] is True

        # Toggle to disabled
        ui_dis_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/settings/localhost-ui",
            data=json.dumps({"enabled": False}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ui_dis_req, timeout=5) as resp:
            dis_res = json.loads(resp.read().decode("utf-8"))
        assert dis_res["localhost_ui"]["enabled"] is False

        # Browser GET / should now serve disabled cockpit HTML
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as resp:
            dis_page = resp.read().decode("utf-8")
            assert "Localhost Browser Cockpit Disabled" in dis_page

        # Re-enable localhost UI
        ui_en_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/settings/localhost-ui",
            data=json.dumps({"enabled": True}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ui_en_req, timeout=5) as resp:
            en_res = json.loads(resp.read().decode("utf-8"))
        assert en_res["localhost_ui"]["enabled"] is True

        # 16. Containment Actions Execution
        # Freeze cgroup
        fcg_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/actions/freeze-cgroup",
            data=json.dumps({"cgroup_path": "/sys/fs/cgroup", "pid": 4242}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(fcg_req, timeout=5) as resp:
            fcg_res = json.loads(resp.read().decode("utf-8"))
        assert fcg_res["ok"] is True
        assert fcg_res["action"] == "freeze_cgroup"

        # Kill process without destructive confirmation gate -> 403 Forbidden
        kill_blocked_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/actions/kill-process",
            data=json.dumps({"pid": 99999, "confirm_destructive": False}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_kill:
            urllib.request.urlopen(kill_blocked_req, timeout=5)
        assert exc_kill.value.code == 403
        kill_err = json.loads(exc_kill.value.read().decode("utf-8"))
        assert kill_err["error"] == "destructive_action_gate_required"

        # Block flow via action endpoint
        flow_act_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/actions/block-flow",
            data=json.dumps({"dst_ip": "198.51.100.2", "dst_port": 8080, "agent_id": "test-agent"}).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(flow_act_req, timeout=5) as resp:
            flow_act_res = json.loads(resp.read().decode("utf-8"))
        assert flow_act_res["ok"] is True
        assert flow_act_res["destination"] == "198.51.100.2:8080"

        # 17. Fleet, OPA, and Telemetry endpoints
        fleet_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/fleet", headers=auth_headers)
        with urllib.request.urlopen(fleet_req, timeout=5) as resp:
            fleet_data = json.loads(resp.read().decode("utf-8"))
        assert fleet_data["summary"]["total_devices"] >= 1
        assert len(fleet_data["devices"]) >= 1

        opa_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/opa/policies", headers=auth_headers)
        with urllib.request.urlopen(opa_req, timeout=5) as resp:
            opa_data = json.loads(resp.read().decode("utf-8"))
        assert "policies" in opa_data

        telem_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/telemetry/settings", headers=auth_headers)
        with urllib.request.urlopen(telem_req, timeout=5) as resp:
            telem_data = json.loads(resp.read().decode("utf-8"))
        assert telem_data["integrity_telemetry_enabled"] is True

        spans_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/telemetry/spans", headers=auth_headers)
        with urllib.request.urlopen(spans_req, timeout=5) as resp:
            spans_data = json.loads(resp.read().decode("utf-8"))
        assert "spans" in spans_data
        assert len(spans_data["spans"]) >= 1

        # 18. AIS tracking and reasoning endpoints
        ais_agents_req = urllib.request.Request(f"http://127.0.0.1:{port}/local/ais/agents", headers=auth_headers)
        with urllib.request.urlopen(ais_agents_req, timeout=5) as resp:
            ais_agents = json.loads(resp.read().decode("utf-8"))
        assert "agents" in ais_agents
        assert len(ais_agents["agents"]) >= 5

        ais_reasoning_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/ais/agents/agent:agy/reasoning",
            headers=auth_headers,
        )
        with urllib.request.urlopen(ais_reasoning_req, timeout=5) as resp:
            ais_reasoning = json.loads(resp.read().decode("utf-8"))
        assert ais_reasoning["agent_id"] == "agent:agy"
        assert ais_reasoning["status"] == "NOMINAL"
        assert len(ais_reasoning["reasoning_tokens"]) >= 3

        ais_history_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/ais/agents/agent:agy/history",
            headers=auth_headers,
        )
        with urllib.request.urlopen(ais_history_req, timeout=5) as resp:
            ais_history = json.loads(resp.read().decode("utf-8"))
        assert ais_history["agent_id"] == "agent:agy"
        assert len(ais_history["history"]) >= 10

        ais_rec_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/ais/record",
            data=json.dumps({
                "agent_id": "agent:agy",
                "compliance": 0.99,
                "grounding": 0.98,
                "anomaly_penalty": 0.01,
                "hardware_posture": 0.10,
                "reason": "Routine verified tool call",
            }).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(ais_rec_req, timeout=5) as resp:
            rec_res = json.loads(resp.read().decode("utf-8"))
        assert rec_res["ok"] is True
        assert rec_res["reading"]["agent_id"] == "agent:agy"
    finally:
        server.shutdown()
        server.server_close()
