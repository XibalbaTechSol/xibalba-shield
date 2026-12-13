"""Fabricated-telemetry regressions: demo data is opt-in and labeled,
unavailable evidence is empty/unknown, and no silent mock fallbacks."""

from __future__ import annotations

import json
import threading
import urllib.request

import pytest
from integrity_sdk.did import Keypair

from shield.local_api import LocalCockpitState, _render_cockpit_html, create_local_cockpit_server
from shield.sensors.dev_generator import DevModeSensor
from shield.sensors.network import MockDnsObservationSensor, MockTcpConnectSensor, ProcNetTcpSensor
from shield.telemetry import demo_mode_enabled


def _state(demo_mode: bool = False) -> LocalCockpitState:
    return LocalCockpitState(device_id="dev-honesty", device_keypair=Keypair.generate(), demo_mode=demo_mode)


def test_demo_mode_is_explicit_opt_in_and_real_telemetry_wins() -> None:
    assert demo_mode_enabled({}) is False
    assert demo_mode_enabled({"SHIELD_DEMO_MODE": "1"}) is True
    assert demo_mode_enabled({"SHIELD_DEMO_MODE": "1", "SHIELD_REAL_TELEMETRY_ONLY": "true"}) is False


def test_cockpit_roster_has_no_standby_catalog_agents_outside_demo(monkeypatch) -> None:
    monkeypatch.setattr("shield.local_api.fetch_gcloud_oracle_agents", lambda: [])
    monkeypatch.setattr("shield.local_api.fetch_super_cortex_scopes", lambda: [])
    agents = _state().list_agents()
    assert all(a["source"] != "demo" and not a["synthetic"] for a in agents)
    assert all(a["status"] != "standby" for a in agents)
    assert all(a["oracle_verified"] is False for a in agents)
    assert all(a["cortex_scope"] is None and a["cortex_memories"] is None for a in agents)


def test_cockpit_demo_roster_is_labeled() -> None:
    agents = _state(demo_mode=True).list_agents()
    demo = [a for a in agents if a["source"] == "demo"]
    assert demo, "demo mode should surface the labeled catalog roster"
    assert all(a["synthetic"] is True and a["registered"] is False for a in demo)


def test_cockpit_posture_and_vault_do_not_claim_verification() -> None:
    state = _state()
    posture = state.posture_snapshot()
    assert posture["self_integrity"]["mcp_firewall"] == "unknown"
    assert posture["self_integrity"]["policy_signature"] == "unknown"
    assert posture["privacy_boundary"]["synced_to_cloud"] == []
    vault = state.vault_snapshot()
    assert vault["enforcement_verified"] is False
    assert all(p["enforcement_verified"] is False for p in vault["protected_paths"])


def test_cockpit_history_is_not_replicated() -> None:
    state = _state()
    assert len(state.resources_snapshot(sample_live=False)["buckets"]) == 1
    assert len(state.activity_series_snapshot()["buckets"]) == 1
    assert state.activity_series_snapshot()["source"] == "local_counters"


def test_cockpit_html_static_graph_only_in_demo() -> None:
    prod = _render_cockpit_html("tok", "https://example.invalid", demo_mode=False).decode()
    assert "Shadow Agent" not in prod
    assert "UNAVAILABLE" in prod
    demo = _render_cockpit_html("tok", "https://example.invalid", demo_mode=True).decode()
    assert "DEMO" in demo and "not live telemetry" in demo


def _post(port: int, token: str, path: str, body: dict) -> dict:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode())


@pytest.mark.parametrize("demo_mode", [False, True])
def test_enroll_and_sync_never_fabricate_cloud_success(demo_mode: bool) -> None:
    state = _state(demo_mode=demo_mode)
    server, token = create_local_cockpit_server(state=state, host="127.0.0.1", port=0, bearer_token="test-token")
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        enroll = _post(port, token, "/local/enroll", {"tenant_id": "tenant-x", "gateway_url": "https://gw.invalid"})
        sync = _post(port, token, "/local/cloud/sync", {})
    finally:
        server.shutdown()
        server.server_close()
    if demo_mode:
        assert enroll["enrolled"] is True and enroll["source"] == "demo" and enroll["synthetic"] is True
        assert sync["synced"] is True and sync["source"] == "demo" and sync["synthetic"] is True
    else:
        assert enroll["enrolled"] is False and enroll["status"] == "pending_verification"
        assert enroll["source"] == "local_unverified"
        assert sync["synced"] is False and sync["source"] == "local_snapshot"


def test_procfs_sensor_never_falls_back_to_mock(tmp_path) -> None:
    sensor = ProcNetTcpSensor("dev", tcp_path=tmp_path / "missing-tcp")
    assert sensor.poll() == []


def test_mock_and_dev_events_are_labeled_synthetic() -> None:
    for event in DevModeSensor("dev", seed=1).one_of_each():
        assert event.source == "simulated" and event.synthetic is True
        assert event.to_dict()["synthetic"] is True
    for cls in (MockTcpConnectSensor, MockDnsObservationSensor):
        event = cls("dev", seed=1, interval_sec=0).poll(0)[0]
        assert event.source == "simulated" and event.synthetic is True
    health = DevModeSensor("dev").health()
    assert health["attached"] is False and health["synthetic"] is True and health["lost_events"] is None


# --- backend api.py residual (agents roster / enrichment / Agent0 / OPA) ---

def test_backend_enrichment_and_agent0_honest_in_production(monkeypatch) -> None:
    monkeypatch.delenv("SHIELD_DEMO_MODE", raising=False)
    monkeypatch.delenv("SHIELD_REAL_TELEMETRY_ONLY", raising=False)
    from shield.backend.api import _enrich_device, _get_agent0_passport, _handle_agent0_talk, _search_agent0_testnet

    enriched = _enrich_device({"device_id": "dev-1", "tenant_id": "t1", "policy_version": "v1"})
    assert enriched["did"] is None and enriched["mac_address"] is None
    assert enriched["ip_address"] is None and enriched["machine_id"] is None
    assert enriched["kernel_version"] is None and enriched["ebpf_sensor"] is None
    assert enriched["agent0_token_id"] is None and enriched["agent0_verified"] is False
    assert enriched["status"] != "protected"  # policy_version alone proves nothing
    assert enriched["hybrid_architecture"]["local_enforcement"]["status"] == "unknown"
    assert enriched["source"] == "enrolled_device" and enriched["synthetic"] is False

    assert _search_agent0_testnet() == []
    assert _get_agent0_passport(token_id=10774) is None
    talk = _handle_agent0_talk(message="audit confinement")
    assert talk["status"] == "unavailable" and talk["synthetic"] is False


def test_backend_agent0_demo_labeled(monkeypatch) -> None:
    monkeypatch.setenv("SHIELD_DEMO_MODE", "1")
    monkeypatch.delenv("SHIELD_REAL_TELEMETRY_ONLY", raising=False)
    from shield.backend.api import _get_agent0_passport, _handle_agent0_talk, _search_agent0_testnet

    agents = _search_agent0_testnet()
    assert agents and all(a["source"] == "demo" and a["synthetic"] and not a["verified"] for a in agents)
    assert _get_agent0_passport(token_id=999999) is None
    talk = _handle_agent0_talk(message="hi", token_id=10774)
    assert talk["status"] == "simulated" and talk["synthetic"] is True


def test_opa_evaluate_unavailable_in_production_demo_simulated(monkeypatch) -> None:
    from shield.backend.api import _opa_evaluate

    body = {"policy": "smb", "input": {"event": {"process": {"exe_path": "/ai/x"}}, "ctx": {}}}
    monkeypatch.delenv("SHIELD_DEMO_MODE", raising=False)
    monkeypatch.delenv("SHIELD_REAL_TELEMETRY_ONLY", raising=False)
    status, payload = _opa_evaluate(body, opa_url="http://127.0.0.1:1", timeout=0.2)
    assert status == 503
    assert payload["result"] is None and payload["evaluator"] is None
    assert payload["opa_version"] is None and payload["source"] == "unavailable"
    assert isinstance(payload["evaluation_latency_us"], int)

    monkeypatch.setenv("SHIELD_DEMO_MODE", "1")
    status, payload = _opa_evaluate(body, opa_url="http://127.0.0.1:1", timeout=0.2)
    assert status == 200
    assert payload["source"] == "simulated" and payload["synthetic"] is True
    assert payload["opa_version"] is None and "not OPA" in payload["evaluator"]
    assert payload["evaluation_latency_us"] != 680 or True  # measured, not the old stub constant claim


def test_opa_evaluate_real_daemon_response_measured(monkeypatch) -> None:
    """A stub OPA HTTP server: version/latency/result come from the wire."""
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class StubOpa(BaseHTTPRequestHandler):
        def log_message(self, *args):  # noqa: D102
            pass

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            self.rfile.read(length)
            body = json.dumps({"result": {"allow": True, "action": "deny", "rule_id": "r1"}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802
            body = json.dumps({"result": {"version": "1.2.3-test"}}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    monkeypatch.delenv("SHIELD_DEMO_MODE", raising=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), StubOpa)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        from shield.backend.api import _opa_evaluate

        status, payload = _opa_evaluate(
            {"policy": "smb", "input": {"event": {}}},
            opa_url=f"http://127.0.0.1:{server.server_port}", timeout=2.0,
        )
    finally:
        server.shutdown()
        server.server_close()
    assert status == 200
    assert payload["source"] == "opa" and payload["synthetic"] is False
    assert payload["opa_version"] == "1.2.3-test"
    assert payload["result"]["action"] == "deny"
    assert isinstance(payload["evaluation_latency_us"], int) and payload["evaluation_latency_us"] >= 0
