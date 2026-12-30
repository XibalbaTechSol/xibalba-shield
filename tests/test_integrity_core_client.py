from __future__ import annotations

import json
import urllib.error
import urllib.request
from email.message import Message
from http import HTTPStatus
from io import BytesIO
from unittest.mock import patch

from shield.integrity_core_client import (
    UpstreamResult,
    classify_http_response,
    clear_cache,
    encode_did,
    fetch_integrity_core_agent,
    fetch_integrity_core_status,
)
from shield.local_api import create_local_cockpit_server


def test_encode_did_percent_encodes_colons() -> None:
    did = "did:integrity:agent:jjszoehypxtdwcye536ybwyzhy"
    assert encode_did(did) == "did%3Aintegrity%3Aagent%3Ajjszoehypxtdwcye536ybwyzhy"
    assert ":" not in encode_did(did)


def test_classify_cloudflare_429_html_never_leaks_html() -> None:
    html = b"<!DOCTYPE html><html><title>Just a moment...</title><script src='https://challenges.cloudflare.com/x'></script></html>"
    res = classify_http_response(
        "https://integrity-oracle-7klo.onrender.com/healthz",
        429,
        "text/html; charset=UTF-8",
        html,
        120,
        allow_plain_ok=True,
    )
    assert res.state == "rate_limited"
    assert res.ok is False
    assert res.http_status == 429
    assert "<html" not in (res.detail or "").lower()
    assert res.data is None


def test_classify_render_503_service_suspended() -> None:
    html = b"<!DOCTYPE html><html><title>Service Suspended</title><body>This service has been suspended.</body></html>"
    res = classify_http_response(
        "https://bcc-middleware-nb45.onrender.com/health",
        503,
        "text/html; charset=utf-8",
        html,
        85,
    )
    assert res.state == "suspended"
    assert res.ok is False
    assert res.http_status == 503
    assert "suspended" in (res.detail or "").lower()
    assert "<html" not in (res.detail or "").lower()


def test_classify_plain_ok_and_json() -> None:
    ok_plain = classify_http_response(
        "https://integrity-oracle-7klo.onrender.com/healthz",
        200,
        "text/plain",
        b"ok",
        12,
        allow_plain_ok=True,
    )
    assert ok_plain.ok is True
    assert ok_plain.state == "online"
    assert ok_plain.data == {"status": "ok"}

    ok_json = classify_http_response(
        "https://bcc-middleware-nb45.onrender.com/health",
        200,
        "application/json",
        json.dumps({"status": "online", "mode": "shadow"}).encode(),
        25,
    )
    assert ok_json.ok is True
    assert ok_json.data["mode"] == "shadow"


def test_fetch_status_aggregates_and_handles_mixed_states() -> None:
    clear_cache()

    def fake_fetch(url: str, timeout: float, allow_plain_ok: bool) -> UpstreamResult:
        if url.endswith("/healthz"):
            return UpstreamResult("online", True, 200, 15, url, data={"status": "ok"})
        if url.endswith("/v1/agents/snapshot"):
            return UpstreamResult(
                "online",
                True,
                200,
                32,
                url,
                data={
                    "schema_version": "xibalba.agent-directory.v1",
                    "chain_id": 84532,
                    "block_number": 76381770,
                    "finalized_block_number": 76376339,
                    "finalized": False,
                    "agents": [{"id": "did:integrity:abc"}],
                },
            )
        if url.endswith("/v1/shield/unregistered-agents"):
            return UpstreamResult("online", True, 200, 10, url, data=[])
        if url.endswith("/v1/leaderboard"):
            return UpstreamResult("online", True, 200, 12, url, data=[{"agent_id": "did:integrity:abc", "effective_score": "0"}])
        return UpstreamResult("suspended", False, 503, 20, url, detail="Render service suspended (HTTP 503)")

    out = fetch_integrity_core_status(
        oracle_url="https://oracle.test",
        bcc_url="https://bcc.test",
        fetcher=fake_fetch,
    )
    assert out["ontology_version"] == "0.7.0"
    assert out["oracle"]["state"] == "online"
    assert out["oracle"]["directory"]["agent_count"] == 1
    assert out["oracle"]["directory"]["block_number"] == 76381770
    assert out["bcc"]["state"] == "suspended"
    assert out["bcc"]["ok"] is False
    assert "suspended" in (out["bcc"]["detail"] or "").lower()


def test_fetch_agent_uses_encoded_did() -> None:
    clear_cache()
    seen_urls: list[str] = []

    def fake_fetch(url: str, timeout: float, allow_plain_ok: bool) -> UpstreamResult:
        seen_urls.append(url)
        if url.endswith("/ais"):
            return UpstreamResult("online", True, 200, 10, url, data={"ais": 812, "closed_loop_reward": {"control_zone": "green"}})
        if url.endswith("/erc8004"):
            return UpstreamResult("online", True, 200, 10, url, data=None)
        if url.endswith("/provenance"):
            return UpstreamResult("online", True, 200, 10, url, data=[])
        return UpstreamResult("online", True, 200, 10, url, data={"ok": True})

    did = "did:integrity:agent:abc123"
    out = fetch_integrity_core_agent(did, oracle_url="https://oracle.test", fetcher=fake_fetch)
    assert out["ok"] is True
    assert out["encoded_did"] == "did%3Aintegrity%3Aagent%3Aabc123"
    assert all("did%3Aintegrity%3Aagent%3Aabc123" in u for u in seen_urls)
    assert all("did:integrity:" not in u for u in seen_urls)
    assert out["ais"]["ais"] == 812


def test_fetch_status_uses_ttl_cache() -> None:
    clear_cache()
    calls = 0

    class _FakeResp:
        status = 200
        headers = Message()

        def __init__(self, payload: bytes, ct: str) -> None:
            self._payload = payload
            self.headers = Message()
            self.headers["Content-Type"] = ct

        def read(self, n: int = -1) -> bytes:
            return self._payload

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fake_urlopen(req, timeout=6.0):
        nonlocal calls
        calls += 1
        if req.full_url.endswith("/healthz"):
            return _FakeResp(b"ok", "text/plain")
        return _FakeResp(b"{}", "application/json")

    with patch("shield.integrity_core_client.urlopen", side_effect=fake_urlopen):
        first = fetch_integrity_core_status(oracle_url="https://cache.oracle", bcc_url="https://cache.bcc")
        count_after_first = calls
        second = fetch_integrity_core_status(oracle_url="https://cache.oracle", bcc_url="https://cache.bcc")
        assert first["cached"] is False
        assert second["cached"] is True
        assert calls == count_after_first
    clear_cache()


def test_local_cockpit_integrity_core_routes_require_bearer() -> None:
    from integrity_sdk.did import Keypair
    from shield.local_api import LocalCockpitState

    state = LocalCockpitState(device_id="dev-test", device_keypair=Keypair.generate())
    server, token = create_local_cockpit_server(state, host="127.0.0.1", port=0)
    import threading

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        base = f"http://127.0.0.1:{port}"
        # Unauthenticated must fail closed with 401
        req_unauth = urllib.request.Request(f"{base}/local/integrity-core/status")
        try:
            urllib.request.urlopen(req_unauth, timeout=5)
            raise AssertionError("expected 401")
        except urllib.error.HTTPError as exc:
            assert exc.code == HTTPStatus.UNAUTHORIZED

        mocked_status = {
            "ontology_version": "0.7.0",
            "oracle": {"state": "rate_limited", "ok": False, "detail": "Upstream edge rate-limited (HTTP 429)"},
            "bcc": {"state": "suspended", "ok": False, "detail": "Render service suspended (HTTP 503)"},
        }
        with patch("shield.local_api.fetch_integrity_core_status", return_value=mocked_status):
            req_auth = urllib.request.Request(
                f"{base}/local/integrity-core/status",
                headers={"Authorization": f"Bearer {token}"},
            )
            with urllib.request.urlopen(req_auth, timeout=5) as resp:
                assert resp.status == 200
                body = json.loads(resp.read().decode("utf-8"))
                assert body["oracle"]["state"] == "rate_limited"
                assert body["bcc"]["state"] == "suspended"
    finally:
        server.shutdown()
        server.server_close()


def test_fetch_status_falls_back_transparently_on_suspended() -> None:
    clear_cache()

    def fake_fetch(url: str, timeout: float, allow_plain_ok: bool) -> UpstreamResult:
        if url.startswith("https://bcc.render.test"):
            return UpstreamResult("suspended", False, 503, 18, url, detail="Render service suspended (HTTP 503)")
        if url == "http://127.0.0.1:8000/health":
            return UpstreamResult("online", True, 200, 4, url, data={"status": "online", "mode": "shadow", "opa_reachable": True})
        if url == "http://127.0.0.1:8000/v1/audit/spool/status":
            return UpstreamResult("online", True, 200, 3, url, data={"pending": 500000, "max_rows": 500000, "dropped_total": 100})
        if url.startswith("http://127.0.0.1:8000/v1/audit/spool/receipts"):
            return UpstreamResult("online", True, 200, 3, url, data={"receipts": []})
        if url.startswith("https://oracle.render.test"):
            return UpstreamResult("rate_limited", False, 429, 20, url, detail="Upstream edge rate-limited (HTTP 429)")
        return UpstreamResult("offline", False, 404, 5, url, detail="not found")

    out = fetch_integrity_core_status(
        oracle_url="https://oracle.render.test",
        bcc_url="https://bcc.render.test",
        bcc_fallback="http://127.0.0.1:8000",
        fetcher=fake_fetch,
    )
    assert out["oracle"]["state"] == "rate_limited"
    assert out["oracle"]["source_target"] == "primary"
    assert out["bcc"]["state"] == "online"
    assert out["bcc"]["source_target"] == "local_fallback"
    assert out["bcc"]["primary_state"] == "suspended"
    assert out["bcc"]["url"] == "http://127.0.0.1:8000"
    assert out["bcc"]["health"]["mode"] == "shadow"
    assert out["bcc"]["spool"]["pending"] == 500000
