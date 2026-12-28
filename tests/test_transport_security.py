"""Secure data-transfer policy: HTTPS fail-closed, no secret URLs, no
credential-bearing redirects, redaction before egress, scoped CORS."""
from __future__ import annotations

import hashlib
import hmac
import json
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shield.transport_security import (
    InsecureTransportError, redact_secrets_in_text, redact_url,
    secure_urlopen, validate_outbound_url,
)


@pytest.mark.parametrize("url", [
    "http://example.com/api",                      # plaintext off-loopback
    "http://127.0.0.1.evil.example/api",           # prefix-check bypass
    "http://127.0.0.1@evil.example/api",           # userinfo bypass
    "https://user:pass@example.com/api",           # embedded credentials
    "https://example.com/api?token=abc123",        # secret in query
    "https://example.com/api#fragment",
    "ftp://example.com/api",
    "example.com/api",
    "",
])
def test_validate_rejects_insecure_urls(url):
    with pytest.raises(InsecureTransportError):
        validate_outbound_url(url, env={})


@pytest.mark.parametrize("url", [
    "https://example.com/api",
    "http://127.0.0.1:8765/api",
    "http://localhost:8181/health",
    "http://[::1]:8788/local/probe",
    "https://example.com/api?tenant_id=t1&device_id=d1",
])
def test_validate_allows_https_and_loopback(url):
    assert validate_outbound_url(url, env={}) == url


def test_production_refuses_loopback_http_without_explicit_opt_in():
    with pytest.raises(InsecureTransportError):
        validate_outbound_url("http://127.0.0.1:8181", env={"SHIELD_ENV": "production"})
    assert validate_outbound_url(
        "http://127.0.0.1:8181",
        env={"SHIELD_ENV": "production", "SHIELD_ALLOW_LOOPBACK_HTTP": "1"})
    # The insecure escape hatch never applies in production.
    with pytest.raises(InsecureTransportError):
        validate_outbound_url("http://example.com",
                              env={"SHIELD_ENV": "prod", "SHIELD_ALLOW_INSECURE_HTTP": "1"})


def test_redact_url_and_log_text():
    assert "abc123" not in redact_url("https://user:pass@example.com/x?token=abc123&ok=1")
    line = 'GET /cb?code=secretcode&state=xyz HTTP/1.1 Authorization: Bearer abcdefgh12345678'
    redacted = redact_secrets_in_text(line)
    assert "secretcode" not in redacted and "abcdefgh12345678" not in redacted


def _serve(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def test_secure_urlopen_refuses_redirect_with_credentials():
    class Redirector(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.1:9/stolen")
            self.end_headers()
        def log_message(self, *a):
            pass
    server, base = _serve(Redirector)
    try:
        req = urllib.request.Request(f"{base}/api", headers={"Authorization": "Bearer secret-token"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            secure_urlopen(req, timeout=5)
        assert exc.value.code == 302
    finally:
        server.shutdown()
        server.server_close()


def test_hybrid_prefix_bypass_rejected():
    from shield.hybrid.cloud_agent import HttpCloudModel, post_envelope
    from shield.hybrid.local_agent import HttpSlmClassifier
    for factory in (HttpCloudModel, HttpSlmClassifier):
        with pytest.raises(ValueError):
            factory("http://127.0.0.1.evil.example/classify")
    with pytest.raises(ValueError):
        post_envelope("http://127.0.0.1@evil.example", {})


def test_pairing_and_a2a_reject_plaintext_backend(tmp_path):
    from shield.device_pairing import DevicePairingFlow
    with pytest.raises(ValueError):
        DevicePairingFlow(backend_url="http://backend.example", shield_home=tmp_path)


def test_redaction_sensitive_keys_and_preserved_hashes():
    from shield.hybrid.redaction import redact_payload
    out, report = redact_payload({
        "password": "hunter2", "nested": {"api_key": "short"},
        "params_hash": "a" * 64, "url": "https://x.example/?token=abc123&ok=1",
        "note": "Authorization: Bearer abcdefgh12345678",
    })
    blob = json.dumps(out)
    assert "hunter2" not in blob and "abc123" not in blob and "abcdefgh" not in blob
    assert out["params_hash"] == "a" * 64
    assert report.total >= 4


def test_siem_webhook_https_redaction_and_hmac(tmp_path, monkeypatch):
    from shield.integrations.siem import post_decision_log_to_webhook
    source = tmp_path / "decisions.jsonl"
    source.write_text(json.dumps({"event": "deny", "password": "hunter2",
                                  "detail": "token=supersecretvalue"}) + "\n")
    with pytest.raises(ValueError):
        post_decision_log_to_webhook(source, "http://siem.example/hook")
    received = {}
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            received["body"] = body
            received["sig"] = self.headers.get("X-Shield-Signature")
            received["ts"] = self.headers.get("X-Shield-Timestamp")
            self.send_response(204)
            self.end_headers()
        def log_message(self, *a):
            pass
    server, base = _serve(Handler)
    try:
        result = post_decision_log_to_webhook(source, f"{base}/hook", signing_secret="whsec-test")
    finally:
        server.shutdown()
        server.server_close()
    assert result.exported == 1
    assert b"hunter2" not in received["body"] and b"supersecretvalue" not in received["body"]
    expected = hmac.new(b"whsec-test", f"{received['ts']}.".encode() + received["body"],
                        hashlib.sha256).hexdigest()
    assert received["sig"] == f"sha256={expected}"


def test_mcp_proxy_scrubs_error_and_refuses_unparseable():
    import io
    from shield.mcp_proxy import MCPProxy, run_stdio_mcp_proxy
    proxy = MCPProxy()
    out = proxy.handle_server_message(
        {"jsonrpc": "2.0", "id": 1, "error": {"message": "failed with sk-ant-abcdefghijklmnopqrstuvwx"}})
    assert "sk-ant-" not in json.dumps(out)
    client_in = io.StringIO(json.dumps(
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
         "params": {"name": "read", "arguments": {}}}) + "\n")
    client_out, server_in = io.StringIO(), io.StringIO()
    server_out = io.StringIO("raw secret sk-ant-abcdefghijklmnopqrstuvwx\n")
    run_stdio_mcp_proxy(proxy, client_in=client_in, client_out=client_out,
                        server_in=server_in, server_out=server_out)
    assert "sk-ant-" not in client_out.getvalue()


def test_local_cockpit_cors_scoped_and_host_checked():
    from integrity_sdk.did import Keypair
    from shield.local_api import LocalCockpitState, create_local_cockpit_server
    state = LocalCockpitState(device_id="dev-1", device_keypair=Keypair.generate())
    server, token = create_local_cockpit_server(state=state, host="127.0.0.1", port=0,
                                                bearer_token="test-token")
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    try:
        # Authenticated endpoint: evil origin gets no ACAO.
        req = urllib.request.Request(f"{base}/local/status",
                                     headers={"Authorization": "Bearer test-token",
                                              "Origin": "https://evil.example"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.headers.get("Access-Control-Allow-Origin") is None
        # Loopback origin is echoed.
        req = urllib.request.Request(f"{base}/local/status",
                                     headers={"Authorization": "Bearer test-token",
                                              "Origin": "http://127.0.0.1:5173"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:5173"
        # DNS-rebinding style Host is refused even for the token page.
        req = urllib.request.Request(f"{base}/", headers={"Host": "evil.example"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=5)
        assert exc.value.code == 403
    finally:
        server.shutdown()
        server.server_close()
