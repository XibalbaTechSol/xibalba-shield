import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shield.agent_core.tier3_gemini_backend import GeminiTier3Backend
from shield.schemas.events import Activity, Decision, EscalationRequest, ProcessActivity, ProcessInfo


def req():
    return EscalationRequest(
        ProcessActivity("d", ProcessInfo(42, "nc", start_time=1000, cgroup_id=2000), Activity("exec")),
        Decision("escalate"),
        Decision("escalate"),
    )


def gemini_resp(content_text: str):
    return {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": content_text,
                        }
                    ],
                    "role": "model",
                },
                "finishReason": "STOP",
            }
        ]
    }


def server(payload, status=200):
    captured = []

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            captured.append(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
            raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, *args):
            pass

    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s, f"http://127.0.0.1:{s.server_port}", captured


def test_gemini_confirm_response(monkeypatch):
    resp_body = gemini_resp(json.dumps({"verdict": "confirm", "reason": "Reverse shell detected"}))
    s, u, c = server(resp_body)
    try:
        backend = GeminiTier3Backend(api_key="test-gemini-key")
        # Monkeypatch url formulation to hit mock server
        orig_post = __import__("httpx").post

        def mock_post(url, *args, **kwargs):
            return orig_post(f"{u}/mock", *args, **kwargs)

        monkeypatch.setattr("httpx.post", mock_post)

        res = backend.adjudicate(req())
        assert res.verdict == "confirm"
        assert res.reason == "Reverse shell detected"
        assert res.pid == 42
        assert res.pid_identity == "start:1000:cgroup:2000"
        assert len(c) == 1
        assert "Reverse shell" in str(resp_body)
    finally:
        s.shutdown()


def test_gemini_missing_api_key():
    backend = GeminiTier3Backend(api_key="")
    # empty env
    backend.api_key = ""
    res = backend.adjudicate(req())
    assert res.verdict == "uncertain"
    assert res.reason == "gemini_api_key_missing"


def test_gemini_network_error_fails_closed(monkeypatch):
    backend = GeminiTier3Backend(api_key="key", timeout_seconds=0.1)

    def mock_post(*args, **kwargs):
        raise ConnectionError("simulated network drop")

    monkeypatch.setattr("httpx.post", mock_post)
    res = backend.adjudicate(req())
    assert res.verdict == "uncertain"
    assert "provider_error" in res.reason
