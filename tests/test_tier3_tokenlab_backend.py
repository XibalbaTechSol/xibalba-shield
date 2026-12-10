import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from shield.agent_core.tier3_tokenlab_backend import (
    DEFAULT_TOKENLAB_MODEL,
    TokenLabTier3Backend,
    _normalize_endpoint,
)
from shield.schemas.events import Activity, Decision, EscalationRequest, ProcessActivity, ProcessInfo


def req(tool_input=None):
    r = EscalationRequest(
        ProcessActivity("d", ProcessInfo(42, "x", start_time=1000, cgroup_id=2000), Activity("exec")),
        Decision("escalate"),
        Decision("escalate"),
    )
    if tool_input is not None:
        r.event.tool_input = tool_input
    return r


def openai_resp(content: str):
    return {
        "id": "chatcmpl-test",
        "object": "chat.completion",
        "created": 1733810000,
        "model": "qwen3.8-27b",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": content,
                },
                "finish_reason": "stop",
            }
        ],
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
    return s, f"http://127.0.0.1:{s.server_port}/v1/chat/completions", captured


def test_well_formed_confirm_response():
    resp_body = openai_resp(json.dumps({"verdict": "confirm", "reason": "Reverse shell attempt detected"}))
    s, u, c = server(resp_body)
    try:
        backend = TokenLabTier3Backend(u, api_key="test-key", model="qwen3.8-27b")
        res = backend.adjudicate(req())
        assert res.verdict == "confirm"
        assert res.reason == "Reverse shell attempt detected"
        assert res.pid == 42
        assert res.pid_identity == "start:1000:cgroup:2000"
        assert len(c) == 1
        assert c[0]["model"] == "qwen3.8-27b"
        assert len(c[0]["messages"]) == 2
        assert c[0]["messages"][0]["role"] == "system"
        assert c[0]["messages"][1]["role"] == "user"
    finally:
        s.shutdown()


def test_markdown_codeblock_parsing():
    content = '```json\n{\n  "verdict": "release",\n  "reason": "Legitimate cargo build step"\n}\n```'
    resp_body = openai_resp(content)
    s, u, _ = server(resp_body)
    try:
        backend = TokenLabTier3Backend(u, api_key="test-key")
        res = backend.adjudicate(req())
        assert res.verdict == "release"
        assert res.reason == "Legitimate cargo build step"
    finally:
        s.shutdown()


def test_payload_is_bounded_evidence_no_raw_secret():
    resp_body = openai_resp(json.dumps({"verdict": "uncertain", "reason": "unknown"}))
    s, u, captured = server(resp_body)
    r = req(tool_input="sensitive-api-token-12345")
    try:
        backend = TokenLabTier3Backend(u, api_key="test-key")
        res = backend.adjudicate(r)
        assert res.verdict == "uncertain"
        # Verify raw tool_input was not leaked into the user prompt JSON
        user_prompt = captured[0]["messages"][1]["content"]
        assert "sensitive-api-token-12345" not in user_prompt
    finally:
        s.shutdown()


def test_bad_payloads_fail_closed_to_uncertain():
    cases = [
        openai_resp("This is just free-form text with no json"),
        openai_resp(json.dumps({"verdict": "not_a_valid_verdict"})),
        openai_resp(json.dumps({"verdict": 12345})),
        {"invalid": "schema without choices"},
        b"raw non-json bytes",
    ]
    for body in cases:
        s, u, _ = server(body, status=200)
        try:
            backend = TokenLabTier3Backend(u, api_key="test-key")
            assert backend.adjudicate(req()).verdict == "uncertain"
        finally:
            s.shutdown()


def test_http_error_fails_closed_to_uncertain():
    for status in [400, 401, 403, 500, 503]:
        s, u, _ = server({"error": "test"}, status=status)
        try:
            backend = TokenLabTier3Backend(u, api_key="test-key")
            res = backend.adjudicate(req())
            assert res.verdict == "uncertain"
            assert f"http_error_{status}" in res.reason
        finally:
            s.shutdown()


def test_network_timeout_fails_closed():
    backend = TokenLabTier3Backend("http://127.0.0.1:1/v1/chat/completions", timeout_seconds=0.1)
    res = backend.adjudicate(req())
    assert res.verdict == "uncertain"
    assert "provider_error" in res.reason


def test_endpoint_normalization():
    assert _normalize_endpoint("") == "https://api.tokenlab.amd.com/v1/chat/completions"
    assert _normalize_endpoint("https://api.tokenlab.amd.com/v1") == "https://api.tokenlab.amd.com/v1/chat/completions"
    assert _normalize_endpoint("https://custom.endpoint.com") == "https://custom.endpoint.com/v1/chat/completions"
    assert (
        _normalize_endpoint("https://api.tokenlab.amd.com/v1/chat/completions")
        == "https://api.tokenlab.amd.com/v1/chat/completions"
    )


def test_default_model_is_case_exact_live_catalog_id():
    """The provider is case-sensitive: a lower-cased id 404s as `model_not_found`.

    Verified live 2026-12-10 against `GET https://api.tokenlab.amd.com/v1/models`:
    `qwen3.8-27b` -> 404 model_not_found, `Qwen3.8-27B` -> routed to the model. This pins the
    external contract so a "tidy-up" lower-casing cannot silently disable Tier 3 again.
    """
    assert DEFAULT_TOKENLAB_MODEL == "Qwen3.8-27B"


def test_default_model_is_used_when_constructor_model_is_empty():
    backend = TokenLabTier3Backend("http://127.0.0.1:1/v1/chat/completions", model="")
    assert backend.model == DEFAULT_TOKENLAB_MODEL
