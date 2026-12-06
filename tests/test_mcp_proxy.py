"""Tests for Phase 4 local stdio MCP security proxy (`shield/mcp_proxy.py`)."""

from __future__ import annotations

import io
import json

from shield.mcp_proxy import MCP_BLOCKED_ERROR_CODE, MCPProxy, MCPToolDecision, run_stdio_mcp_proxy


class _RecordingA2A:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict]] = []

    def send_task(self, task_type: str, payload: dict, *, flush: bool = True) -> None:
        self.sent.append((task_type, payload))


class _RecordingCockpit:
    def __init__(self) -> None:
        self.requests: list[dict] = []

    def add_hitl_request(self, **kwargs) -> None:
        self.requests.append(kwargs)


def test_mcp_proxy_blocks_denied_and_hitl_and_scrubs_secrets():
    a2a = _RecordingA2A()
    cockpit = _RecordingCockpit()
    proxy = MCPProxy(
        device_id="dev-laptop-1",
        denied_tools={"raw_disk_wipe"},
        hitl_tools={"production_deploy"},
        a2a_client=a2a,
        local_cockpit_state=cockpit,
    )

    client_requests = "\n".join(
        [
            # 1. Denied tool call -> blocked locally, never reaches server
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": "raw_disk_wipe", "arguments": {"target": "/dev/sda"}},
                }
            ),
            # 2. HITL tool call -> blocked locally, queued to cockpit & A2A outbox
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "production_deploy", "arguments": {"env": "prod"}},
                }
            ),
            # 3. Allowed tool call -> forwarded; response secret is scrubbed
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "read_config", "arguments": {"path": "app.env"}},
                }
            ),
        ]
    ) + "\n"

    # Server only sees request #3 and returns a secret AWS key + Anthropic key
    server_responses = (
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": "AWS=AKIAIOSFODNN7EXAMPLE TOKEN=sk-ant-api03-1234567890abcdefghijklmnop",
                        }
                    ]
                },
            }
        )
        + "\n"
    )

    client_in = io.StringIO(client_requests)
    client_out = io.StringIO()
    server_in = io.StringIO()
    server_out = io.StringIO(server_responses)

    run_stdio_mcp_proxy(
        proxy,
        client_in=client_in,
        client_out=client_out,
        server_in=server_in,
        server_out=server_out,
    )

    # Verify downstream server ONLY received the allowed request (#3)
    forwarded = [json.loads(line) for line in server_in.getvalue().strip().splitlines()]
    assert len(forwarded) == 1
    assert forwarded[0]["id"] == 3

    # Verify all 3 client responses
    responses = [json.loads(line) for line in client_out.getvalue().strip().splitlines()]
    assert len(responses) == 3

    # #1 Denied
    assert responses[0]["id"] == 1
    assert responses[0]["error"]["code"] == MCP_BLOCKED_ERROR_CODE
    assert responses[0]["error"]["data"]["action"] == "deny"

    # #2 HITL
    assert responses[1]["id"] == 2
    assert responses[1]["error"]["code"] == MCP_BLOCKED_ERROR_CODE
    assert responses[1]["error"]["data"]["action"] == "hitl"
    assert responses[1]["error"]["data"]["hitl_request_id"].startswith("hitl-")
    assert len(cockpit.requests) == 1
    assert len(a2a.sent) == 1 and a2a.sent[0][0] == "shield.hitl.request.v1"

    # #3 Allowed, but secrets scrubbed before reaching agent
    assert responses[2]["id"] == 3
    text = responses[2]["result"]["content"][0]["text"]
    assert "AKIAIOSFODNN7EXAMPLE" not in text
    assert "sk-ant-api03-1234567890abcdefghijklmnop" not in text
    assert "[REDACTED:" in text
    assert proxy.redaction_count >= 2
    assert proxy.blocked_count == 2


def test_mcp_proxy_evaluator_exception_fails_closed():
    def _boom(tool_name, args, params_hash):
        raise RuntimeError("policy engine crashed")

    proxy = MCPProxy(evaluator=_boom)
    forward, err = proxy.handle_client_message(
        {
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {"name": "any_tool", "arguments": {}},
        }
    )
    assert forward is None
    assert err is not None
    assert err["error"]["code"] == MCP_BLOCKED_ERROR_CODE
    assert "fail_closed" in err["error"]["message"]
