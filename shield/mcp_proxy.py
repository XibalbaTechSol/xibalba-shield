"""Thin local stdio JSON-RPC 2.0 MCP security proxy (`shield mcp-proxy`, Phase 4).

Wraps any local Model Context Protocol (MCP) server (Claude Desktop, Cursor,
Windsurf, Claude Code, or custom stdio MCP tools) with sub-millisecond local
deterministic gating and zero-leak response scrubbing:

- Intercepts inbound JSON-RPC ``tools/call`` requests before they reach the
  downstream MCP server.
- Computes canonical SHA-256 ``params_hash`` (never sending raw secrets to cloud).
- Enforces local deny/HITL rules (or custom evaluator callback) offline.
- Blocks denied calls with JSON-RPC 2.0 error ``-32003`` (``Blocked by Xibalba Shield``)
  and optionally queues a signed ``shield.hitl.request.v1`` / ``shield.escalation.v1``
  A2A envelope off-path into ``A2AEdgeClient`` without ever blocking on the cloud.
- Scrubs API keys, private keys, and PII from downstream MCP tool responses
  via ``shield.sentry.scrubber.scrub_secrets_and_pii`` before returning to the agent.

Failure posture:
- Policy evaluator errors fail closed (block ``tools/call``).
- Off-path A2A queueing errors are logged/ignored and never convert a deny into an allow.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any, Callable, Collection, TextIO

from .a2a import TASK_HITL_REQUEST
from .canonical import canonical_bytes
from .sentry.scrubber import scrub_secrets_and_pii

MCP_BLOCKED_ERROR_CODE = -32003

DEFAULT_DENIED_TOOLS: frozenset[str] = frozenset(
    {
        "shell_exec_unrestricted",
        "raw_disk_wipe",
        "exfiltrate_secrets",
    }
)


@dataclass(frozen=True)
class MCPToolDecision:
    action: str  # "allow" | "deny" | "hitl"
    reason: str
    params_hash: str


def _hash_tool_params(arguments: Any) -> str:
    payload = arguments if isinstance(arguments, dict) else {"value": arguments}
    return "sha256:" + hashlib.sha256(canonical_bytes(payload)).hexdigest()


def _scrub_json_value(value: Any) -> tuple[Any, int]:
    """Recursively scrub secrets and PII from JSON-compatible response structures."""
    if isinstance(value, str):
        scrubbed_text, redactions = scrub_secrets_and_pii(value)
        return scrubbed_text, len(redactions)
    if isinstance(value, list):
        total = 0
        out = []
        for item in value:
            cleaned, count = _scrub_json_value(item)
            out.append(cleaned)
            total += count
        return out, total
    if isinstance(value, dict):
        total = 0
        out_dict = {}
        for k, v in value.items():
            cleaned_key, key_count = _scrub_json_value(k) if isinstance(k, str) else (k, 0)
            cleaned, count = _scrub_json_value(v)
            out_dict[cleaned_key] = cleaned
            total += count + key_count
        return out_dict, total
    return value, 0


class MCPProxy:
    """In-process JSON-RPC 2.0 MCP interceptor for local agent tool calls."""

    def __init__(
        self,
        *,
        device_id: str = "local-device",
        denied_tools: Collection[str] = DEFAULT_DENIED_TOOLS,
        hitl_tools: Collection[str] = (),
        evaluator: Callable[[str, dict[str, Any], str], MCPToolDecision] | None = None,
        a2a_client: Any = None,
        local_cockpit_state: Any = None,
        scrub_responses: bool = True,
    ) -> None:
        self.device_id = device_id
        self.denied_tools = frozenset(denied_tools)
        self.hitl_tools = frozenset(hitl_tools)
        self.evaluator = evaluator
        self.a2a_client = a2a_client
        self.local_cockpit_state = local_cockpit_state
        self.scrub_responses = bool(scrub_responses)
        self.redaction_count = 0
        self.blocked_count = 0

    def evaluate_tool_call(self, tool_name: str, arguments: dict[str, Any]) -> MCPToolDecision:
        params_hash = _hash_tool_params(arguments)
        if self.evaluator is not None:
            try:
                return self.evaluator(tool_name, arguments, params_hash)
            except Exception as exc:
                return MCPToolDecision("deny", f"evaluator_error_fail_closed:{exc}", params_hash)
        if tool_name in self.denied_tools:
            return MCPToolDecision("deny", f"tool_denied_by_policy:{tool_name}", params_hash)
        if tool_name in self.hitl_tools:
            return MCPToolDecision("hitl", f"tool_requires_hitl:{tool_name}", params_hash)
        return MCPToolDecision("allow", "allowed", params_hash)

    def handle_client_message(self, message: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client -> MCP server JSON-RPC message.

        Returns ``(forward_to_server, immediate_error_response)``.
        Exactly one of the two is non-None.
        """
        if message.get("method") != "tools/call":
            return message, None

        params = message.get("params")
        if not isinstance(params, dict) or not isinstance(params.get("name"), str) or not params["name"].strip():
            return None, {
                "jsonrpc": "2.0",
                "id": message.get("id"),
                "error": {
                    "code": -32602,
                    "message": "Invalid tools/call params",
                },
            }

        tool_name = params["name"].strip()
        arguments = params.get("arguments")
        args_dict = arguments if isinstance(arguments, dict) else {}
        decision = self.evaluate_tool_call(tool_name, args_dict)

        if decision.action == "allow":
            return message, None

        self.blocked_count += 1
        request_id = f"hitl-{uuid.uuid4().hex[:12]}"
        if self.local_cockpit_state is not None and hasattr(self.local_cockpit_state, "record_malicious_task"):
            try:
                self.local_cockpit_state.record_malicious_task(
                    task_id=request_id,
                    agent_id=self.device_id,
                    tool_name=tool_name,
                    severity="CRITICAL" if decision.action == "deny" else "HIGH",
                    action_taken="BLOCKED" if decision.action == "deny" else "HITL_HELD",
                    reason=decision.reason,
                    params_hash=decision.params_hash,
                )
            except Exception:
                pass
        if decision.action == "hitl":
            if self.local_cockpit_state is not None:
                try:
                    self.local_cockpit_state.add_hitl_request(
                        request_id=request_id,
                        tool_name=tool_name,
                        params_hash=decision.params_hash,
                        reason=decision.reason,
                    )
                except Exception:
                    pass
            if self.a2a_client is not None:
                try:
                    self.a2a_client.send_task(
                        TASK_HITL_REQUEST,
                        {
                            "request_id": request_id,
                            "device_id": self.device_id,
                            "tool_name": tool_name,
                            "params_hash": decision.params_hash,
                        },
                        flush=False,
                    )
                except Exception:
                    pass

        return None, {
            "jsonrpc": "2.0",
            "id": message.get("id"),
            "error": {
                "code": MCP_BLOCKED_ERROR_CODE,
                "message": f"Blocked by Xibalba Shield: {decision.reason}",
                "data": {
                    "action": decision.action,
                    "tool_name": tool_name,
                    "params_hash": decision.params_hash,
                    "hitl_request_id": request_id if decision.action == "hitl" else None,
                },
            },
        }

    def handle_server_message(self, message: dict[str, Any]) -> dict[str, Any]:
        """Scrub secrets and PII from a downstream MCP server response."""
        if not self.scrub_responses:
            return message
        out = dict(message)
        for field in ("result", "error"):
            if field in out:
                cleaned, count = _scrub_json_value(out[field])
                self.redaction_count += count
                out[field] = cleaned
        return out


def run_stdio_mcp_proxy(
    proxy: MCPProxy,
    *,
    client_in: TextIO,
    client_out: TextIO,
    server_in: TextIO,
    server_out: TextIO,
) -> None:
    """Process newline-delimited JSON-RPC 2.0 messages between client and server streams."""
    for raw_line in client_in:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if not isinstance(msg, dict):
            continue

        to_server, blocked_resp = proxy.handle_client_message(msg)
        if blocked_resp is not None:
            client_out.write(json.dumps(blocked_resp, sort_keys=True) + "\n")
            client_out.flush()
            continue

        assert to_server is not None
        server_in.write(json.dumps(to_server, sort_keys=True) + "\n")
        server_in.flush()

        # If this was a JSON-RPC request (has an 'id'), read and scrub the server's response.
        if "id" in to_server:
            resp_line = server_out.readline()
            if resp_line:
                try:
                    resp_obj = json.loads(resp_line)
                    if isinstance(resp_obj, dict):
                        resp_obj = proxy.handle_server_message(resp_obj)
                        client_out.write(json.dumps(resp_obj, sort_keys=True) + "\n")
                        client_out.flush()
                except ValueError:
                    # Never forward unparseable downstream output raw: it
                    # cannot be scrubbed, so fail closed with a JSON-RPC error.
                    client_out.write(json.dumps({
                        "jsonrpc": "2.0", "id": to_server.get("id"),
                        "error": {"code": MCP_BLOCKED_ERROR_CODE,
                                  "message": "Blocked by Xibalba Shield: unparseable MCP server response"},
                    }, sort_keys=True) + "\n")
                    client_out.flush()
