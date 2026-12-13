---
title: Local Cockpit & MCP Proxy
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure, enforcement]
confidence: high
source_files:
  - shield/local_api.py
  - shield/mcp_proxy.py
  - shield/cli.py
---

# Local Cockpit & MCP Proxy

Two local surfaces that are easy to over-read as enforcement. Neither is the gate.

## Table of contents

- [Local cockpit (shield cockpit, shield/localapi.py)](#local-cockpit-shield-cockpit-shield-localapi-py)
- [MCP proxy (shield mcp-proxy, shield/mcpproxy.py)](#mcp-proxy-shield-mcp-proxy-shield-mcpproxy-py)

## Local cockpit (`shield cockpit`, `shield/local_api.py`)

Loopback-only HTTP API + embedded UI on 127.0.0.1:8788. Per-boot bearer token for most
`/local/*` routes; `GET /` embeds the token, probe and agent-card routes are
unauthenticated, JSON responses allow any CORS origin. Real data: `/proc` process and
socket state, host sampling, signed audit export. State-flag-only via CLI wiring:
kill switches, quarantine, egress profile, air-gap, protection mode, network block
(records destinations only); frozen-process resume has no broker to call. Some roster/
posture data is hard-coded and cloud enroll/sync responses are fabricated locally.
See [Device App](device-app.md).

## MCP proxy (`shield mcp-proxy`, `shield/mcp_proxy.py`)

Synchronous stdio JSON-RPC proxy intercepting only `tools/call`. Default denylist is
three fictional tool names; everything else is allowed unless `--deny`/`--hitl` or a
custom evaluator says otherwise. Deny and HITL both immediately return JSON-RPC error
`-32003` — HITL does not wait for approval. CLI wiring consults no OPA, pack, gate
daemon, receipts, or zone mask. Responses are scrubbed in `result` only. One blocking
response per request; server-initiated/interleaved messages are not robustly handled.

For enforced tool gating use the [gate daemon](guardrail-hooks.md); for in-process
semantic hooks use the guardrail hook library on the same page.
