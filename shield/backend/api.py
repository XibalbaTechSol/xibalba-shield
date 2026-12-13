"""Stdlib HTTP API for the Xibalba Shield platform MVP."""

from __future__ import annotations

import argparse
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import ssl
import sys
import threading
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Mapping
from urllib.parse import parse_qs, quote, unquote, urlencode, urlparse
import urllib.error
import urllib.request

import hashlib
import hmac
import base64
import socket
import uuid
import sqlite3
from datetime import datetime, timezone


def _now() -> str:
    """Return an RFC3339 UTC timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


try:
    import jwt
except ImportError:  # pragma: no cover - production dependency is installed with Shield
    jwt = None  # type: ignore[assignment]

from integrity_sdk.agent_identity import resolve_agent_identities

from ..config import ConfigError
from .store import ShieldStore
from .pairing_security import PairingRedemptionError
from ..telemetry import demo_mode_enabled, labeled
from ..transport_security import (is_production, redact_secrets_in_text, secure_urlopen,
                                  validate_outbound_url)
from .usage_ledger import UsageRejected
from . import remediation
from .supabase_persistence import (
    checkpoint_database,
    get_configured_dsn,
    restore_database,
    start_periodic_checkpoint,
)
from ..transaction_gateway import TransactionIntent, TransactionPolicy, evaluate_transaction_intent
from ..transaction_simulator import SimulationError, simulate_transaction_intent
from ..device_assertion import ASSERTION_SCHEME, ReplayGuard, verify_assertion
from ..edr import (
    ResponseIntent,
    ResponsePolicy,
    evaluate_response_intent,
    VerifiedDetection,
    Host,
)
from ..edr.simulated import SimulatedProvider
from ..edr.connectors.crowdstrike import CrowdStrikeConnector
from .entitlement_issuer import handle_entitlement_request
from .free_tier import EnrollmentRefused
from .shield_billing import (
    BILLING_POST_ROUTES, WEBHOOK_ROUTE, handle_billing_get, handle_billing_post, handle_billing_usage_get,
    handle_stripe_webhook,
)

try:
    from integrity_sdk.did import fingerprint_for_pubkey, verify_signature
except ImportError:  # pragma: no cover - the production wheel supplies the SDK
    fingerprint_for_pubkey = None  # type: ignore[assignment]
    verify_signature = None  # type: ignore[assignment]

DEFAULT_DB_PATH = Path.home() / ".xibalba-shield" / "backend.sqlite3"

SESSION_COOKIE_NAME = "shield_session"
# Tracks the tenant admin token lifetime the store issues, so the cookie cannot outlive the
# session record it points at.
_SESSION_TTL_SECONDS = 24 * 3600

# `Secure` is omitted only for a plain-HTTP loopback dev server. The packaged Caddyfile
# terminates TLS, where `Secure` must be set or the browser silently drops the cookie.
_INSECURE_COOKIES = os.environ.get("SHIELD_INSECURE_COOKIES") == "1" and not is_production()


# --- Default-deny route classification -------------------------------------
# Every route is "operator" (authenticated operator credential required)
# unless it is explicitly classified below. The handler enforces this
# centrally before dispatch; route handlers then validate the credential
# against the tenant/device the request names. Adding a route without
# classifying it therefore fails closed, never open.
#
# public: no credential, no tenant data (health, sign-in bootstrap, static
#   console assets, install scripts -- verified to embed no tokens; they
#   only fetch the package and start the pairing flow).
# self-authenticating: the credential travels in the request itself and the
#   route validates it (login/signup, OAuth/OIDC callbacks, password reset,
#   Stripe webhook signature, signed policy-push JWT, the pairing status
#   poll (status only, by user code or device code -- no token/tenant is
#   ever returned), and pairing redemption, which is authenticated by
#   proof of possession of the device-held redemption secret and is
#   rate-limited in the handler. Pairing info lookup stays operator-only.
# device: enrolled-device credential (signed assertion or device token),
#   validated by _require_device_token against the named tenant/device.
# operator-or-device: either credential class, validated by the route.
_PUBLIC_ROUTES = frozenset({
    ("GET", "/"), ("GET", "/xibalba-shield"),
    ("GET", "/healthz"), ("GET", "/health"), ("GET", "/api/health"),
    ("GET", "/api/shield/health"),
    ("GET", "/api/shield/auth/providers"),
    ("GET", "/api/shield/auth/oauth/google/authorize"),
    ("GET", "/api/shield/auth/oauth/github/authorize"),
    ("GET", "/api/shield/auth/oauth/authorize"),
    ("GET", "/api/shield/auth/auth0/authorize"),
    ("GET", "/api/shield/auth/oidc/login"),
    ("GET", "/.well-known/agent.json"),
    ("GET", "/install.sh"), ("GET", "/install.ps1"),
})
_SELF_AUTHENTICATING_ROUTES = frozenset({
    ("GET", "/api/shield/auth/oidc/callback"),
    ("POST", "/api/shield/auth/oidc/login"),
    ("POST", "/api/shield/auth/oidc/callback"),
    ("POST", "/api/shield/auth/auth0/session"),
    ("POST", "/api/shield/auth/supabase/session"),
    ("POST", "/api/shield/auth/signup"),
    ("POST", "/api/shield/auth/login"),
    ("POST", "/api/shield/auth/password-reset/request"),
    ("POST", "/api/shield/auth/password-reset/confirm"),
    # Logout only revokes the presented token and clears the cookie; it must
    # keep working with an expired/revoked cookie and discloses nothing.
    ("POST", "/api/shield/auth/logout"),
    # A device with no credential yet opens a *pending* pairing request
    # (sending only the hash of its redemption secret); approval is
    # operator-only and mints nothing. Redemption proves possession of
    # the secret and delivers the token exactly once. Both rate-limited.
    ("POST", "/api/shield/device/pair/request"),
    ("POST", "/api/shield/device/pair/redeem"),
    ("POST", "/api/v1/policy/push"),
    ("POST", WEBHOOK_ROUTE),
})
_DEVICE_ROUTES = frozenset({
    ("GET", "/api/a2a/inbox"),
    ("GET", "/api/shield/exporter-remediation/next"),
    ("GET", "/api/shield/device-settings"),
    ("GET", "/api/shield/entitlement"),
    ("POST", "/api/shield/usage"),
    ("POST", "/api/shield/exporter-remediation/complete"),
    ("POST", "/api/a2a/messages"),
    ("POST", "/api/a2a/ack"),
    ("POST", "/api/shield/transaction-intents"),
    ("POST", "/api/shield/transaction-approvals/verify"),
    ("POST", "/api/shield/transaction-simulations"),
    ("POST", "/api/shield/decisions"),
    ("POST", "/api/shield/metrics"),
    ("POST", "/api/shield/detection-quality"),
    ("POST", "/api/shield/exporter-status"),
    ("POST", "/api/shield/enforcement-outcomes"),
})
_OPERATOR_OR_DEVICE_ROUTES = frozenset({
    ("POST", "/api/shield/response-intents"),
})


def route_auth_class(method: str, path: str) -> str:
    """Classify a route for the default-deny gate. Unknown routes are operator-only."""
    route = (method.upper(), path)
    if route in _PUBLIC_ROUTES:
        return "public"
    if route in _SELF_AUTHENTICATING_ROUTES:
        return "self-authenticating"
    if route in _DEVICE_ROUTES:
        return "device"
    if route in _OPERATOR_OR_DEVICE_ROUTES:
        return "operator-or-device"
    parts = [part for part in path.split("/") if part]
    if method.upper() == "GET" and path.startswith("/api/shield/device/pair/") and path.endswith("/status"):
        return "self-authenticating"
    if method.upper() == "GET" and len(parts) == 5 and parts[:3] == ["api", "shield", "policies"]:
        return "device"
    if method.upper() == "GET" and not path.startswith("/api/"):
        # Built console shell/assets (SPA fallback in _serve_ui). API paths
        # never fall through to static serving.
        return "public"
    return "operator"


def _session_cookie(token: str, *, max_age: int) -> str:
    """Serialize the operator session cookie.

    `HttpOnly` keeps the token out of JavaScript, so an XSS bug cannot exfiltrate it the way it
    could the previous sessionStorage-held bearer token. `SameSite=Strict` is what makes this
    safe without a separate CSRF token: the browser will not attach it to any cross-site request.
    """
    parts = [
        f"{SESSION_COOKIE_NAME}={token}",
        "Path=/",
        "HttpOnly",
        "SameSite=Strict",
        f"Max-Age={max_age}",
    ]
    if not _INSECURE_COOKIES:
        parts.append("Secure")
    return "; ".join(parts)


def _binding_bytes(*, tenant_id: str, device_id: str, agent_id: str) -> bytes:
    return json.dumps(
        {"schema": "xibalba.shield.device-agent-binding.v1", "tenant_id": tenant_id, "device_id": device_id, "agent_id": agent_id},
        sort_keys=True, separators=(",", ":"), ensure_ascii=False,
    ).encode("utf-8")


def _read_cortex_outbox_status(path: str | Path) -> dict[str, int]:
    db_path = Path(path)
    if not db_path.exists():
        return {"pending": 0, "sent": 0, "dead_letter": 0, "delivered_total": 0, "dead_letter_total": 0}
    try:
        with sqlite3.connect(db_path) as conn:
            counts = {row[0]: int(row[1]) for row in conn.execute("SELECT status, COUNT(*) FROM cortex_outbox GROUP BY status")}
            metrics = {row[0]: int(row[1]) for row in conn.execute("SELECT name, value FROM cortex_outbox_metrics")}
        return {"pending": counts.get("pending", 0), "sent": counts.get("sent", 0), "dead_letter": counts.get("dead_letter", 0), **metrics}
    except sqlite3.Error:
        return {"pending": 0, "sent": 0, "dead_letter": 0, "outbox_unreadable": 1}


def _read_hermes_status(profile: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return safe, read-only local Hermes transport state for operators."""
    spool_path = str(os.environ.get("SHIELD_HERMES_SPOOL") or "").strip()
    key_path = str(os.environ.get("SHIELD_HERMES_KEY") or "").strip()
    agent_id = str(os.environ.get("XIBALBA_SHIELD_HERMES_AGENT_ID") or "").strip() or None
    result: dict[str, Any] = {
        "transport": "local-spool",
        "analysis_only": True,
        "redaction": "strict",
        "agent_id": agent_id,
        "key_configured": bool(key_path),
        "healthy": False,
        "health": "not_configured",
        "spool_depth": 0,
        "acknowledgements": 0,
        "dead_letters": 0,
        "profile": {key: value for key, value in (profile or {}).items() if str(key).startswith("hermes")},
    }
    if not spool_path and not key_path:
        return result
    if not spool_path or not key_path:
        result["health"] = "degraded"
        result["error"] = "SHIELD_HERMES_SPOOL and SHIELD_HERMES_KEY must be configured together"
        return result
    try:
        from ..hermes_transport import HermesSpool

        result.update(HermesSpool.inspect_status(spool_path))
        result["healthy"] = bool(result.get("configured")) and Path(key_path).is_file()
        result["health"] = "healthy" if result["healthy"] else "degraded"
    except (OSError, ValueError, TypeError) as exc:
        result["health"] = "degraded"
        result["error"] = str(exc)
    return result


def _read_hermes_deliveries(limit: int = 50) -> list[dict[str, Any]]:
    """Return delivery metadata only; never expose Hermes payloads or key material."""
    spool_path = str(os.environ.get("SHIELD_HERMES_SPOOL") or "").strip()
    if not spool_path:
        return []


_TRACE_DISCLAIMER = "Observational correlation only; probabilities do not prove causality or execution."
_TRACE_GENESIS = "0x" + "00" * 32


def _read_decision_trace(tenant_id: str, limit: int = 50) -> dict[str, Any]:
    """One tenant's most recent DecisionTrace, verified, with a reason code when it is not intact.

    `valid` is False for any integrity problem and `reason_code` names the FIRST one found, so an
    operator learns what kind of problem it is rather than only that there is one:

    - `TRACE_UNREADABLE`: the file could not be read or parsed.
    - `TRACE_LINK_BROKEN`: an event's parent is not the event before it (a row was removed, or a
      parent pointer edited).
    - `TRACE_NAMESPACE_MISMATCH`: an event belongs to a different tenant, agent or trace than the
      trace it sits in (a splice).
    - `TRACE_HASH_MISMATCH`: an event's stored hash is not the hash of its own envelope, i.e. the
      envelope was rewritten.
    - `TRACE_INVALID`: a row is structurally malformed.

    Hashes are RECOMPUTED from each envelope and compared with the stored ones. Trusting the stored
    hashes (as this once did) meant that rewriting only the final event left nothing after it to
    disagree with, so the most recent decision could be flipped and the trace still read as valid.

    Only the last `limit` lines are read, so a long-running device's trace is a *window* that starts
    mid-chain. That is not damage: a window is verified as a segment (hashes, links and namespaces
    among its own events) and reported with `truncated: true`, and its `root`/`proofs` are omitted
    because a Merkle root over part of a chain would not be the trace's root. Previously any trace
    past `limit` events was reported invalid forever, which would have made every reason code here
    a false alarm.

    Known limit, stated rather than implied: removing events from either END of a trace (or from a
    window's edge) leaves a shorter chain that is still internally consistent, so it cannot be
    detected from this file alone. Pinning the root externally is what closes that (B4's anchor).
    """
    path = Path(os.environ.get("SHIELD_DECISION_TRACE_PATH", "~/.xibalba-shield/decision-trace.jsonl")).expanduser()
    if not path.is_file():
        return {"trace_id": None, "events": [], "root": None, "valid": True, "reason_code": None,
                "truncated": False, "disclaimer": _TRACE_DISCLAIMER}
    rows: list[dict[str, Any]] = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
            item = json.loads(line)
            if item.get("tenant_id") == tenant_id:
                rows.append(item)
    except (OSError, ValueError, TypeError, AttributeError):
        return {"trace_id": None, "events": [], "root": None, "valid": False,
                "reason_code": "TRACE_UNREADABLE", "truncated": False,
                "disclaimer": "DecisionTrace projection could not be read locally."}
    trace_id = rows[-1].get("trace_id") if rows else None
    events = [item for item in rows if item.get("trace_id") == trace_id] if trace_id else []

    problems: list[str] = []  # in the order found; the first is the one reported
    # A window whose first event does not point at genesis starts mid-chain. It is verified as a
    # segment: its first event has no predecessor in the window to be checked against.
    windowed = bool(events) and events[0].get("parent_event_hash") != _TRACE_GENESIS
    previous: str | None = None if windowed else _TRACE_GENESIS
    for index, item in enumerate(events):
        if previous is not None and item.get("parent_event_hash") != previous:
            problems.append("TRACE_LINK_BROKEN")
        item["sequence_number"] = index
        previous = str(item.get("event_hash") or previous or _TRACE_GENESIS)

    root = None
    proofs: dict[str, list[str]] = {}
    if events:
        try:
            from integrity_sdk.core.decision_trace import DecisionEnvelope, DecisionTrace
            trace = DecisionTrace(trace_id, str(events[0]["tenant_id"]), str(events[0]["agent_id"]))
            envelopes: list[Any] = []
            for item in events:
                body = dict(item["envelope"])
                body.pop("envelope_version", None)
                envelope = DecisionEnvelope(**body)
                if (envelope.tenant_id, envelope.agent_id, envelope.trace_id) != (
                    trace.tenant_id, trace.agent_id, trace.trace_id,
                ):
                    problems.append("TRACE_NAMESPACE_MISMATCH")
                    break
                if envelope.event_hash != item.get("event_hash"):
                    problems.append("TRACE_HASH_MISMATCH")
                    break
                if envelopes and envelope.parent_event_hash != envelopes[-1].event_hash:
                    problems.append("TRACE_LINK_BROKEN")
                    break
                envelopes.append(envelope)
            else:
                if not windowed and not problems:
                    for envelope in envelopes:
                        trace = trace.append(envelope)
                    if trace.verify():
                        root = trace.root
                        proofs = {str(index): trace.proof(index) for index in range(len(trace.events))}
                    else:
                        problems.append("TRACE_INVALID")
        except (ImportError, KeyError, TypeError, ValueError):
            problems.append("TRACE_INVALID")
    return {"trace_id": trace_id, "session_id": trace_id, "events": events, "root": root,
            "proofs": proofs, "valid": not problems, "reason_code": problems[0] if problems else None,
            "truncated": windowed, "disclaimer": _TRACE_DISCLAIMER}


_RESOURCE_SAMPLES: dict[int, tuple[float, int]] = {}
_CPU_SAMPLES: dict[str, tuple[int, int]] = {}


def _read_cpu_core_usage() -> list[dict[str, Any]]:
    """Read bounded utilization samples for the first four host CPU cores."""
    global _CPU_SAMPLES
    try:
        lines = Path("/proc/stat").read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    current: dict[str, tuple[int, int]] = {}
    for line in lines:
        fields = line.split()
        if not fields or not fields[0].startswith("cpu") or not fields[0][3:].isdigit():
            continue
        values = [int(value) for value in fields[1:8]]
        current[fields[0]] = (sum(values), values[3] + values[4])
    cores: list[dict[str, Any]] = []
    for name in sorted(current, key=lambda value: int(value[3:]))[:4]:
        total, idle = current[name]
        previous = _CPU_SAMPLES.get(name)
        utilization = None
        if previous:
            total_delta = total - previous[0]
            idle_delta = idle - previous[1]
            if total_delta > 0:
                utilization = round(max(0.0, min(100.0, (total_delta - idle_delta) / total_delta * 100)), 1)
        cores.append({"id": name, "label": f"Core {int(name[3:]) + 1}", "percent": utilization})
    _CPU_SAMPLES = current
    return cores


def _read_memory_usage() -> dict[str, Any]:
    """Read host memory usage from procfs without exposing process contents."""
    values: dict[str, int] = {}
    try:
        for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
            key, _, raw = line.partition(":")
            if key in {"MemTotal", "MemAvailable"}:
                values[key] = int(raw.strip().split()[0]) * 1024
    except (OSError, ValueError, IndexError):
        return {"used_bytes": None, "total_bytes": None, "percent": None}
    total = values.get("MemTotal")
    available = values.get("MemAvailable")
    if not total or available is None:
        return {"used_bytes": None, "total_bytes": total, "percent": None}
    used = max(0, total - available)
    return {"used_bytes": used, "total_bytes": total, "percent": round(used / total * 100, 1)}


def _read_runtime_resources() -> dict[str, Any]:
    """Read bounded local process telemetry for the Shield/Cortex runtime."""
    now = time.monotonic()
    hz = float(os.sysconf(os.sysconf_names["SC_CLK_TCK"]))
    cpu_count = max(1, os.cpu_count() or 1)
    page_size = os.sysconf("SC_PAGE_SIZE")
    processes: list[dict[str, Any]] = []
    seen: set[int] = set()
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        try:
            command = (entry / "cmdline").read_bytes().replace(b"\\x00", b" ").decode(errors="replace").strip()
            if not command or not any(token in command.lower() for token in ("xibalba-shield", "xibalba_cortex", "shield run", "cortex")):
                continue
            stat = (entry / "stat").read_text(encoding="utf-8")
            after_comm = stat.rsplit(")", 1)[1].split()
            ticks = int(after_comm[11]) + int(after_comm[12])
            rss = int((entry / "statm").read_text(encoding="utf-8").split()[1]) * page_size
            previous = _RESOURCE_SAMPLES.get(pid)
            cpu_percent = None
            if previous:
                elapsed = max(0.001, now - previous[0])
                cpu_percent = round(min(100.0, max(0.0, ((ticks - previous[1]) / hz) / elapsed * 100 / cpu_count)), 2)
            _RESOURCE_SAMPLES[pid] = (now, ticks)
            seen.add(pid)
            role = "cortex" if "cortex" in command.lower() else "shield"
            processes.append({"pid": pid, "role": role, "cpu_percent": cpu_percent, "rss_bytes": rss, "command": command[:240]})
        except (OSError, ValueError, IndexError):
            continue
    for pid in set(_RESOURCE_SAMPLES) - seen:
        _RESOURCE_SAMPLES.pop(pid, None)
    return {
        "sampled_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "processes": processes,
        "cpu_percent": round(sum(item["cpu_percent"] or 0 for item in processes), 2),
        "rss_bytes": sum(item["rss_bytes"] for item in processes),
        "cpu_cores": _read_cpu_core_usage(),
        "memory": _read_memory_usage(),
    }
    state_path = Path(spool_path) / "state.sqlite3"
    if not state_path.exists():
        return []
    try:
        with sqlite3.connect(f"file:{state_path}?mode=ro", uri=True) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT delivery_id, status, updated_at FROM deliveries ORDER BY updated_at DESC LIMIT ?",
                (max(1, min(int(limit), 100)),),
            ).fetchall()
        return [dict(row) for row in rows]
    except (sqlite3.Error, OSError, ValueError):
        return []


def _read_cortex_agent_memories(*, agent_id: str, device_id: str | None = None, limit: int = 50) -> dict[str, Any]:
    """Read the authenticated Cortex partition for one validated Shield agent.

    The Shield control plane never accepts an arbitrary Cortex namespace from the browser:
    the caller must first prove the device/agent pair locally, then this helper uses the
    operator-configured Cortex credential to fetch the corresponding agent partition.
    """
    endpoint = str(os.environ.get("XIBALBA_CORTEX_URL", "")).strip().rstrip("/")
    if not endpoint:
        raise RuntimeError("Cortex memory endpoint is not configured")
    try:
        validate_outbound_url(endpoint, purpose="Cortex memory endpoint")
    except ValueError as exc:
        raise RuntimeError(str(exc)) from exc
    query = urlencode({"limit": max(1, min(int(limit), 200)), **({"device_id": device_id} if device_id else {})})
    url = f"{endpoint}/api/agent/{quote(agent_id, safe='')}/memories?{query}"
    headers = {"Accept": "application/json", "User-Agent": "xibalba-shield-control-plane/1"}
    token = str(os.environ.get("XIBALBA_CORTEX_TOKEN", "")).strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with secure_urlopen(request, timeout=5, purpose='backend outbound') as response:
            payload = json.loads(response.read().decode("utf-8"))
            if not isinstance(payload, dict):
                raise RuntimeError("Cortex returned a non-object response")
            return payload
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"Cortex memory request failed ({exc.code})") from exc
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        raise RuntimeError(f"Cortex memory request failed: {exc}") from exc


def load_or_create_admin_token(path: Path) -> tuple[str, bool]:
    """Return a persistent admin token, creating it atomically with mode 0600."""
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        token = path.read_text(encoding="ascii").strip()
        if not token:
            raise ValueError("admin token file is empty")
        return token, False
    except FileNotFoundError:
        token = secrets.token_urlsafe(32)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        descriptor = os.open(path, flags, 0o600)
        with os.fdopen(descriptor, "w", encoding="ascii") as handle:
            handle.write(token + "\n")
        return token, True

def _integration_probe(config: dict[str, Any], *, tenant_id: str, integration_id: str) -> dict[str, Any]:
    """Send a bounded, non-redirecting delivery probe to a configured integration."""
    endpoint = str(config.get("endpoint_url") or config.get("endpoint") or config.get("url") or config.get("webhook_url") or config.get("hec_url") or "").strip()
    parsed = urlparse(endpoint)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("integration endpoint must be a public HTTPS URL")
    validate_outbound_url(endpoint, purpose="integration endpoint")
    try:
        addresses = socket.getaddrinfo(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80), type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RuntimeError(f"endpoint DNS lookup failed: {exc}") from exc
    for address in addresses:
        ip = ipaddress.ip_address(address[4][0])
        if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("integration endpoint resolves to a non-public address")
    payload = json.dumps({"event": "xibalba_shield.integration_test", "tenant_id": tenant_id, "integration_id": integration_id, "sent_at": _now()}).encode()
    headers = {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "xibalba-shield-control-plane/1"}
    configured_headers = config.get("headers")
    if isinstance(configured_headers, dict):
        headers.update({str(k): str(v) for k, v in configured_headers.items() if str(k).lower() not in {"host", "content-length", "cookie", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto"}})
    request = urllib.request.Request(endpoint, data=payload, headers=headers, method="POST")
    try:
        with secure_urlopen(request, timeout=5, purpose='backend outbound') as response:
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise RuntimeError(f"delivery probe failed: {exc}") from exc
    return {"ok": 200 <= status < 300, "status": status, "integration_id": integration_id}

_IDENTITY_CACHE_TTL_SEC = 15.0
_identity_cache_lock = threading.Lock()
_identity_cache: dict[str, tuple[float, dict[str, Any]]] = {}


def _resolve_identities_cached(dids: list[str], oracle_url: str) -> dict[str, dict[str, Any]]:
    """Cached, batched wrapper around resolve_agent_identities().

    Root cause of the 2026-09-14 backend hang: _enrich_device() called resolve_agent_identities()
    once PER DEVICE (up to two sequential 5s-timeout oracle round-trips each), and
    ThreadingHTTPServer spawns one unbounded OS thread per connection -- concurrent polling
    across devices/agents/dashboard-summary outpaced drain rate and thread count ran to 280+,
    with a single request measured at 40.7s mid-backlog. resolve_agent_identities() already
    accepts a batch of DIDs and only ever makes two oracle calls total regardless of batch size,
    so the actual fix is calling it once per request across every device, not once per device --
    this cache additionally collapses repeat calls (e.g. the single-device enrichment paths)
    within a short window so a burst of polling doesn't even trigger the batched call repeatedly.
    """
    now = time.monotonic()
    missing: list[str] = []
    result: dict[str, dict[str, Any]] = {}
    with _identity_cache_lock:
        for did in dids:
            cached = _identity_cache.get(did)
            if cached is not None and (now - cached[0]) < _IDENTITY_CACHE_TTL_SEC:
                result[did] = cached[1]
            else:
                missing.append(did)
    if missing:
        fresh = resolve_agent_identities(missing, oracle_url)
        with _identity_cache_lock:
            for did, identity in fresh.items():
                _identity_cache[did] = (now, identity)
        result.update(fresh)
    return result


def _canonical_agent_id(device: dict[str, Any]) -> str | None:
    """The agent identity actually bound to this device, or None.

    Never derived from tenant/device hashes and never a hard-coded DID:
    an unbound device has no agent identity to report.
    """
    agent_id = device.get("integrity_agent_id")
    return str(agent_id) if agent_id else None


def _enrich_devices(devices: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Enrich a batch of devices with exactly one (cached) identity resolution call, rather
    than one per device -- see _resolve_identities_cached()'s docstring for why."""
    oracle_url = os.environ.get("XIBALBA_ORACLE_URL") or os.environ.get("INTEGRITY_ORACLE_URL") or os.environ.get("ORACLE_URL", "https://integrity-oracle-arx5e7ap3q-uc.a.run.app")
    canonical_ids = [_canonical_agent_id(d) for d in devices]
    bound_ids = [cid for cid in canonical_ids if cid]
    identities = _resolve_identities_cached(bound_ids, oracle_url) if bound_ids else {}
    return [
        _enrich_device(device, identity=identities.get(canonical_id) if canonical_id else None)
        for device, canonical_id in zip(devices, canonical_ids)
    ]


def _enrich_device(device: dict[str, Any], *, identity: dict[str, Any] | None = None) -> dict[str, Any]:
    """Surface only stored/device-reported fields; unknowns stay null.

    No DID/MAC/IP/machine-id/kernel is derived from hashes or hard-coded,
    eBPF/hybrid status is not claimed without device-reported evidence,
    and no Agent0 token/wallet/verification is projected onto a device
    that never reported one. Provenance is explicit via source/synthetic.
    """
    enriched = dict(device)
    tenant_id = str(device.get("tenant_id") or "")
    canonical_agent_id = _canonical_agent_id(device)
    synthetic = bool(device.get("synthetic"))
    enriched["source"] = "demo" if synthetic else "enrolled_device"
    enriched["synthetic"] = synthetic

    # Device-reported only (absent from the devices table today -> null).
    enriched["mac_address"] = device.get("mac_address") or None
    enriched["net_address"] = device.get("net_address") or device.get("ip_address") or None
    enriched["ip_address"] = device.get("ip_address") or device.get("net_address") or None
    enriched["did"] = canonical_agent_id
    enriched["agent_id"] = canonical_agent_id
    enriched["machine_id"] = device.get("machine_id") or None
    enriched["hardware_uuid"] = device.get("hardware_uuid") or device.get("machine_id") or None
    enriched["kernel_version"] = device.get("kernel_version") or None
    enriched["ebpf_sensor"] = device.get("ebpf_sensor") or None

    if canonical_agent_id and identity is None:
        oracle_url = os.environ.get("XIBALBA_ORACLE_URL") or os.environ.get("INTEGRITY_ORACLE_URL") or os.environ.get("ORACLE_URL", "https://integrity-oracle-arx5e7ap3q-uc.a.run.app")
        identity = _resolve_identities_cached([canonical_agent_id], oracle_url).get(canonical_agent_id)
    enriched["agent_identity"] = identity if canonical_agent_id else None
    enriched["integrity_registration"] = {
        "agent_id": canonical_agent_id,
        "status": device.get("registration_status") or "unregistered",
        "memory_scope": device.get("memory_scope") or None,
    }
    # pair_id is a deterministic derived lookup key, not observed telemetry.
    pair_id = (
        hashlib.sha256(f"{tenant_id}:{enriched.get('device_id', '')}:{canonical_agent_id}".encode("utf-8")).hexdigest()[:24]
        if canonical_agent_id else None
    )
    enriched["device_agent_pair"] = {
        "pair_id": pair_id,
        "pair_id_source": "derived" if pair_id else None,
        "device_id": enriched.get("device_id"),
        "shield_agent_id": canonical_agent_id,
        "memory_namespace": f"shield:{canonical_agent_id}" if canonical_agent_id else None,
        "binding": "unique_active_binding" if canonical_agent_id else "unbound",
    }
    raw_proof = device.get("binding_proof")
    try:
        proof = json.loads(raw_proof) if isinstance(raw_proof, str) else {}
    except json.JSONDecodeError:
        proof = {}
    if not isinstance(proof, dict):
        proof = {}
    agent_attested = False
    if canonical_agent_id and proof.get("agent_signature") and proof.get("agent_public_key") and verify_signature is not None:
        try:
            public_key = base64.b64decode(proof["agent_public_key"], validate=True)
            signature = base64.b64decode(proof["agent_signature"], validate=True)
            agent_attested = bool(
                verify_signature(public_key, _binding_bytes(tenant_id=tenant_id, device_id=str(device.get("device_id")), agent_id=canonical_agent_id), signature)
                and fingerprint_for_pubkey is not None
                and f"did:integrity:{fingerprint_for_pubkey(public_key)}" == canonical_agent_id
            )
        except (ValueError, TypeError):
            agent_attested = False
    enriched["device_agent_binding"] = {
        "status": "cryptographically_attested" if proof.get("device_hmac") and agent_attested else ("agent_attested_only" if agent_attested else ("legacy_digest" if raw_proof else "unattested")),
        "proof_version": proof.get("version") or ("legacy-sha256" if raw_proof else None),
        "payload_sha256": proof.get("payload_sha256"),
        "device_attested": bool(proof.get("device_hmac")),
        "agent_attested": agent_attested,
    }
    # device_type/confinement only from the binding proof recorded at
    # pairing; role strings do not prove physicality or confinement.
    device_type = str(proof["device_type"]) if proof.get("device_type") else None
    enriched["device_type"] = device_type
    enriched["device_confinement"] = proof.get("device_confinement") or None
    hermes_agent_id = str(os.environ.get("XIBALBA_SHIELD_HERMES_AGENT_ID") or "").strip() or None
    enriched["hybrid_architecture"] = {
        "mode": "hybrid" if canonical_agent_id else "unbound",
        "local_enforcement": {
            "component": "Shield",
            "authority": "device",
            # Enrollment/binding is not evidence enforcement is running.
            "status": "unknown",
            "device_id": enriched.get("device_id"),
            "agent_id": canonical_agent_id,
            "device_type": device_type,
            "confinement": enriched["device_confinement"],
            "source": "enrolled_device",
            "synthetic": synthetic,
        },
        "cloud_reasoning": {
            "component": "Cloud Shield / Hermes",
            "status": "configured" if hermes_agent_id else "not_configured",
            "agent_id": hermes_agent_id,
            "subject_agent_id": canonical_agent_id,
            "memory_provider": "Cortex" if hermes_agent_id else None,
            "memory_namespace": f"shield:{canonical_agent_id}" if canonical_agent_id else None,
            "authority": "cloud",
            "source": "configuration" if hermes_agent_id else "unavailable",
            "synthetic": False,
        },
    }
    # A deployed policy version alone does not prove protection.
    enriched["status"] = "enrolled" if device.get("last_seen_at") or canonical_agent_id else "unknown"
    enriched["policy_deployed"] = bool(enriched.get("policy_version"))

    # Agent0 identity only if this device actually reported one.
    enriched["agent0_token_id"] = device.get("agent0_token_id")
    enriched["agent0_chain_id"] = device.get("agent0_chain_id")
    enriched["agent0_chain_name"] = device.get("agent0_chain_name")
    enriched["actor_wallet"] = device.get("actor_wallet")
    enriched["agent0_tx_url"] = device.get("agent0_tx_url")
    enriched["agent0_delegation_tx_url"] = device.get("agent0_delegation_tx_url")
    enriched["agent0_verified"] = bool(device.get("agent0_verified")) if device.get("agent0_token_id") is not None else False
    return enriched


# Demo fixture registry only: reachable solely under SHIELD_DEMO_MODE and
# always labeled source=demo/synthetic/verified=false. Not live testnet state.
_AGENT0_TESTNET_REGISTRY: list[dict[str, Any]] = [
    {
        "token_id": 10774,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "AGY Antigravity Operator",
        "integrity_did": "did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0xc37659d4b121edca044d3e3ad7e6cf9f9999c6420845ae8a1439969618d8eec5",
        "delegation_tx": "0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "basescan_tx_url": "https://sepolia.basescan.org/tx/0xc37659d4b121edca044d3e3ad7e6cf9f9999c6420845ae8a1439969618d8eec5",
        "delegation_basescan_url": "https://sepolia.basescan.org/tx/0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["ebpf_enforcement", "opa_policy_confinement", "a2a_messenger", "x402_micropayments"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "Confined autonomous AGY Antigravity harness backed by eBPF hardware sensor hooks and two-way verified DID on Base Sepolia.",
    },
    {
        "token_id": 1,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "Super-Cortex Cognitive Memory",
        "integrity_did": "did:integrity:c0192bf1892842ab900139b49204918491024810294812048120481204812048",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x83910f1829481290481290481204918204981204981204981204981204981204",
        "delegation_tx": None,
        "basescan_tx_url": "https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": None,
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["cognitive_memory", "spectral_graph", "ais_merkle_audit", "a2a_messenger"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "Canonical 3D Neural Knowledge Graph and cryptographic provenance fabric with AIS Merkle audit.",
    },
    {
        "token_id": 2,
        "chain_id": 11155111,
        "chain_name": "Ethereum Sepolia",
        "name": "Xibalba Quant Engine",
        "integrity_did": "did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5",
        "actor_wallet": "0x7890123456789012345678901234567890123456",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x1111111111111111111111111111111111111111111111111111111111111111",
        "delegation_tx": None,
        "basescan_tx_url": "https://sepolia.etherscan.io/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": None,
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["pid_control", "risk_limits", "market_regime", "a2a_messenger"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "PID-controlled low-drawdown quantitative trading daemon with strict risk boundaries.",
    },
    {
        "token_id": 3,
        "chain_id": 80002,
        "chain_name": "Polygon Amoy",
        "name": "Integrity Protocol Oracle",
        "integrity_did": "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861",
        "actor_wallet": "0x9876543210987654321098765432109876543210",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x2222222222222222222222222222222222222222222222222222222222222222",
        "delegation_tx": None,
        "basescan_tx_url": "https://amoy.polygonscan.com/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": None,
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 1,
        "capabilities": ["root_of_trust", "ed25519_registry", "did_resolution", "a2a_messenger"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "Ed25519 root of trust and cryptographic telemetry oracle for multi-agent attestation.",
    },
    {
        "token_id": 4,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "shield.local (Edge Daemon)",
        "agent_id": "shield.local",
        "model": "jev-fast-classifier",
        "scope": "agent:shield.local",
        "integrity_did": "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x3333333333333333333333333333333333333333333333333333333333333333",
        "delegation_tx": "0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "basescan_tx_url": "https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": "https://sepolia.basescan.org/tx/0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["ebpf_enforcement", "kernel_ring0", "jev_classification", "fast_containment", "proc_socket_inspection", "a2a_messenger"],
        "a2a_endpoint": "https://shield.xibalba.solutions/api/agent0/talk",
        "description": "Local workstation edge containment daemon running sub-millisecond Jev classification, real /proc socket inspection, and ring-0 eBPF enforcement.",
    },
    {
        "token_id": 5,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "shield.cloud (Fleet Defense Coordinator)",
        "agent_id": "shield.cloud",
        "model": "hermes-3-70b",
        "scope": "agent:shield.cloud",
        "integrity_did": "did:integrity:2ea17967f7a65589d570ca7e800844701fb36e6aa7374243e8766de8651f6bc4",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x5555555555555555555555555555555555555555555555555555555555555555",
        "delegation_tx": "0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "basescan_tx_url": "https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": "https://sepolia.basescan.org/tx/0x0c9c31605660ac30ecc96de8b47f2ff7c267fce0684ee203f3c092f9fc95f9e5",
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["hermes_reasoning", "fleet_defense", "threat_correlation", "policy_authoring", "a2a_messenger"],
        "a2a_endpoint": "https://shield.xibalba.solutions/api/agent0/talk",
        "description": "Fleet defense coordinator powered by Hermes 3 reasoning, threat correlation, and zero-trust policy orchestration.",
    },
    {
        "token_id": 6,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "Claude Code Operator",
        "agent_id": "xibalba.claude",
        "scope": "agent:claude",
        "integrity_did": "did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x6666666666666666666666666666666666666666666666666666666666666666",
        "delegation_tx": None,
        "basescan_tx_url": "https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": None,
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["code_audit", "formal_verification", "a2a_messenger"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "Formal verification and code security auditor harness with verified Ed25519 identity.",
    },
    {
        "token_id": 7,
        "chain_id": 84532,
        "chain_name": "Base Sepolia",
        "name": "Codex Operator",
        "agent_id": "xibalba.codex",
        "scope": "agent:codex",
        "integrity_did": "did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5",
        "actor_wallet": "0x388D0180725E0F757C6Ef01ef0474E718faA3776",
        "registry_address": "0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "registration_tx": "0x7777777777777777777777777777777777777777777777777777777777777777",
        "delegation_tx": None,
        "basescan_tx_url": "https://sepolia.basescan.org/address/0x8004A818BFB912233c491871b3d84c89A494BD9e",
        "delegation_basescan_url": None,
        "claimed": True,
        "verified": True,
        "wallet_confined": True,
        "tier": 2,
        "capabilities": ["code_synthesis", "sandbox_execution", "a2a_messenger"],
        "a2a_endpoint": "https://cortex.xibalba.solutions/api/agent0/talk",
        "description": "Autonomous code synthesis and deterministic sandboxed execution agent.",
    },
]


def _demo_agent0_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """A registry fixture, explicitly demo/synthetic and never verified."""
    return labeled({**entry, "verified": False}, "demo", synthetic=True)


def _search_agent0_testnet(
    query: str = "",
    chain_id: int | None = None,
    capability: str = "",
    confined_only: bool = False,
) -> list[dict[str, Any]]:
    """Demo-only fixture search. Production has no live Agent0 lookup
    wired here, so it returns empty rather than presenting the fixture
    registry as observed testnet state."""
    if not demo_mode_enabled():
        return []
    q = query.strip().lower()
    cap = capability.strip().lower()
    results = []
    for entry in _AGENT0_TESTNET_REGISTRY:
        if chain_id is not None and entry.get("chain_id") != chain_id:
            continue
        if confined_only and not entry.get("wallet_confined"):
            continue
        if cap and cap not in [c.lower() for c in entry.get("capabilities", [])]:
            continue
        if q:
            match_name = q in str(entry.get("name", "")).lower()
            match_did = q in str(entry.get("integrity_did", "")).lower()
            match_token = q in str(entry.get("token_id", ""))
            match_desc = q in str(entry.get("description", "")).lower()
            match_wallet = q in str(entry.get("actor_wallet", "")).lower()
            if not (match_name or match_did or match_token or match_desc or match_wallet):
                continue
        results.append(_demo_agent0_entry(entry))
    return results


def _get_agent0_passport(
    token_id: int | None = None,
    chain_id: int = 84532,
    agent_did: str = "",
    agent_id: str = "",
) -> dict[str, Any] | None:
    """Demo-only fixture lookup; a miss (or production) is None, never
    the first registry entry."""
    if not demo_mode_enabled():
        return None
    for entry in _AGENT0_TESTNET_REGISTRY:
        if agent_id and entry.get("agent_id") == agent_id:
            return _demo_agent0_entry(entry)
        if agent_did and entry.get("integrity_did") == agent_did:
            return _demo_agent0_entry(entry)
        if token_id is not None and entry.get("token_id") == token_id and entry.get("chain_id") == chain_id:
            return _demo_agent0_entry(entry)
    return None


def _handle_agent0_talk(
    message: str,
    context_id: str | None = None,
    new_conversation: bool = False,
    agent_did: str = "",
    token_id: int | None = None,
    chain_id: int = 84532,
    agent_id: str = "",
    a2a_keypair: Any = None,
    recipient_did: str = "",
) -> dict[str, Any]:
    """Agent0 talk: no canned agent replies in production.

    There is no live Agent0/A2A agent behind this route, so production
    answers ``unavailable`` with no eBPF/OPA/zero-egress claims (the
    envelope is still really signed when a keypair is configured, and
    honestly unsigned otherwise). Demo mode returns a labeled simulated
    reply. ``recipient_did`` should be the verified sender of an incoming
    signed envelope when there is one.
    """
    ctx = f"ctx_shield_{uuid.uuid4().hex[:12]}" if (new_conversation or not context_id) else context_id
    demo = demo_mode_enabled()
    passport = _get_agent0_passport(token_id=token_id, chain_id=chain_id, agent_did=agent_did, agent_id=agent_id) if demo else None

    if demo:
        agent_name = (passport or {}).get("name") or "Demo Agent0 fixture"
        reply_text = (
            f"[DEMO — simulated Agent0 reply, not a live agent] "
            f"{agent_name} fixture received your message. No live eBPF, OPA, "
            "or egress telemetry backs this response."
        )
        status = "simulated"
        source, synthetic = "simulated", True
    else:
        agent_name = None
        reply_text = (
            "Agent0 talk is unavailable: no live Agent0/A2A agent is "
            "configured behind this route, and canned agent replies are "
            "disabled outside demo mode."
        )
        status = "unavailable"
        source, synthetic = "unavailable", False

    from ..a2a import TASK_TALK, did_for_keypair, sign_a2a_envelope

    # Recipient: verified incoming sender, else the caller-named agent DID,
    # else (signed case only) this backend's own DID. Never a fixture DID.
    effective_recipient = recipient_did or agent_did or None
    if a2a_keypair is not None:
        signed = sign_a2a_envelope(
            keypair=a2a_keypair,
            recipient_did=effective_recipient or did_for_keypair(a2a_keypair),
            task_type=TASK_TALK,
            payload={
                "message": message,
                "response": reply_text,
                "context_id": ctx,
                "agent_id": agent_id or None,
                "status": status,
                "source": source,
                "synthetic": synthetic,
            },
        )
        a2a_envelope = {
            **signed,
            "crypto": signed["crypto_suite"],
            "model": None,
            "timestamp": signed["issued_at"],
            "signature_verified": True,
        }
    else:
        a2a_envelope = {
            "protocol": "integrity.a2a/v1",
            "version": "1.0",
            "crypto": "ed25519",
            "message_id": f"urn:uuid:{uuid.uuid4()}",
            "sender_did": None,
            "recipient_did": effective_recipient,
            "model": None,
            "timestamp": _now(),
            "signature_verified": False,
            "unsigned_reason": "no_a2a_signing_key_configured",
        }

    data: dict[str, Any] = {
        "agent": agent_name,
        "agent_id": agent_id or (passport or {}).get("agent_id"),
        "model": None,
        "token_id": (passport or {}).get("token_id"),
        "chain_id": (passport or {}).get("chain_id"),
        "chain_name": (passport or {}).get("chain_name"),
        "integrity_did": (passport or {}).get("integrity_did"),
        "actor_wallet": (passport or {}).get("actor_wallet"),
        "wallet_confined": None,
        "verified": False,
        "ebpf_sensor": None,
        "ebpf_redactions": None,
        "zero_boundary_escape": None,
        "opa_verdict": None,
        "registration_tx": (passport or {}).get("registration_tx"),
        "delegation_tx": (passport or {}).get("delegation_tx"),
        "a2a_envelope": a2a_envelope,
        "timestamp": _now(),
        "source": source,
        "synthetic": synthetic,
    }
    return {
        "response": reply_text,
        "context_id": ctx,
        "status": status,
        "source": source,
        "synthetic": synthetic,
        "a2a_envelope": a2a_envelope,
        "parts": [
            {"kind": "text", "text": reply_text},
            {"kind": "data", "data": data},
        ],
    }



from .auth0_auth import (
    Auth0Error,
    Auth0Verifier,
    DEFAULT_AUTH0_DOMAIN,
    DEFAULT_AUTH0_CLIENT_ID,
)
from .oidc import (
    OIDCClient,
    OAuthError,
    generate_pkce,
    sign_oauth_state,
    verify_oauth_state,
)
from .supabase_auth import (
    SupabaseAuthError,
    SupabaseAuthVerifier,
)


def init_auth0_verifier() -> Auth0Verifier:
    return Auth0Verifier()


auth0_verifier = init_auth0_verifier()


def init_oidc_client() -> OIDCClient | None:
    client_id = (os.environ.get("GOOGLE_CLIENT_ID") or os.environ.get("OIDC_CLIENT_ID") or "").strip()
    client_secret = (os.environ.get("GOOGLE_CLIENT_SECRET") or os.environ.get("OIDC_CLIENT_SECRET") or "").strip()
    discovery_url = (os.environ.get("OIDC_DISCOVERY_URL") or "https://accounts.google.com/.well-known/openid-configuration").strip()
    redirect_uri = (os.environ.get("GOOGLE_REDIRECT_URI") or os.environ.get("OIDC_REDIRECT_URI") or "").strip()
    if client_id and client_secret:
        return OIDCClient(
            discovery_url=discovery_url,
            client_id=client_id,
            client_secret=client_secret,
            redirect_uri=redirect_uri,
        )
    return None


oidc_client = init_oidc_client()


def init_supabase_verifier() -> SupabaseAuthVerifier:
    return SupabaseAuthVerifier()


supabase_verifier = init_supabase_verifier()

# Shield's Rego policy packs (shield/policies/rego/<id>.rego) and their display names.
SHIELD_POLICY_PACKS = (
    ("smb", "SMB & Autonomous Workspace", "smb-2026.08"),
    ("professional-services", "Professional Services & Client Data", "professional-services-2026.08"),
    ("regulated", "Regulated Enterprise & Healthcare", "regulated-2026.08"),
)


def _opa_get(opa_url: str, path: str, timeout: float) -> tuple[int, Any]:
    """GET one OPA endpoint; returns (status, parsed JSON or None). Never raises."""
    try:
        with secure_urlopen(f"{opa_url}{path}", timeout=timeout, purpose='backend outbound') as response:
            body = response.read()
            return response.status, (json.loads(body) if body else None)
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (OSError, ValueError):
        return 0, None


def _opa_put(opa_url: str, path: str, content: str, timeout: float) -> tuple[int, Any]:
    """PUT to one OPA endpoint with raw string content (e.g. Rego policy); returns (status, parsed JSON or dict). Never raises."""
    try:
        data = content.encode("utf-8")
        req = urllib.request.Request(
            f"{opa_url}{path}",
            data=data,
            headers={"Content-Type": "text/plain"},
            method="PUT",
        )
        with secure_urlopen(req, timeout=timeout, purpose='backend outbound') as response:
            body = response.read()
            try:
                parsed = json.loads(body.decode("utf-8")) if body else {}
            except Exception:
                parsed = {"result": body.decode("utf-8", errors="replace")}
            return response.status, parsed
    except urllib.error.HTTPError as exc:
        try:
            err_body = exc.read().decode("utf-8")
            err_parsed = json.loads(err_body)
        except Exception:
            err_parsed = {"error": str(exc)}
        return exc.code, err_parsed
    except Exception as exc:
        return 0, {"error": str(exc)}


def save_opa_policy(
    policy_id: str,
    rego_content: str,
    *,
    deploy: bool = True,
    opa_url: str | None = None,
    rego_dir: Path | None = None,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Save an OPA policy to disk and optionally deploy to running OPA daemon.

    Validates policy_id and ensures rego_content contains 'package '.
    Writes to shield/policies/rego/{policy_id}.rego.
    If deploy=True and OPA is reachable, uploads via PUT /v1/policies/{policy_id}.rego.
    """
    clean_id = re.sub(r"[^a-zA-Z0-9_-]", "", policy_id.strip())
    if not clean_id:
        raise ValueError("Invalid policy_id: must contain valid alphanumeric or dash characters.")
    if not rego_content.strip():
        raise ValueError("Policy content cannot be empty.")
    if "package " not in rego_content:
        raise ValueError("Invalid Rego policy: missing 'package <name>' declaration.")

    rego_dir = rego_dir or Path(__file__).resolve().parent.parent / "policies" / "rego"
    rego_dir.mkdir(parents=True, exist_ok=True)
    rego_path = rego_dir / f"{clean_id}.rego"

    # Write to disk
    rego_path.write_text(rego_content, encoding="utf-8")
    content_hash = f"sha256:{hashlib.sha256(rego_content.encode('utf-8')).hexdigest()}"

    deployed = False
    opa_response = None
    opa_status_code = None
    if deploy:
        opa_url = (opa_url or os.environ.get("SHIELD_BACKEND_OPA_URL", "http://127.0.0.1:8181")).rstrip("/")
        status_code, resp = _opa_put(opa_url, f"/v1/policies/{clean_id}.rego", rego_content, timeout)
        opa_status_code = status_code
        opa_response = resp
        deployed = (status_code == 200)

    return {
        "id": clean_id,
        "file": f"{clean_id}.rego",
        "hash": content_hash,
        "saved_to_disk": True,
        "deployed": deployed,
        "opa_status_code": opa_status_code,
        "opa_response": opa_response,
    }


def opa_policy_status(opa_url: str | None = None, *, rego_dir: Path | None = None, timeout: float = 1.5) -> dict[str, Any]:
    """Read-only view of Shield's policy packs against the OPA daemon actually running.

    Everything reported is observed, never assumed: the daemon's health and version come
    from OPA itself, and a pack counts as loaded only if OPA's /v1/policies lists it. For a
    loaded pack, `in_sync` says whether OPA's copy is byte-identical to the file shipped
    here (hash compare), so drift between disk and the running evaluator is visible. If OPA
    is unreachable the view says so rather than claiming a status. (Replaces a response
    that hardcoded opa_version "v0.68.0" and daemon_status "healthy".)
    """
    opa_url = (opa_url or os.environ.get("SHIELD_BACKEND_OPA_URL", "http://127.0.0.1:8181")).rstrip("/")
    rego_dir = rego_dir or Path(__file__).resolve().parent.parent / "policies" / "rego"
    health_status, _ = _opa_get(opa_url, "/health", timeout)
    reachable = health_status != 0
    version = None
    loaded: dict[str, str] = {}
    if reachable:
        _, version_doc = _opa_get(opa_url, "/v1/data/system/version", timeout)
        if isinstance(version_doc, dict):
            version = (version_doc.get("result") or {}).get("version")
        _, policies_doc = _opa_get(opa_url, "/v1/policies", timeout)
        for entry in (policies_doc or {}).get("result", []) if isinstance(policies_doc, dict) else []:
            if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                loaded[entry["id"]] = str(entry.get("raw") or "")
    policies = []
    known_pids = set()
    for pid, name, pack_version in SHIELD_POLICY_PACKS:
        known_pids.add(pid)
        rego_path = rego_dir / f"{pid}.rego"
        rego_content = rego_path.read_text(encoding="utf-8") if rego_path.exists() else ""
        file_hash = f"sha256:{hashlib.sha256(rego_content.encode()).hexdigest()}"
        # OPA ids are the load path; match on the file name, not the directory it came from.
        loaded_id = next((policy_id for policy_id in loaded if policy_id == f"{pid}.rego" or policy_id.endswith(f"/{pid}.rego")), None)
        loaded_hash = f"sha256:{hashlib.sha256(loaded[loaded_id].encode()).hexdigest()}" if loaded_id else None
        policies.append({
            "id": pid,
            "name": name,
            "version": pack_version,
            "package": "shield.policy",
            "file": f"{pid}.rego",
            "rego": rego_content,
            "hash": file_hash,
            "loaded": loaded_id is not None,
            "loaded_id": loaded_id,
            "loaded_hash": loaded_hash,
            "in_sync": (loaded_hash == file_hash) if loaded_id else None,
        })

    # Discover custom policy files in rego_dir
    if rego_dir.exists():
        for rego_file in sorted(rego_dir.glob("*.rego")):
            c_pid = rego_file.stem
            if c_pid not in known_pids:
                rego_content = rego_file.read_text(encoding="utf-8")
                file_hash = f"sha256:{hashlib.sha256(rego_content.encode()).hexdigest()}"
                loaded_id = next((policy_id for policy_id in loaded if policy_id == f"{c_pid}.rego" or policy_id.endswith(f"/{c_pid}.rego")), None)
                loaded_hash = f"sha256:{hashlib.sha256(loaded[loaded_id].encode()).hexdigest()}" if loaded_id else None
                policies.append({
                    "id": c_pid,
                    "name": f"Custom Policy ({c_pid})",
                    "version": "custom-2026",
                    "package": "shield.policy",
                    "file": f"{c_pid}.rego",
                    "rego": rego_content,
                    "hash": file_hash,
                    "loaded": loaded_id is not None,
                    "loaded_id": loaded_id,
                    "loaded_hash": loaded_hash,
                    "in_sync": (loaded_hash == file_hash) if loaded_id else None,
                })

    return {
        "opa_url": opa_url,
        "reachable": reachable,
        "daemon_status": "healthy" if health_status == 200 else ("unreachable" if not reachable else f"unhealthy (HTTP {health_status})"),
        "opa_version": version,
        "evaluator_engine": "Open Policy Agent (OPA) / Rego v1",
        "package_path": "data.shield.policy",
        "loaded_policy_count": len(loaded),
        "policies": policies,
    }

def _opa_evaluate(body: dict[str, Any], *, opa_url: str | None = None, timeout: float = 2.0) -> tuple[int, dict[str, Any]]:
    """Evaluate via the real OPA daemon; never fabricate a decision.

    Posts ``{"input": ...}`` to ``/v1/data/shield/policy`` and measures the
    round trip with perf_counter. Version comes from OPA's own
    ``/v1/data/system/version`` (or null). If OPA is unreachable or returns
    no usable result: production gets an unavailable error (no decision);
    demo mode gets the local heuristic, labeled simulated with its real
    measured duration and no fake OPA version.
    """
    policy_id = str(body.get("policy", "smb"))
    opa_input = body.get("input") if isinstance(body.get("input"), dict) else {}
    base = (opa_url or os.environ.get("SHIELD_BACKEND_OPA_URL", "http://127.0.0.1:8181")).rstrip("/")

    started = time.perf_counter()
    status_code = 0
    result: Any = None
    try:
        req = urllib.request.Request(
            f"{base}/v1/data/shield/policy",
            data=json.dumps({"input": opa_input}).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with secure_urlopen(req, timeout=timeout, purpose='backend outbound') as response:
            status_code = int(response.status)
            doc = json.loads(response.read().decode("utf-8") or "{}")
            result = doc.get("result") if isinstance(doc, dict) else None
    except urllib.error.HTTPError as exc:
        status_code = int(exc.code)
    except (OSError, ValueError):
        status_code = 0
    latency_us = max(0, int((time.perf_counter() - started) * 1_000_000))

    if status_code == 200 and isinstance(result, dict) and isinstance(result.get("allow"), bool):
        version = None
        _, version_doc = _opa_get(base, "/v1/data/system/version", timeout)
        if isinstance(version_doc, dict):
            version = (version_doc.get("result") or {}).get("version")
        return 200, {
            "evaluator": f"OPA {version}" if version else "OPA",
            "opa_version": version,
            "policy_id": policy_id,
            "result": result,
            "evaluation_latency_us": latency_us,
            "source": "opa",
            "synthetic": False,
        }

    if not demo_mode_enabled():
        return 503, {
            "error": "OPA evaluator unavailable; no policy decision was made",
            "evaluator": None,
            "opa_version": None,
            "policy_id": policy_id,
            "result": None,
            "evaluation_latency_us": latency_us,
            "source": "unavailable",
            "synthetic": False,
        }

    # Demo-only heuristic (the former stub logic), honestly labeled.
    started = time.perf_counter()
    event = opa_input.get("event", {}) if isinstance(opa_input.get("event"), dict) else {}
    exe_path = str((event.get("process") or {}).get("exe_path", "")) if isinstance(event.get("process"), dict) else ""
    agent_id = str((event.get("agent") or {}).get("agent_id", "")) if isinstance(event.get("agent"), dict) else ""
    file_path = str((event.get("file") or {}).get("path", "")) if isinstance(event.get("file"), dict) else ""
    data_sources = (event.get("context") or {}).get("data_sources", []) if isinstance(event.get("context"), dict) else []
    registered = ((opa_input.get("ctx") or {}).get("registered_agent_ids") or {}) if isinstance(opa_input.get("ctx"), dict) else {}
    if policy_id == "regulated" and any(ds in ["claims_phi", "ehr", "medical_records"] for ds in data_sources):
        res = {"allow": True, "action": "deny", "rule_id": "rule_2", "name": "Deny PHI-bearing data context", "message": "PHI-bearing context attachment denied."}
    elif any(x in exe_path for x in ["/ai/", "/llm-tools/", "/shadow-agent/"]):
        res = {"allow": True, "action": "contain", "rule_id": "rule_1", "name": "Contain shadow AI process paths", "message": "Unregistered AI workload path contained."}
    elif agent_id and agent_id not in registered:
        res = {"allow": True, "action": "deny", "rule_id": "rule_2", "name": "Deny unregistered agent tool activity", "message": "Agent is not registered on this endpoint."}
    elif any(x in file_path for x in ["/.ssh/", "/etc/", "/var/secrets/"]):
        res = {"allow": True, "action": "escalate", "rule_id": "rule_3", "name": "Escalate sensitive file writes", "message": "Escalated sensitive file write."}
    else:
        res = {"allow": False, "action": "allow", "rule_id": "_no_match", "name": "No rule matched", "message": "No heuristic rule matched (demo simulation)"}
    heuristic_us = max(0, int((time.perf_counter() - started) * 1_000_000))
    return 200, {
        "evaluator": "simulated heuristic (not OPA)",
        "opa_version": None,
        "policy_id": policy_id,
        "result": res,
        "evaluation_latency_us": heuristic_us,
        "source": "simulated",
        "synthetic": True,
    }


def make_handler(
    *,
    store: ShieldStore,
    admin_token: str,
    public_base_url: str = "",
    allowed_origin: str = "",
    dev_disable_admin_auth: bool = False,
    device_assertion_audience: str = "",
    oidc_client: OIDCClient | None = None,
    auth_secret: str = "",
    ui_dir: Path | None = None,
    supabase_verifier: SupabaseAuthVerifier | None = None,
    a2a_keypair: Any = None,
    a2a_replay_store: Any = None,
    a2a_gateway: Any = None,
    auth0_verifier: Auth0Verifier | None = None,
):
    if allowed_origin and allowed_origin != "*":
        validate_outbound_url(allowed_origin, purpose="CORS allowed origin")
        allowed_origin = allowed_origin.rstrip("/")
    if public_base_url:
        validate_outbound_url(public_base_url, purpose="public base URL")
        public_base_url = public_base_url.rstrip("/")
    # Resolved once: the containment check below compares against this, and resolving per
    # request would let a symlink swapped in mid-flight change what counts as inside.
    static_root = ui_dir.resolve() if ui_dir is not None else None
    active_oidc_client = oidc_client if oidc_client is not None else globals().get("oidc_client")
    active_auth0_verifier = (
        auth0_verifier
        if auth0_verifier is not None
        else (globals().get("auth0_verifier") or Auth0Verifier())
        if (supabase_verifier is None or auth0_verifier is not None)
        else None
    )
    active_supabase_verifier = (
        supabase_verifier
        if supabase_verifier is not None
        else (globals().get("supabase_verifier") or SupabaseAuthVerifier())
    )
    state_signing_secret = (
        auth_secret
        or os.environ.get("SESSION_SECRET")
        or os.environ.get("SHIELD_AUTH_SECRET")
        or admin_token
        or "xibalba-shield-oauth-secret"
    )

    # Per-process replay guard for device assertions. A multi-process deployment needs a shared
    # store; until then the short assertion TTL plus audience binding is what bounds replay.
    _device_replay_guard = ReplayGuard()

    from ..a2a import (
        DEFAULT_CRYPTO_SUITE,
        DEFAULT_SUPPORTED_SUITES,
        NonceReplayStore,
        build_agent_card,
        did_for_keypair,
        verify_a2a_envelope,
    )

    active_a2a_keypair = a2a_keypair
    if active_a2a_keypair is None:
        a2a_pem = os.environ.get("SHIELD_A2A_SIGNING_KEY", "").strip()
        if a2a_pem:
            try:
                from integrity_sdk.did import Keypair

                active_a2a_keypair = Keypair.from_pem(a2a_pem.encode("utf-8"))
            except Exception as exc:
                logger.warning("Failed to load SHIELD_A2A_SIGNING_KEY; A2A signing disabled: %s", exc)
    active_a2a_replay_store = a2a_replay_store if a2a_replay_store is not None else NonceReplayStore()
    from .a2a_gateway import A2ARateLimitError
    from .a2a_postgres import create_a2a_gateway

    active_a2a_gateway = (
        a2a_gateway
        if a2a_gateway is not None
        else create_a2a_gateway(
            postgres_dsn=os.environ.get("SHIELD_A2A_POSTGRES_URL", "").strip() or None,
            replay_store=active_a2a_replay_store,
        )
    )

    from ..sentry import (
        TaintLevel,
        TaintLatticeTracker,
        CanaryManager,
        scrub_secrets_and_pii,
        ProofOfJustificationEngine,
        PoJAuthorizationError,
        OCSFActivityId,
        OCSFSeverityId,
        OCSFEventBuilder,
    )
    sentry_canary_mgr = CanaryManager(default_secret=admin_token or "shield-canary-secret")
    sentry_taint_tracker = TaintLatticeTracker()
    sentry_poj_engine = ProofOfJustificationEngine(secret_key=admin_token or "shield-poj-secret")

    auth_attempts: dict[str, list[float]] = {}

    def auth_allowed(identity: str, *, limit: int = 8) -> bool:
        now = time.monotonic()
        recent = [stamp for stamp in auth_attempts.get(identity, []) if now - stamp < 60.0]
        if len(recent) >= limit:
            auth_attempts[identity] = recent
            return False
        recent.append(now)
        auth_attempts[identity] = recent
        return True

    class ShieldBackendHandler(BaseHTTPRequestHandler):
        server_version = "XibalbaShieldBackend/0.1"
        # Without a socket timeout, a client that opens a connection and never completes a
        # valid HTTP request (a protocol mismatch, a dropped client mid-request, or a stalled
        # keep-alive peer) blocks that request's handler thread in a raw socket read forever --
        # permanently consuming one of _BoundedThreadingHTTPServer's fixed thread-pool slots.
        # Observed directly 2026-09-14: a wrong-protocol diagnostic curl against this port held
        # a slot indefinitely with the bound in place. 30s comfortably covers a slow legitimate
        # client without leaving a stuck connection able to starve the pool for good.
        timeout = 30

        def _oidc_redirect_uri(self) -> str:
            if active_oidc_client and active_oidc_client.redirect_uri:
                return active_oidc_client.redirect_uri
            base = public_base_url or self._request_base_url()
            return f"{base.rstrip('/')}/api/shield/auth/oidc/callback"

        def do_HEAD(self) -> None:  # noqa: N802
            self.do_GET()

        def do_OPTIONS(self) -> None:  # noqa: N802 -- CORS preflight, same convention as
            # xibalba-cortex's local_api.py -- without this a browser-based caller (e.g. the
            # dashboard's Guided System Test wizard) never even reaches a real endpoint; the
            # preflight itself gets blocked first.
            self.send_response(HTTPStatus.NO_CONTENT)
            if allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                if allowed_origin != "*":
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            self.end_headers()

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if not self._enforce_route_gate("GET", parsed.path):
                return
            parts = [part for part in parsed.path.split("/") if part]
            query = parse_qs(parsed.query)

            if parsed.path in ("/api/shield/health", "/healthz", "/health", "/api/health"):
                self._send_json({"ok": True, "service": "xibalba-shield-backend"})
                return

            if parsed.path in ("/", "/xibalba-shield"):
                index = self._ui_index()
                if index is not None:
                    self._send_file(index, cache="no-store")
                else:
                    self._send_html(_console_html())
                return

            if parsed.path == "/api/shield/auth/providers":
                self._send_json({"google": True, "github": True, "auth0": True})
                return

            if parsed.path == "/api/sentry/status":
                if not self._require_operator():
                    return
                self._send_json(
                    {
                        "ok": True,
                        "subsystem": "xibalba-shield-sentry",
                        "version": "1.0.0",
                        "phases": {
                            "phase1_ingress_taint_and_canary": "active",
                            "phase2_proof_of_justification": "active",
                            "phase3_ocsf_siem_and_enclaves": "active",
                        },
                        "security_lattice": [level.name for level in TaintLevel],
                    }
                )
                return

            if parsed.path == "/api/sentry/siem/ocsf":
                tenant_id = query.get("tenant_id", ["default"])[0]
                if not self._require_operator(tenant_id=tenant_id):
                    return
                limit_val = int(query.get("limit", ["100"])[0])
                profile = query.get("profile", ["ocsf"])[0]
                output_fmt = query.get("format", ["json"])[0]

                events = store.sentry.list_ocsf_events(tenant_id, limit=limit_val)
                formatted = [
                    OCSFEventBuilder.format_for_siem(ev["payload"], profile=profile)
                    for ev in events
                ]
                if output_fmt == "jsonl":
                    body_lines = [json.dumps(f, sort_keys=True) for f in formatted]
                    body_text = "\n".join(body_lines) + ("\n" if body_lines else "")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.send_header("Content-Length", str(len(body_text.encode("utf-8"))))
                    self.end_headers()
                    self.wfile.write(body_text.encode("utf-8"))
                    return

                self._send_json({"ok": True, "tenant_id": tenant_id, "count": len(formatted), "events": formatted})
                return

            if parsed.path == "/api/sentry/audit/summary":
                tenant_id = query.get("tenant_id", ["default"])[0]
                if not self._require_operator(tenant_id=tenant_id):
                    return
                summary = store.sentry.get_audit_summary(tenant_id)
                self._send_json({"ok": True, "tenant_id": tenant_id, "summary": summary})
                return

            if parsed.path == "/api/shield/nurse-rachel/policy-pack":
                if not self._require_operator():
                    return
                from ..nurse_rachel.policy_pack import load_nurse_rachel_policy_pack
                manifest = load_nurse_rachel_policy_pack()
                self._send_json(
                    {
                        "name": manifest.name,
                        "version": manifest.version,
                        "pack_format": manifest.pack_format,
                        "decision_contract": manifest.decision_contract,
                        "entrypoint": manifest.entrypoint,
                        "pack_hash": manifest.pack_hash,
                        "signer_key": manifest.signer_key,
                        "signature": manifest.signature,
                        "event_classes": manifest.event_classes,
                        "controls": manifest.controls,
                    }
                )
                return

            if parsed.path in (
                "/api/shield/auth/oauth/google/authorize",
                "/api/shield/auth/oauth/github/authorize",
                "/api/shield/auth/oauth/authorize",
                "/api/shield/auth/auth0/authorize",
            ):
                provider = "github" if "/github/" in parsed.path else query.get("provider", ["google"])[0]
                default_redirect = f"{public_base_url or self._request_base_url().rstrip('/')}/"
                redirect_to = query.get("redirect_to", [""])[0] or default_redirect
                nonce = secrets.token_hex(16)
                try:
                    if active_auth0_verifier and query.get("provider", [""])[0] != "supabase":
                        auth_url = active_auth0_verifier.get_authorization_url(provider, redirect_to, nonce=nonce)
                    else:
                        auth_url = active_supabase_verifier.get_authorization_url(provider, redirect_to)
                except Exception:
                    try:
                        auth_url = active_supabase_verifier.get_authorization_url(provider, redirect_to)
                    except Exception as exc:
                        self._send_error(HTTPStatus.INTERNAL_SERVER_ERROR, str(exc))
                        return
                accept = self.headers.get("Accept", "")
                if query.get("redirect", ["1"])[0] in {"1", "true"} or ("text/html" in accept and "application/json" not in accept):
                    self.send_response(HTTPStatus.SEE_OTHER)
                    self.send_header("Location", auth_url)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
                self._send_json({"authorization_url": auth_url, "provider": provider})
                return

            if parsed.path == "/api/shield/auth/oidc/login":
                tenant_id = query.get("tenant_id", [""])[0]
                if not active_oidc_client:
                    default_redirect = f"{public_base_url or self._request_base_url().rstrip('/')}/"
                    redirect_to = query.get("redirect_to", [""])[0] or default_redirect
                    nonce = secrets.token_hex(16)
                    try:
                        auth_url = active_auth0_verifier.get_authorization_url("google", redirect_to, nonce=nonce)
                    except Exception:
                        auth_url = active_supabase_verifier.get_authorization_url("google", redirect_to)
                    accept = self.headers.get("Accept", "")
                    if query.get("redirect", ["1"])[0] in {"1", "true"} or ("text/html" in accept and "application/json" not in accept):
                        self.send_response(HTTPStatus.SEE_OTHER)
                        self.send_header("Location", auth_url)
                        self.send_header("Cache-Control", "no-store")
                        self.end_headers()
                        return
                    self._send_json({"redirect_url": auth_url, "state": "auth0"})
                    return
                redirect_uri = self._oidc_redirect_uri()
                code_verifier, code_challenge = generate_pkce()
                state = sign_oauth_state(
                    state_signing_secret,
                    provider="google",
                    code_verifier=code_verifier,
                    redirect_uri=redirect_uri,
                    tenant_id=tenant_id,
                )
                url = active_oidc_client.get_authorization_url(
                    state=state,
                    code_challenge=code_challenge,
                    redirect_uri=redirect_uri,
                )
                accept = self.headers.get("Accept", "")
                if query.get("redirect", [""])[0] in {"1", "true"} or ("text/html" in accept and "application/json" not in accept):
                    self.send_response(HTTPStatus.FOUND)
                    self.send_header("Location", url)
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    return
                self._send_json({"redirect_url": url, "state": state})
                return

            if parsed.path == "/api/shield/auth/oidc/callback":
                if not active_oidc_client:
                    self._send_error(HTTPStatus.NOT_IMPLEMENTED, "OIDC / Google OAuth is not configured on this server")
                    return
                err = query.get("error", [""])[0]
                if err:
                    err_desc = query.get("error_description", [""])[0] or err
                    self._send_error(HTTPStatus.BAD_REQUEST, f"OAuth authorization error: {err_desc}")
                    return
                code = query.get("code", [""])[0]
                state = query.get("state", [""])[0]
                if not code or not state:
                    self._send_error(HTTPStatus.BAD_REQUEST, "code and state query parameters are required")
                    return
                try:
                    state_payload = verify_oauth_state(state_signing_secret, state, expected_provider="google")
                except OAuthError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"Invalid OAuth state: {exc}")
                    return

                code_verifier = state_payload.get("v")
                tenant_id = state_payload.get("ten")
                redirect_uri = state_payload.get("r") or self._oidc_redirect_uri()

                try:
                    tokens = active_oidc_client.exchange_code(
                        code=code,
                        code_verifier=code_verifier,
                        redirect_uri=redirect_uri,
                    )
                    user_info = active_oidc_client.get_user_info(tokens)
                    account, token = store.authenticate_or_create_oauth_account(
                        email=user_info.email,
                        provider=user_info.provider,
                        provider_user_id=user_info.provider_user_id,
                        display_name=user_info.display_name,
                        tenant_id=tenant_id or None,
                    )
                except (OAuthError, ValueError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"OAuth authentication failed: {exc}")
                    return

                cookie = _session_cookie(token, max_age=_SESSION_TTL_SECONDS)
                accept = self.headers.get("Accept", "")
                if "application/json" in accept and "text/html" not in accept:
                    self._send_json(
                        {"ok": True, "account": account, "tenant_id": account["tenant_id"]},
                        extra_headers=(("Set-Cookie", cookie),),
                    )
                    return

                html = b"""<!doctype html>
<html>
<head><meta http-equiv="refresh" content="0;url=/"><title>Redirecting to Shield...</title></head>
<body><script>window.location.href = '/';</script><p>Redirecting to Shield console...</p></body>
</html>"""
                self.send_response(HTTPStatus.SEE_OTHER)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", cookie)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(html)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(html)
                return

            if parsed.path == "/.well-known/agent.json":
                base = (public_base_url or os.environ.get("SHIELD_PUBLIC_BASE_URL") or "https://shield.xibalba.solutions").rstrip("/")
                cloud_did = (
                    did_for_keypair(active_a2a_keypair)
                    if active_a2a_keypair is not None
                    else "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861"
                )
                pubkey_mb = active_a2a_keypair.public_key_multibase() if active_a2a_keypair is not None else None
                default_suite = active_a2a_keypair.suite_id if active_a2a_keypair is not None else DEFAULT_CRYPTO_SUITE
                card = build_agent_card(
                    agent_id="shield.cloud",
                    name="Xibalba Shield Cloud Control Plane",
                    description="Split-plane AI agent security control plane communicating over signed integrity.a2a/v1.",
                    did=cloud_did,
                    endpoint_url=base,
                    public_key_multibase=pubkey_mb,
                    supported_suites=DEFAULT_SUPPORTED_SUITES,
                    default_suite=default_suite,
                    capabilities=[
                        "tier3_adjudication",
                        "policy_distribution",
                        "hitl_approvals",
                        "remote_containment",
                        "signed_a2a_v1",
                    ],
                )
                card["xns_handle"] = "shield.cloud"
                self._send_json(card)
                return

            if parsed.path == "/api/a2a/inbox":
                tenant_id = str(query.get("tenant_id", [""])[0] or "").strip()
                device_id = str(query.get("device_id", [""])[0] or "").strip()
                if not tenant_id or not device_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "tenant_id and device_id are required")
                    return
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    wait_seconds = float(query.get("wait", ["0"])[0] or 0.0)
                    limit = int(query.get("limit", ["20"])[0] or 20)
                except ValueError:
                    self._send_error(HTTPStatus.BAD_REQUEST, "invalid wait or limit parameter")
                    return
                messages = active_a2a_gateway.poll_inbox(
                    tenant_id=tenant_id,
                    device_id=device_id,
                    wait_seconds=wait_seconds,
                    limit=limit,
                )
                self._send_json({"messages": messages, "count": len(messages)})
                return

            if parsed.path == "/api/shield/health":
                self._send_json({"ok": True, "service": "xibalba-shield-backend"})
                return
            if parsed.path == "/api/shield/cortex-outbox":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"outbox": _read_cortex_outbox_status(os.environ.get("XIBALBA_CORTEX_OUTBOX", "/var/lib/xibalba-shield/cortex/outbox.sqlite3"))})
                return
            if parsed.path == "/api/shield/hermes-status":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                record = store.get_tenant_settings_record(tenant_id=tenant_id)
                self._send_json({"hermes": _read_hermes_status(record.get("settings", {}))})
                return
            if parsed.path == "/api/shield/hermes-deliveries":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"deliveries": _read_hermes_deliveries()})
                return
            if parsed.path == "/api/shield/runtime-resources":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"resources": _read_runtime_resources()})
                return
            if parsed.path == "/api/shield/cortex-memories":
                tenant_id = self._tenant_from_query_or_error(query)
                device_id = str(query.get("device_id", [""])[0] or "").strip()
                agent_id = str(query.get("agent_id", [""])[0] or "").strip()
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                if not device_id or not agent_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "device_id and agent_id are required")
                    return
                device = store.get_device(tenant_id=tenant_id, device_id=device_id)
                bound_agent = str((device or {}).get("integrity_agent_id") or (device or {}).get("agent_id") or (device or {}).get("did") or "").strip()
                if device is None:
                    self._send_error(HTTPStatus.NOT_FOUND, "device not found")
                    return
                if bound_agent != agent_id:
                    self._send_error(HTTPStatus.CONFLICT, "device is not bound to the requested agent")
                    return
                try:
                    memories = _read_cortex_agent_memories(
                        agent_id=agent_id,
                        device_id=device_id,
                        limit=int(query.get("limit", [50])[0]),
                    )
                except RuntimeError as exc:
                    self._send_error(HTTPStatus.BAD_GATEWAY, str(exc))
                    return
                self._send_json({"device_id": device_id, "agent_id": agent_id, "memory_namespace": f"shield:{agent_id}", "memories": memories.get("memories", []), "cortex": memories})
                return
            if parsed.path == "/api/shield/auth/me":
                session = store.session_for_token(self._current_admin_token())
                if session is not None:
                    self._send_json({"account": store.account_for_session(session), "tenant_id": session["tenant_id"], "tenants": store.list_account_tenants(account_id=session["account_id"]), "session_expires_at": session["expires_at"]})
                    return
                if not self._require_admin():
                    return
                tenant_id = query.get("tenant_id", [""])[0]
                email = query.get("email", [""])[0]
                account = store.get_account_for_tenant(tenant_id=tenant_id, email=email) if tenant_id and email else None
                self._send_json({"account": account})
                return
            if parsed.path == "/api/shield/auth/sessions":
                session = store.session_for_token(self._current_admin_token())
                if session is not None:
                    self._send_json({"sessions": store.list_account_sessions(account_id=session["account_id"], current_session_id=session["session_id"])})
                    return
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"sessions": store.list_tenant_admin_sessions(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/auth/events":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"events": store.list_auth_events(tenant_id=tenant_id, email=query.get("email", [None])[0])})
                return
            if parsed.path.startswith("/api/shield/device/pair/"):
                suffix = parsed.path[len("/api/shield/device/pair/"):].strip("/")
                if suffix.endswith("/status"):
                    # Status-only, but still rate-limited: the short user
                    # code must not be enumerable at full speed. Polling
                    # clients use a 2s interval, so 120/min is ample.
                    if not auth_allowed(f"pair-status:{self.client_address[0]}", limit=120):
                        self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "too many pairing status polls; try again later")
                        return
                    code = suffix[:-len("/status")].strip("/")
                    status_info = store.poll_device_pairing_status(code)
                    self._send_json(status_info)
                    return
                if not self._require_operator():
                    return
                code = suffix
                req = store.get_device_pairing_request(code)
                if not req:
                    self._send_error(HTTPStatus.NOT_FOUND, "Pairing request not found or expired")
                    return
                self._send_json({
                    "code": req["user_code"],
                    "device_id": req["device_id"],
                    "device_name": req["device_name"],
                    "device_type": req["device_type"],
                    "agent_did": req["agent_did"],
                    "agent_name": req["agent_name"],
                    "status": req["status"],
                    "expires_in": req["expires_in"],
                    "callback_url": req["callback_url"],
                })
                return
            if parsed.path == "/install.sh":
                script_path = Path(__file__).resolve().parents[2] / "scripts" / "install.sh"
                if script_path.is_file():
                    self._send_text(script_path.read_text(encoding="utf-8"), content_type="text/x-shellscript; charset=utf-8")
                    return
                self._send_error(HTTPStatus.NOT_FOUND, "installer script not found")
                return
            if parsed.path == "/install.ps1":
                script_path = Path(__file__).resolve().parents[2] / "scripts" / "install.ps1"
                if script_path.is_file():
                    self._send_text(script_path.read_text(encoding="utf-8"), content_type="text/plain; charset=utf-8")
                    return
                self._send_error(HTTPStatus.NOT_FOUND, "installer script not found")
                return
            if parsed.path == "/api/shield/policy-history":
                tenant_id = self._tenant_from_query_or_error(query)
                device_id = query.get("device_id", [""])[0]
                if tenant_id is None or not device_id or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"history": store.list_policy_history(tenant_id=tenant_id, device_id=device_id)})
                return
            if parts[:3] == ["api", "shield", "devices"]:
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                if len(parts) == 3:
                    self._send_json({"devices": _enrich_devices(store.list_devices(tenant_id=tenant_id))})
                    return
                if len(parts) == 4:
                    device = store.get_device(tenant_id=tenant_id, device_id=parts[3])
                    if device is None:
                        self._send_error(HTTPStatus.NOT_FOUND, "device not found")
                    else:
                        self._send_json(_enrich_device(device))
                    return
            if parsed.path == "/api/shield/opa/policies":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json(opa_policy_status())
                return
            if len(parts) == 5 and parts[:3] == ["api", "shield", "policies"]:
                if not self._require_device_token(tenant_id=parts[3], device_id=parts[4]):
                    return
                policy = store.get_policy_doc(tenant_id=parts[3], device_id=parts[4])
                if policy is None:
                    self._send_error(HTTPStatus.NOT_FOUND, "policy not found")
                else:
                    self._send_json(policy)
                return
            if parsed.path == "/api/shield/dashboard-summary":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json(store.dashboard_summary(tenant_id=tenant_id))
                return
            if parsed.path == "/api/shield/exporter-status":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"exporter_status": store.list_exporter_status(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/decision-trace":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json(_read_decision_trace(tenant_id))
                return
            if parsed.path == "/api/shield/exporter-remediation/next":
                tenant_id = query.get("tenant_id", [""])[0]
                device_id = query.get("device_id", [""])[0]
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                self._send_json({"request": remediation.claim_next(store, tenant_id=tenant_id, device_id=device_id)})
                return
            if parsed.path == "/api/shield/exporter-remediation":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"requests": store.list_exporter_remediation_requests(tenant_id=tenant_id, device_id=query.get("device_id", [None])[0]), "attempts": remediation.list_attempts(store, tenant_id=tenant_id, device_id=query.get("device_id", [None])[0])})
                return
            if parsed.path == "/api/shield/remediation/plans":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                status_filter = query.get("status", [None])[0]
                limit_str = query.get("limit", ["100"])[0]
                try:
                    limit_val = int(limit_str)
                except ValueError:
                    limit_val = 100
                plans = store.remediation.list_plans(tenant_id=tenant_id, status=status_filter, limit=limit_val)
                self._send_json({"status": "ok", "tenant_id": tenant_id, "plans": plans})
                return
            if parsed.path.startswith("/api/shield/remediation/plans/"):
                sub_path = parsed.path[len("/api/shield/remediation/plans/") :]
                plan_id = sub_path.split("/")[0]
                if plan_id:
                    tenant_id = self._tenant_from_query_or_error(query)
                    if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                        return
                    plan_record = store.remediation.get(plan_id, tenant_id=tenant_id)
                    if plan_record is None:
                        self._send_error(HTTPStatus.NOT_FOUND, f"plan not found: {plan_id}")
                        return
                    self._send_json({"status": "ok", "plan": plan_record})
                    return
            if parsed.path == "/api/shield/integrations":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"integrations": store.list_integrations(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/settings":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json(store.get_tenant_settings_record(tenant_id=tenant_id))
                return
            if parsed.path == "/api/shield/network/config":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json(store.get_network_config_record(tenant_id=tenant_id))
                return
            if parsed.path == "/api/shield/network/config/change-requests":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"requests": store.list_network_config_change_requests(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/settings/audit":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"audit": store.list_tenant_settings_audit(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/settings/change-requests":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"requests": store.list_settings_change_requests(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/usage":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                period = query.get("period", [time.strftime("%Y-%m", time.gmtime())])[0]
                try:
                    self._send_json(store.usage.summary(tenant_id=tenant_id, period=period))
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            if parsed.path == "/api/shield/device-settings":
                tenant_id = query.get("tenant_id", [""])[0]
                device_id = query.get("device_id", [""])[0]
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                record = store.get_tenant_settings_record(tenant_id=tenant_id)
                self._send_json({**record, "device_id": device_id})
                return
            if parsed.path == "/api/shield/entitlement":
                handle_entitlement_request(self, store, query)
                return
            if parsed.path == "/api/shield/billing":
                handle_billing_get(self, store.billing, query)
                return
            if parsed.path == "/api/shield/billing/usage":
                handle_billing_usage_get(self, store.billing, store.usage, query, free_tier=store.free_tier)
                return
            if parsed.path == "/api/shield/detection-quality":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                self._send_json({"detection_quality": store.list_detection_quality(tenant_id=tenant_id)})
                return
            if parsed.path == "/api/shield/test-events":
                tenant_id = query.get("tenant_id", ["dashboard"])[0]
                if not self._require_admin(tenant_id=tenant_id):
                    return
                agent_id = query.get("agent_id", [None])[0]
                self._send_json({"test_events": store.list_test_events(tenant_id=tenant_id, agent_id=agent_id)})
                return
            if parsed.path == "/api/shield/commissioning-metrics":
                # Read-only evidence for the commissioning ladder; admin-gated like the
                # outcome and decision lists it is derived from.
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                device_id = query.get("device_id", [None])[0]
                self._send_json(store.commissioning_metrics(tenant_id=tenant_id, device_id=device_id))
                return
            if parsed.path == "/api/shield/enforcement-outcomes":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None:
                    return
                if not self._require_admin(tenant_id=tenant_id):
                    return
                device_id = query.get("device_id", [None])[0]
                self._send_json({"enforcement_outcomes": store.list_enforcement_outcomes(tenant_id=tenant_id, device_id=device_id)})
                return
            if parsed.path.startswith("/api/shield/devices/") and parsed.path.endswith("/agent-bindings"):
                device_id = parsed.path[len("/api/shield/devices/"):-len("/agent-bindings")].strip("/")
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                if not device_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "device_id is required")
                    return
                self._send_json({"device_id": device_id, "bindings": store.list_device_agent_bindings(tenant_id=tenant_id, device_id=device_id)})
                return
            if parsed.path == "/api/shield/agents":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                # Production roster = enrolled (non-synthetic) devices plus
                # agents the Oracle actually returns. The hard-coded catalog
                # is demo-only and labeled; an empty roster stays empty.
                devices = _enrich_devices([d for d in store.list_devices(tenant_id=tenant_id) if not d.get("synthetic")])
                grouped: dict[str, dict[str, Any]] = {}
                for device in devices:
                    agent_id = device.get("agent_id") or device.get("did")
                    group_key = str(agent_id) if agent_id else f"device:{device.get('device_id')}"
                    item = grouped.setdefault(group_key, {
                        "agent_id": agent_id,
                        "devices": [],
                        "registration_status": device.get("registration_status") or "unregistered",
                        "verification_tier": None,
                        "memory_scope": device.get("memory_scope"),
                        "source": "enrolled_device",
                        "synthetic": False,
                    })
                    item["devices"].append(device)
                    if device.get("registration_status") == "registered":
                        item["registration_status"] = "registered"
                    item["available_agents"] = store.discover_agent_ids(tenant_id=tenant_id, device_id=str(device.get("device_id")))

                if not grouped:
                    oracle_agents: list[Any] = []
                    oracle_base = (
                        os.environ.get("XIBALBA_ORACLE_URL")
                        or os.environ.get("INTEGRITY_ORACLE_URL")
                        or os.environ.get("ORACLE_URL")
                        or "https://integrity-oracle-arx5e7ap3q-uc.a.run.app"
                    ).rstrip("/")
                    try:
                        req = urllib.request.Request(f"{oracle_base}/v1/agents", headers={"Accept": "application/json"})
                        with secure_urlopen(req, timeout=1.5, purpose='backend outbound') as resp:
                            if resp.status == 200:
                                payload = json.loads(resp.read().decode("utf-8"))
                                oracle_agents = payload if isinstance(payload, list) else payload.get("agents", []) if isinstance(payload, dict) else []
                    except Exception:
                        oracle_agents = []

                    for oa in oracle_agents:
                        if not isinstance(oa, dict):
                            continue
                        aid = str(oa.get("id") or oa.get("did") or "")
                        if not aid:
                            continue
                        h_val = oa.get("handle")
                        grouped[aid] = {
                            "agent_id": aid,
                            "handle": h_val,
                            "name": oa.get("name") or (f"@{h_val}" if h_val else aid[:16]),
                            "devices": [],
                            "registration_status": oa.get("registration_status") or "registered",
                            "verification_tier": oa.get("verification_tier"),
                            "memory_scope": oa.get("memory_scope"),
                            "available_agents": [aid],
                            "source": "oracle",
                            "synthetic": False,
                        }

                    if demo_mode_enabled():
                        known_handles = {
                            "shield.local": "did:integrity:2ea17967f7a65589d570ca7e800844701fb36e6aa7374243e8766de8651f6bc4",
                            "shield.cloud": "did:integrity:228c2bfa6b1fde21e026115b38f249a492b668125b2efe816d15340e62dc7afa",
                            "xibalba.integrity": "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861",
                            "agy": "did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a",
                            "claude": "did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75",
                            "codex": "did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5",
                            "nurse-rachel": "did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346",
                        }
                        for h, did in known_handles.items():
                            if did not in grouped:
                                grouped[did] = {
                                    "agent_id": did,
                                    "handle": h,
                                    "name": f"@{h}",
                                    "devices": [],
                                    "registration_status": "unverified",
                                    "verification_tier": None,
                                    "memory_scope": None,
                                    "available_agents": [did],
                                    "source": "demo",
                                    "synthetic": True,
                                }

                self._send_json({"agents": list(grouped.values())})
                return

            if parsed.path.startswith("/api/shield/response-ledger/"):
                intent_hash = parsed.path.removeprefix("/api/shield/response-ledger/")
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                try:
                    chain = store.response.chain(tenant_id=tenant_id, intent_hash=intent_hash)
                except KeyError:
                    self._send_error(HTTPStatus.NOT_FOUND, "response intent not found")
                    return
                self._send_json(chain)
                return

            if parsed.path in ("/api/shield/response-intents", "/api/shield/response-ledger"):
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                raw_statuses = query.get("status") or query.get("statuses") or []
                statuses: list[str] | None = None
                if raw_statuses:
                    statuses = [s.strip() for item in raw_statuses for s in item.split(",") if s.strip()]
                try:
                    limit = int(query.get("limit", [50])[0])
                    offset = int(query.get("offset", [0])[0])
                except (ValueError, IndexError):
                    limit, offset = 50, 0
                intents = store.response.list_intents(
                    tenant_id=tenant_id, statuses=statuses, limit=limit, offset=offset
                )
                verify = store.response.verify_chain(tenant_id=tenant_id)
                self._send_json({"intents": intents, "verify": verify})
                return

            if parsed.path == "/api/shield/edr/connectors":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                integrations = store.list_integrations(tenant_id=tenant_id)
                edr_connectors = []
                for it in integrations:
                    if it["kind"] in ("crowdstrike", "edr", "simulated", "sentinelone", "defender"):
                        cfg = dict(it["config"])
                        if "client_secret" in cfg:
                            cfg["client_secret"] = "***"
                        entry = {**it, "config": cfg}
                        if it["kind"] == "simulated":
                            entry.update({"source": "simulated", "synthetic": True, "status": "simulated"})
                        edr_connectors.append(entry)
                # The simulated connector is never auto-added as a ready/
                # connected integration in production; demo mode only,
                # labeled and disconnected.
                if demo_mode_enabled() and not any(c["kind"] == "simulated" for c in edr_connectors):
                    edr_connectors.append({
                        "integration_id": "edr-simulated",
                        "kind": "simulated",
                        "config": {"status": "simulated", "enabled": False},
                        "created_at": "system",
                        "status": "simulated",
                        "source": "simulated",
                        "synthetic": True,
                    })
                self._send_json({"connectors": edr_connectors})
                return

            if parsed.path == "/api/shield/agent0/search":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                q = str((query.get("q") or [""])[0])
                chain_id_raw = (query.get("chain_id") or [None])[0]
                chain_id = int(chain_id_raw) if chain_id_raw and str(chain_id_raw).isdigit() else None
                capability = str((query.get("capability") or [""])[0])
                confined_only = str((query.get("confined_only") or [""])[0]).lower() in ("1", "true", "yes")
                agents = _search_agent0_testnet(
                    query=q,
                    chain_id=chain_id,
                    capability=capability,
                    confined_only=confined_only,
                )
                demo = demo_mode_enabled()
                self._send_json({
                    "agents": agents, "count": len(agents),
                    "source": "demo" if demo else "unavailable",
                    "synthetic": demo,
                })
                return

            if parsed.path == "/api/shield/agent0/passport":
                tenant_id = self._tenant_from_query_or_error(query)
                if tenant_id is None or not self._require_admin(tenant_id=tenant_id):
                    return
                token_id_raw = (query.get("token_id") or [None])[0]
                chain_id_raw = (query.get("chain_id") or ["84532"])[0]
                token_id = int(token_id_raw) if token_id_raw and str(token_id_raw).isdigit() else None
                chain_id = int(chain_id_raw) if str(chain_id_raw).isdigit() else 84532
                passport = _get_agent0_passport(
                    token_id=token_id, chain_id=chain_id,
                    agent_did=str((query.get("agent_did") or [""])[0]),
                    agent_id=str((query.get("agent_id") or [""])[0]),
                )
                if passport is None:
                    self._send_json(
                        {"error": "agent0 passport not found", "passport": None,
                         "source": "demo" if demo_mode_enabled() else "unavailable",
                         "synthetic": demo_mode_enabled()},
                        status=HTTPStatus.NOT_FOUND,
                    )
                    return
                self._send_json({"passport": passport, "source": "demo", "synthetic": True})
                return

            # Last, so every API route above wins: static files from the built console.
            if self._serve_ui(parsed.path):
                return
            self._send_error(HTTPStatus.NOT_FOUND, "not found")

        def do_PUT(self) -> None:
            self.do_POST()

        def do_DELETE(self) -> None:  # noqa: N802 -- no DELETE routes; default-deny
            parsed = urlparse(self.path)
            if self._enforce_route_gate("DELETE", parsed.path):
                self._send_error(HTTPStatus.NOT_FOUND, "not found")

        def do_PATCH(self) -> None:  # noqa: N802 -- no PATCH routes; default-deny
            parsed = urlparse(self.path)
            if self._enforce_route_gate("PATCH", parsed.path):
                self._send_error(HTTPStatus.NOT_FOUND, "not found")

        def do_POST(self) -> None:
            parsed = urlparse(self.path)
            if not self._enforce_route_gate("POST", parsed.path):
                return
            parts = [part for part in parsed.path.split("/") if part]
            if parsed.path == WEBHOOK_ROUTE:
                # Stripe signs the exact bytes: read them raw, before any JSON parsing. No admin auth;
                # the signature is the authentication.
                handle_stripe_webhook(self, store.billing)
                return
            try:
                body = self._read_json()
            except ValueError as exc:
                self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return

            if parsed.path in BILLING_POST_ROUTES:
                handle_billing_post(self, store.billing, parsed.path, body,
                                    public_base_url or self._request_base_url())
                return

            if parsed.path == "/api/shield/usage":
                # Design §3: the device's checkpoint-bound usage report. Authenticated with the ids
                # in the body, and the ledger then requires the body to speak for that device only.
                tenant_id, device_id = str(body.get("tenant_id") or ""), str(body.get("device_id") or "")
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    status, payload = store.usage.record(body, tenant_id=tenant_id, device_id=device_id)
                except UsageRejected as exc:
                    self._send_error(exc.status, str(exc))
                    return
                self._send_json(payload, status=status)
                # After the answer: the free-tier email (§4.3) never delays or fails a usage upload.
                store.free_tier.notify_if_over(tenant_id)
                return

            if parsed.path == "/api/shield/nurse-rachel/evaluate":
                if not self._require_operator(tenant_id=str(body.get("tenant_id") or "") or None):
                    return
                from ..nurse_rachel.policy_pack import (
                    NurseRachelPolicyEvaluator,
                    compute_clinical_ais_and_reward,
                )

                evaluator = NurseRachelPolicyEvaluator()
                decision = evaluator.evaluate(body)
                reward_step = compute_clinical_ais_and_reward(
                    r_task=float(body.get("r_task", 1.0)),
                    entropy_variance=float(body.get("entropy_variance", 0.05)),
                    grounding_ratio=float(body.get("grounding_ratio", 1.0)),
                    graph_contribution=float(body.get("graph_contribution", 500.0)),
                    penalty_severity=0.0 if decision.allowed else float(body.get("penalty_severity", 1.0)),
                    zk_coverage_ratio=float(body.get("zk_coverage_ratio", 0.5)),
                    prev_ais_1000=float(body.get("prev_ais_1000", 1000.0)),
                    policy_denied=not decision.allowed,
                )
                self._send_json(
                    {
                        "decision": {
                            "effect": decision.effect,
                            "allowed": decision.allowed,
                            "reason_code": decision.reason_code,
                            "control_id": decision.control_id,
                            "pack_hash": decision.pack_hash,
                            "severity": decision.severity,
                            "obligations": list(decision.obligations),
                        },
                        "ais_reward": {
                            "formula_version": "ais/v1-geometric-1",
                            "s_entropy": round(reward_step.s_entropy, 6),
                            "s_grounding": round(reward_step.s_grounding, 6),
                            "s_contribution": round(reward_step.s_contribution, 6),
                            "s_compliance": round(reward_step.s_compliance, 6),
                            "ais_score_1000": round(reward_step.ais_score_1000, 6),
                            "ais_normalized": round(reward_step.ais_normalized, 6),
                            "r_task": round(reward_step.r_task, 6),
                            "ais_reward_term": round(reward_step.ais_reward_term, 6),
                            "potential_shaping": round(reward_step.potential_shaping, 6),
                            "violation_penalty": round(reward_step.violation_penalty, 6),
                            "r_total": round(reward_step.r_total, 6),
                            "gated_by_compliance": reward_step.gated_by_compliance,
                        },
                    }
                )
                return

            if parsed.path == "/api/sentry/ingress/taint":
                tenant_id = str(body.get("tenant_id") or "default")
                if not self._require_operator(tenant_id=tenant_id):
                    return
                agent_did = str(body.get("agent_did") or "did:integrity:anonymous")
                raw_content = str(body.get("content") or "")
                source = str(body.get("source") or "ingress")
                source_type = str(body.get("source_type") or "prompt")
                level_str = str(body.get("taint_level") or "UNTRUSTED_INGEST")
                scrub_secrets = bool(body.get("scrub_secrets", True))
                inject_canary = bool(body.get("inject_canary", False))

                processed_content = raw_content
                scrub_records = []
                if scrub_secrets:
                    processed_content, scrub_records = scrub_secrets_and_pii(processed_content)
                    if scrub_records:
                        store.sentry.record_ocsf_event(
                            OCSFEventBuilder.build_event(
                                activity_id=OCSFActivityId.INPUT_INGEST,
                                severity_id=OCSFSeverityId.LOW,
                                tenant_id=tenant_id,
                                agent_did=agent_did,
                                tool_name="scrubber",
                                taint_level=level_str,
                                message=f"Redacted {len(scrub_records)} secrets/PII patterns",
                                details={"redactions": [r.kind for r in scrub_records]},
                            ),
                            event_type="scrub_secrets",
                        )

                canary_trap = None
                canary_id = None
                if inject_canary:
                    canary_trap, invisible_token = sentry_canary_mgr.generate_canary(tenant_id, agent_did)
                    store.sentry.record_canary(canary_trap)
                    processed_content = sentry_canary_mgr.inject_canary(processed_content, invisible_token)
                    canary_id = canary_trap.canary_id

                t_level = TaintLevel.from_str(level_str)
                canaries_seq = [canary_id] if canary_id else []
                record = sentry_taint_tracker.track_ingest(
                    processed_content,
                    source=source,
                    source_type=source_type,
                    level=t_level,
                    canary_ids=canaries_seq,
                )

                store.sentry.record_ocsf_event(
                    OCSFEventBuilder.build_event(
                        activity_id=OCSFActivityId.INPUT_INGEST,
                        severity_id=OCSFSeverityId.INFORMATIONAL,
                        tenant_id=tenant_id,
                        agent_did=agent_did,
                        taint_level=t_level.name,
                        message=f"Ingress data tracked at {t_level.name}",
                        details={"record_id": record.record_id, "canary_id": canary_id},
                    ),
                    event_type="ingress_taint",
                )

                self._send_json(
                    {
                        "ok": True,
                        "record_id": record.record_id,
                        "content": processed_content,
                        "taint_level": record.taint_level.name,
                        "scrubbed_count": len(scrub_records),
                        "canary_id": canary_id,
                    }
                )
                return

            if parsed.path == "/api/sentry/canary/check":
                tenant_id = str(body.get("tenant_id") or "default")
                if not self._require_operator(tenant_id=tenant_id):
                    return
                agent_did = str(body.get("agent_did") or "did:integrity:anonymous")
                text = str(body.get("text") or "")

                alerts = sentry_canary_mgr.detect_canaries(text)
                for alert in alerts:
                    store.sentry.trip_canary(alert.canary_id, alert.snippet)
                    store.sentry.record_ocsf_event(
                        OCSFEventBuilder.build_event(
                            activity_id=OCSFActivityId.CANARY_TRIP,
                            severity_id=OCSFSeverityId.CRITICAL,
                            tenant_id=alert.tenant_id or tenant_id,
                            agent_did=alert.agent_id or agent_did,
                            message=f"Canary trap {alert.canary_id} tripped! Exfiltration detected.",
                            details={"canary_id": alert.canary_id, "snippet": alert.snippet},
                        ),
                        event_type="canary_trip",
                    )

                self._send_json(
                    {
                        "ok": True,
                        "tripped": len(alerts) > 0,
                        "alerts": [
                            {
                                "canary_id": a.canary_id,
                                "tenant_id": a.tenant_id,
                                "agent_id": a.agent_id,
                                "detection_time": a.detection_time,
                                "severity": a.severity,
                            }
                            for a in alerts
                        ],
                    }
                )
                return

            if parsed.path == "/api/sentry/authorize-action":
                tenant_id = str(body.get("tenant_id") or "default")
                if not self._require_operator(tenant_id=tenant_id):
                    return
                agent_did = str(body.get("agent_did") or "did:integrity:anonymous")
                tool_name = str(body.get("tool_name") or "")
                params = body.get("params", {})
                causal_memory_hashes = list(body.get("causal_memory_hashes") or [])
                taint_level = body.get("taint_level", "TRUSTED_AXIOM")
                decontamination_proof = body.get("decontamination_proof")
                ttl_seconds = body.get("ttl_seconds")
                human_approval = body.get("human_approval")
                require_human_approval = body.get("require_human_approval")

                try:
                    ticket = sentry_poj_engine.authorize_action(
                        tenant_id=tenant_id,
                        agent_did=agent_did,
                        tool_name=tool_name,
                        params=params,
                        causal_memory_hashes=causal_memory_hashes,
                        taint_level=taint_level,
                        decontamination_proof=decontamination_proof,
                        human_approval=human_approval,
                        require_human_approval=require_human_approval,
                        ttl_seconds=int(ttl_seconds) if ttl_seconds is not None else None,
                    )
                except PoJAuthorizationError as exc:
                    store.sentry.record_ocsf_event(
                        OCSFEventBuilder.build_event(
                            activity_id=OCSFActivityId.POLICY_VIOLATION,
                            severity_id=OCSFSeverityId.HIGH,
                            tenant_id=tenant_id,
                            agent_did=agent_did,
                            tool_name=tool_name,
                            taint_level=str(taint_level),
                            message=f"Action authorization rejected: {exc.code}",
                            details=exc.details,
                        ),
                        event_type="poj_denied",
                    )
                    self._send_error(HTTPStatus.FORBIDDEN, str(exc))
                    return

                store.sentry.record_ticket(ticket)
                store.sentry.record_ocsf_event(
                    OCSFEventBuilder.build_event(
                        activity_id=OCSFActivityId.TOOL_GATED,
                        severity_id=OCSFSeverityId.INFORMATIONAL,
                        tenant_id=tenant_id,
                        agent_did=agent_did,
                        tool_name=tool_name,
                        taint_level=str(taint_level),
                        message=f"Action authorization granted for {tool_name}",
                        details={"ticket_id": ticket.ticket_id, "risk_level": ticket.risk_level},
                    ),
                    event_type="poj_granted",
                )

                self._send_json({"ok": True, "ticket": ticket.to_dict()})
                return

            if parsed.path == "/api/sentry/verify-ticket":
                if not self._require_operator(tenant_id=str(body.get("tenant_id") or "") or None):
                    return
                ticket_id = str(body.get("ticket_id") or "")
                tool_name = str(body.get("tool_name") or "")
                params = body.get("params", {})

                ticket_data = store.sentry.get_ticket(ticket_id)
                if not ticket_data:
                    self._send_error(HTTPStatus.NOT_FOUND, "ticket not found")
                    return
                if ticket_data.get("consumed"):
                    self._send_error(HTTPStatus.CONFLICT, "ticket already consumed (replay prevented)")
                    return

                if not sentry_poj_engine.verify_ticket(ticket_data, expected_tool=tool_name, expected_params=params):
                    self._send_error(HTTPStatus.FORBIDDEN, "ticket verification failed (signature, tool, params, or expired)")
                    return

                consumed = store.sentry.consume_ticket(ticket_id)
                if not consumed:
                    self._send_error(HTTPStatus.CONFLICT, "failed to consume ticket")
                    return

                self._send_json({"ok": True, "ticket_id": ticket_id, "verified": True, "consumed": True})
                return

            if parsed.path == "/api/sentry/hitl/approve":
                # Minting a human approval is an operator action; the
                # approver identity in the body is not authentication.
                if not self._require_operator(tenant_id=str(body.get("tenant_id") or "") or None):
                    return
                approver_id = str(body.get("approver_id") or "").strip()
                tool_name = str(body.get("tool_name") or "").strip()
                params = body.get("params", {})
                ttl_seconds = int(body.get("ttl_seconds") or 300)
                reason = str(body.get("reason") or "Approved by operator").strip()

                if not approver_id or not tool_name:
                    self._send_error(HTTPStatus.BAD_REQUEST, "approver_id and tool_name required")
                    return

                approval = sentry_poj_engine.mint_human_approval(
                    approver_id=approver_id,
                    tool_name=tool_name,
                    params=params,
                    ttl_seconds=ttl_seconds,
                    reason=reason,
                )
                self._send_json({"ok": True, "approval": approval})
                return

            if parsed.path == "/api/v1/policy/push":
                if jwt is None:
                    self._send_error(HTTPStatus.SERVICE_UNAVAILABLE, "JWT verification is unavailable")
                    return
                token = str(body.get("token") or "").strip()
                key_source = str(os.environ.get("XIBALBA_ORACLE_POLICY_PUBLIC_KEY") or "").strip()
                if key_source.startswith("file:"):
                    try:
                        key_source = Path(key_source[5:]).read_text(encoding="utf-8")
                    except OSError:
                        key_source = ""
                if not token or not key_source:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "signed policy token is not configured")
                    return
                try:
                    claims = jwt.decode(token, key_source, algorithms=["EdDSA"], audience="shield", options={"require": ["exp", "iat", "jti", "aud", "sub"]})
                except Exception:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "invalid or expired policy token")
                    return
                tenant_id = str(claims.get("tenant_id") or "").strip()
                device_id = str(claims.get("device_id") or "").strip()
                agent_id = str(claims.get("sub") or "").strip()
                policy_doc = claims.get("policy")
                if not tenant_id or not device_id or not agent_id or not isinstance(policy_doc, dict):
                    self._send_error(HTTPStatus.UNPROCESSABLE_ENTITY, "policy token is missing binding scope or policy")
                    return
                expected_hash = "sha256:" + hashlib.sha256(json.dumps(policy_doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")).hexdigest()
                if str(claims.get("policy_hash") or "") != expected_hash:
                    self._send_error(HTTPStatus.UNPROCESSABLE_ENTITY, "policy hash does not match signed policy")
                    return
                claim_version = str(claims.get("policy_version") or "").strip()
                if claim_version:
                    policy_doc = dict(policy_doc)
                    policy_doc.setdefault("policy_version", claim_version)
                device = store.get_device(tenant_id=tenant_id, device_id=device_id)
                bound_agent = str((device or {}).get("integrity_agent_id") or "").strip()
                if device is None or bound_agent != agent_id:
                    self._send_error(HTTPStatus.FORBIDDEN, "policy token does not match an active device-agent binding")
                    return
                if not store.consume_policy_push_jti(jti=str(claims["jti"]), tenant_id=tenant_id, device_id=device_id, expires_at=str(claims["exp"])):
                    self._send_error(HTTPStatus.CONFLICT, "policy token replayed")
                    return
                try:
                    bundle = store.put_policy(tenant_id=tenant_id, device_id=device_id, policy_doc=policy_doc)
                except ConfigError as exc:
                    self._send_error(HTTPStatus.UNPROCESSABLE_ENTITY, str(exc))
                    return
                self._send_json({"ok": True, "device_id": device_id, "agent_id": agent_id, "policy_version": bundle.version, "policy_hash": bundle.hash, "jti": claims["jti"]})
                return

            if parsed.path == "/api/shield/auth/logout":
                # Not gated on a live session: a browser holding an expired or revoked cookie must
                # still be able to sign out and have the cookie cleared. Matches Cortex's logout.
                token = self._current_admin_token()
                revoked_session = store.revoke_account_session(token) if token else None
                tenant_id = revoked_session["tenant_id"] if revoked_session else str(body.get("tenant_id") or "")
                revoked = revoked_session is not None
                if not revoked and token and tenant_id and store.authenticate_tenant_admin(tenant_id=tenant_id, token=token):
                    revoked = store.revoke_tenant_admin_token(tenant_id=tenant_id, token=token)
                store.record_auth_event(event_type="logout", email=revoked_session["email"] if revoked_session else None, tenant_id=tenant_id or None, detail="revoked" if revoked else "already revoked")
                self._send_json({"ok": revoked}, extra_headers=(("Set-Cookie", _session_cookie("", max_age=0)),))
                return

            if parsed.path == "/api/shield/auth/sessions/revoke":
                session = store.session_for_token(self._current_admin_token())
                if session is None:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "authentication required: session cookie or admin token")
                    return
                session_id = str(body.get("session_id") or "")
                revoked = store.revoke_account_session_by_id(account_id=session["account_id"], session_id=session_id)
                store.record_auth_event(event_type="session_revoked", email=session["email"], tenant_id=session["tenant_id"], detail=session_id)
                if not revoked:
                    self._send_error(HTTPStatus.NOT_FOUND, "session not found")
                    return
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/shield/auth/password":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                email = str(body.get("email") or "").strip().lower()
                try:
                    changed = store.change_account_password(
                        tenant_id=tenant_id,
                        email=email,
                        current_password=str(body.get("current_password") or ""),
                        new_password=str(body.get("new_password") or ""),
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                if not changed:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "current password is incorrect")
                    return
                self._send_json({"ok": True})
                return

            if parsed.path == "/api/shield/auth/switch-tenant":
                current_tenant = str(body.get("current_tenant_id") or "")
                target_tenant = str(body.get("target_tenant_id") or "")
                if not self._require_admin(tenant_id=current_tenant):
                    return
                result = store.switch_account_tenant(current_tenant_id=current_tenant, email=str(body.get("email") or ""), target_tenant_id=target_tenant)
                if result is None:
                    self._send_error(HTTPStatus.FORBIDDEN, "account is not a member of the target tenant")
                    return
                account, token = result
                account["id"] = account.pop("account_id")
                self._send_json(
                    {"account": account, "tenant_id": target_tenant, "tenants": store.list_account_tenants(account_id=account["id"]), "session_expires_at": store.session_for_token(token)["expires_at"]},
                    extra_headers=(("Set-Cookie", _session_cookie(token, max_age=_SESSION_TTL_SECONDS)),),
                )
                return

            if parsed.path == "/api/shield/auth/admin/approve":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                approved = store.approve_account(tenant_id=tenant_id, email=str(body.get("email") or ""), verified=bool(body.get("verified", True)))
                self._send_json({"ok": approved}, status=HTTPStatus.OK if approved else HTTPStatus.NOT_FOUND)
                return

            if parsed.path == "/api/shield/auth/password-reset/request":
                email = str(body.get("email") or "")
                if not auth_allowed(f"password-reset:{email.strip().lower()}:{self.client_address[0]}"):
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "too many password reset attempts; try again later")
                    return
                try:
                    store.request_password_reset(email=email)
                except RuntimeError:
                    self._send_error(HTTPStatus.SERVICE_UNAVAILABLE, "password reset delivery is unavailable")
                    return
                self._send_json({"ok": True, "delivery": "email"})
                return

            if parsed.path == "/api/shield/auth/password-reset/confirm":
                try:
                    changed = store.reset_password(reset_token=str(body.get("reset_token") or ""), new_password=str(body.get("new_password") or ""))
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"ok": changed} if changed else {"error": "reset token is invalid or expired"}, status=HTTPStatus.OK if changed else HTTPStatus.BAD_REQUEST)
                return

            if parsed.path == "/api/shield/exporter-remediation/complete":
                tenant_id = str(body.get("tenant_id") or "")
                device_id = str(body.get("device_id") or "")
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    result = remediation.complete(store, tenant_id=tenant_id, device_id=device_id, request_id=int(body.get("request_id")), status=str(body.get("status") or ""), detail=body.get("detail") if isinstance(body.get("detail"), dict) else {})
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                self._send_json({"request": result})
                return

            if parsed.path == "/api/shield/exporter-remediation":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                try:
                    request = store.request_exporter_remediation(tenant_id=tenant_id, device_id=str(body.get("device_id") or ""), action=str(body.get("action") or "retry"), reason=str(body.get("reason") or ""))
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(request, status=HTTPStatus.ACCEPTED)
                return

            if parsed.path == "/api/shield/remediation/plans":
                tenant_id = str(body.get("tenant_id") or "default")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                plan_content = body.get("plan")
                if not isinstance(plan_content, dict):
                    self._send_error(HTTPStatus.BAD_REQUEST, "plan object is required")
                    return
                plan_id = store.remediation.create(plan_content, tenant_id=tenant_id)
                self._send_json({"status": "ok", "plan_id": plan_id, "executed": False}, status=HTTPStatus.CREATED)
                return

            if parsed.path.startswith("/api/shield/remediation/plans/") and parsed.path.endswith("/transition"):
                sub_path = parsed.path[len("/api/shield/remediation/plans/") : -len("/transition")]
                plan_id = sub_path.strip("/")
                tenant_id = str(body.get("tenant_id") or "default")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                new_status = str(body.get("status") or "")
                if new_status not in ("approved", "rejected"):
                    self._send_error(HTTPStatus.BAD_REQUEST, "status must be approved or rejected")
                    return
                reason = str(body.get("reason") or "")

                token = self._current_admin_token()
                session = store.session_for_token(token) if token else None
                if session is not None:
                    actor = session.get("email") or session.get("display_name") or "operator"
                    actor_id = session.get("account_id") or ""
                else:
                    actor = "operator"
                    actor_id = "admin"

                try:
                    store.remediation.transition(
                        plan_id,
                        new_status,
                        actor=actor,
                        actor_id=actor_id,
                        reason=reason,
                        tenant_id=tenant_id,
                    )
                except KeyError:
                    self._send_error(HTTPStatus.NOT_FOUND, f"plan not found: {plan_id}")
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return

                updated = store.remediation.get(plan_id, tenant_id=tenant_id)
                self._send_json({"status": "ok", "plan": updated})
                return

            if parsed.path == "/api/shield/auth/oidc/login":
                if not active_oidc_client:
                    redirect_uri = str(body.get("redirect_uri") or "") or f"{public_base_url or self._request_base_url().rstrip('/')}/"
                    url = active_supabase_verifier.get_authorization_url("google", redirect_uri)
                    self._send_json({"redirect_url": url, "state": "supabase"})
                    return
                tenant_id = str(body.get("tenant_id") or "")
                redirect_uri = str(body.get("redirect_uri") or "") or self._oidc_redirect_uri()
                code_verifier, code_challenge = generate_pkce()
                state = sign_oauth_state(
                    state_signing_secret,
                    provider="google",
                    code_verifier=code_verifier,
                    redirect_uri=redirect_uri,
                    tenant_id=tenant_id,
                )
                url = active_oidc_client.get_authorization_url(
                    state=state,
                    code_challenge=code_challenge,
                    redirect_uri=redirect_uri,
                )
                self._send_json({"redirect_url": url, "state": state})
                return

            if parsed.path == "/api/shield/auth/oidc/callback":
                if not active_oidc_client:
                    self._send_error(HTTPStatus.NOT_IMPLEMENTED, "OIDC / Google OAuth is not configured on this server")
                    return
                code = str(body.get("code") or "")
                state = str(body.get("state") or "")
                if not code or not state:
                    self._send_error(HTTPStatus.BAD_REQUEST, "code and state are required")
                    return
                try:
                    state_payload = verify_oauth_state(state_signing_secret, state, expected_provider="google")
                except OAuthError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"Invalid OAuth state: {exc}")
                    return

                code_verifier = state_payload.get("v")
                tenant_id = state_payload.get("ten")
                redirect_uri = state_payload.get("r") or self._oidc_redirect_uri()

                try:
                    tokens = active_oidc_client.exchange_code(
                        code=code,
                        code_verifier=code_verifier,
                        redirect_uri=redirect_uri,
                    )
                    user_info = active_oidc_client.get_user_info(tokens)
                    account, token = store.authenticate_or_create_oauth_account(
                        email=user_info.email,
                        provider=user_info.provider,
                        provider_user_id=user_info.provider_user_id,
                        display_name=user_info.display_name,
                        tenant_id=tenant_id or None,
                    )
                except (OAuthError, ValueError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"OAuth authentication failed: {exc}")
                    return

                cookie = _session_cookie(token, max_age=_SESSION_TTL_SECONDS)
                self._send_json(
                    {"ok": True, "account": account, "tenant_id": account["tenant_id"], "tenants": store.list_account_tenants(account_id=account["id"]), "session_expires_at": store.session_for_token(token)["expires_at"]},
                    extra_headers=(("Set-Cookie", cookie),),
                )
                return

            if parsed.path in ("/api/shield/auth/auth0/session", "/api/shield/auth/supabase/session"):
                presented_token = str(body.get("id_token") or body.get("access_token") or "").strip()
                if not presented_token:
                    self._send_error(HTTPStatus.BAD_REQUEST, "access_token or id_token is required")
                    return
                claims = None
                # First try Auth0 JWKS verification
                try:
                    claims = active_auth0_verifier.verify_token(presented_token)
                except Exception:
                    # Fall back to Supabase verifier
                    try:
                        claims = active_supabase_verifier.verify_token(presented_token)
                    except Exception as exc:
                        self._send_error(HTTPStatus.UNAUTHORIZED, f"Invalid authentication token: {exc}")
                        return

                email = str(claims.get("email") or "").strip().lower()
                sub = str(claims.get("sub") or "").strip()
                if not email and sub:
                    email = f"{sub.replace('|', '.')}@auth0.local"
                if not email or not sub:
                    self._send_error(HTTPStatus.BAD_REQUEST, "Authentication token missing email or subject")
                    return

                user_meta = claims.get("user_metadata") or {}
                app_meta = claims.get("app_metadata") or {}
                display_name = str(
                    claims.get("name")
                    or claims.get("nickname")
                    or user_meta.get("full_name")
                    or user_meta.get("name")
                    or user_meta.get("user_name")
                    or email.split("@")[0]
                ).strip()
                provider = str(claims.get("provider") or app_meta.get("provider") or ("google" if "google" in sub.lower() else "auth0")).strip()
                tenant_id = str(body.get("tenant_id") or "") or None

                try:
                    account, token = store.authenticate_or_create_oauth_account(
                        email=email,
                        provider=provider,
                        provider_user_id=sub,
                        display_name=display_name,
                        tenant_id=tenant_id,
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"OAuth authentication failed: {exc}")
                    return

                cookie = _session_cookie(token, max_age=_SESSION_TTL_SECONDS)
                session_info = store.session_for_token(token)
                self._send_json(
                    {
                        "ok": True,
                        "account": account,
                        "tenant_id": account["tenant_id"],
                        "tenants": store.list_account_tenants(account_id=account["id"]),
                        "session_expires_at": session_info["expires_at"] if session_info else None,
                    },
                    extra_headers=(("Set-Cookie", cookie),),
                )
                return

            if parsed.path in ("/api/shield/auth/signup", "/api/shield/auth/login"):
                try:
                    email = str(body.get("email") or "")
                    if not auth_allowed(f"{parsed.path}:{email.strip().lower()}:{self.client_address[0]}"):
                        self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "too many authentication attempts; try again later")
                        return
                    password = str(body.get("password") or "")
                    if parsed.path.endswith("signup"):
                        tenant_id = str(body.get("tenant_id") or "")
                        account = store.create_account(tenant_id=tenant_id, email=email, password=password, display_name=str(body.get("display_name") or ""))
                        store.record_auth_event(event_type="account_created", email=email, tenant_id=tenant_id)
                        token = store.issue_account_session(account_id=account["id"], tenant_id=tenant_id)
                    else:
                        result = store.authenticate_account(email=email, password=password)
                        if result is None:
                            raise ValueError("invalid email or password")
                        account, token = result
                        tenant_id = account["tenant_id"]
                    self._send_json(
                        {"account": account, "tenant_id": tenant_id, "tenants": store.list_account_tenants(account_id=account["id"]), "session_expires_at": store.session_for_token(token)["expires_at"]},
                        status=HTTPStatus.CREATED if parsed.path.endswith("signup") else HTTPStatus.OK,
                        extra_headers=(("Set-Cookie", _session_cookie(token, max_age=_SESSION_TTL_SECONDS)),),
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return

            if parsed.path == "/api/shield/device/pair/request":
                if not auth_allowed(f"pair-request:{self.client_address[0]}"):
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "too many pairing requests; try again later")
                    return
                device_id = str(body.get("device_id") or "").strip()
                agent_did = str(body.get("agent_did") or "").strip()
                if not device_id or not agent_did:
                    self._send_error(HTTPStatus.BAD_REQUEST, "device_id and agent_did are required")
                    return
                try:
                    result = store.create_device_pairing_request(
                        device_id=device_id,
                        device_name=str(body.get("device_name") or device_id),
                        device_type=str(body.get("device_type") or "virtual"),
                        agent_did=agent_did,
                        agent_name=str(body.get("agent_name") or "shield-agent"),
                        agent_public_key=body.get("agent_public_key"),
                        callback_url=body.get("callback_url"),
                        ttl_seconds=body.get("ttl_seconds") or 900,
                        redemption_secret_hash=body.get("redemption_secret_hash"),
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                user_code = result["user_code"]
                base = str(public_base_url or self._request_base_url()).rstrip("/")
                verification_url = f"{base}/#pair?code={user_code}"
                self._send_json(
                    {
                        "ok": True,
                        "device_code": result["device_code"],
                        "user_code": user_code,
                        "code": user_code,
                        "verification_url": verification_url,
                        "verification_uri": verification_url,
                        "expires_in": result["expires_in"],
                        "interval": result["interval"],
                    },
                    status=HTTPStatus.CREATED,
                )
                return

            if parsed.path == "/api/shield/device/pair/redeem":
                # Self-authenticating: device_code + proof of possession of
                # the redemption secret whose hash was sent at initiation.
                # Rate-limited like pair/request; refusal is generic.
                if not auth_allowed(f"pair-redeem:{self.client_address[0]}"):
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, "too many pairing redemption attempts; try again later")
                    return
                try:
                    result = store.redeem_device_pairing(
                        device_code=str(body.get("device_code") or ""),
                        redemption_secret=str(body.get("redemption_secret") or ""),
                        base_url=str(public_base_url or self._request_base_url()),
                    )
                except PairingRedemptionError:
                    self._send_error(HTTPStatus.FORBIDDEN, "pairing redemption refused")
                    return
                except ValueError as exc:  # EnrollmentRefused carries its own status (402)
                    self._send_error(getattr(exc, "status", HTTPStatus.BAD_REQUEST), str(exc))
                    return
                # Seat count changed at enrollment: prorate off-thread.
                store.billing.sync_seats_soon(result["tenant_id"])
                self._send_json(result, status=HTTPStatus.OK)
                return

            if parsed.path.startswith("/api/shield/device/pair/") and parsed.path.endswith("/approve"):
                code = parsed.path[len("/api/shield/device/pair/"):-len("/approve")].strip("/")
                session = store.session_for_token(self._current_admin_token())
                if session is None and not self._require_admin():
                    return
                if session is not None:
                    account_id = session["account_id"]
                    tenant_id = session["tenant_id"]
                else:
                    account_id = "tenant-admin"
                    tenant_id = str(body.get("tenant_id") or "tenant-a")
                try:
                    approval = store.approve_device_pairing_request(
                        code,
                        account_id=account_id,
                        tenant_id=tenant_id,
                        base_url=str(public_base_url or self._request_base_url()),
                    )
                except ValueError as exc:  # EnrollmentRefused carries its own status (402)
                    self._send_error(getattr(exc, "status", HTTPStatus.BAD_REQUEST), str(exc))
                    return
                self._send_json(approval, status=HTTPStatus.OK)
                return

            if parsed.path == "/api/shield/enroll":
                if not self._require_admin(tenant_id=body.get("tenant_id")):
                    return
                try:
                    enrollment = store.enroll_device(
                        tenant_id=str(body["tenant_id"]),
                        device_id=str(body["device_id"]),
                        device_role=str(body.get("device_role", "")),
                        base_url=str(body.get("base_url") or public_base_url or self._request_base_url()),
                        agent_label=str(body.get("agent_label", "xibalba-shield")),
                    )
                except KeyError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"missing field {exc}")
                    return
                except EnrollmentRefused as exc:
                    self._send_error(exc.status, str(exc))
                    return
                except ConfigError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                # Seat count changed: prorate the subscription off-thread; enrollment never waits on Stripe.
                store.billing.sync_seats_soon(enrollment.tenant_id)
                self._send_json(
                    {
                        "tenant_id": enrollment.tenant_id,
                        "device_id": enrollment.device_id,
                        "device_token": enrollment.device_token,
                        "device_config": enrollment.device_config,
                    },
                    status=HTTPStatus.CREATED,
                )
                return

            if parsed.path == "/api/a2a/messages":
                tenant_id = str(body.get("tenant_id") or "").strip()
                device_id = str(body.get("device_id") or "").strip()
                if not tenant_id or not device_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "tenant_id and device_id are required")
                    return
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                envelope = body.get("envelope")
                expected_cloud_did = (
                    did_for_keypair(active_a2a_keypair)
                    if active_a2a_keypair is not None
                    else None
                )
                res = active_a2a_gateway.ingest_edge_message(
                    tenant_id=tenant_id,
                    device_id=device_id,
                    envelope=envelope,
                    expected_cloud_did=expected_cloud_did,
                )
                if not res.accepted:
                    self._send_error(HTTPStatus.UNAUTHORIZED, f"invalid a2a envelope: {res.reason}")
                    return
                self._send_json(
                    {
                        "accepted": True,
                        "message_id": res.message_id,
                        "task_type": res.task_type,
                        "sender_did": res.sender_did,
                    },
                    status=HTTPStatus.ACCEPTED,
                )
                return

            if parsed.path == "/api/a2a/ack":
                tenant_id = str(body.get("tenant_id") or "").strip()
                device_id = str(body.get("device_id") or "").strip()
                if not tenant_id or not device_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "tenant_id and device_id are required")
                    return
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                message_ids = body.get("message_ids")
                if not isinstance(message_ids, list):
                    self._send_error(HTTPStatus.BAD_REQUEST, "message_ids must be a list")
                    return
                acked = active_a2a_gateway.ack_messages(
                    tenant_id=tenant_id,
                    device_id=device_id,
                    message_ids=message_ids,
                )
                self._send_json({"acked": acked})
                return

            if parsed.path == "/api/a2a/dispatch":
                tenant_id = str(body.get("tenant_id") or "").strip()
                if not self._require_admin(tenant_id=tenant_id):
                    return
                if active_a2a_keypair is None:
                    self._send_error(HTTPStatus.SERVICE_UNAVAILABLE, "A2A signing keypair is not configured")
                    return
                device_id = str(body.get("device_id") or "").strip()
                recipient_did = str(body.get("recipient_did") or "").strip()
                task_type = str(body.get("task_type") or "").strip()
                payload = body.get("payload")
                ttl_seconds = int(body.get("ttl_seconds") or 300)
                if not device_id or not recipient_did or not task_type or not isinstance(payload, dict):
                    self._send_error(
                        HTTPStatus.BAD_REQUEST,
                        "device_id, recipient_did, task_type, and payload object are required",
                    )
                    return
                try:
                    envelope = active_a2a_gateway.enqueue_cloud_message(
                        tenant_id=tenant_id,
                        device_id=device_id,
                        recipient_did=recipient_did,
                        task_type=task_type,
                        payload=payload,
                        cloud_keypair=active_a2a_keypair,
                        ttl_seconds=ttl_seconds,
                    )
                except A2ARateLimitError as exc:
                    self._send_error(HTTPStatus.TOO_MANY_REQUESTS, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"queued": True, "envelope": envelope}, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/agent0/talk":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                message = str(body.get("message") or "").strip()
                if not message:
                    self._send_error(HTTPStatus.BAD_REQUEST, "message is required")
                    return
                context_id = body.get("context_id")
                new_conversation = bool(body.get("newConversation"))
                agent_did = str(body.get("agent_did") or "")
                agent_id = str(body.get("agent_id") or "")
                token_id_raw = body.get("token_id")
                try:
                    token_id = int(token_id_raw) if token_id_raw is not None else None
                except (TypeError, ValueError):
                    token_id = None
                chain_id = int(body.get("chain_id") or 84532)
                recipient_did = ""
                incoming_envelope = body.get("a2a_envelope")
                if incoming_envelope is not None:
                    expected_cloud_did = (
                        did_for_keypair(active_a2a_keypair)
                        if active_a2a_keypair is not None
                        else None
                    )
                    ver = verify_a2a_envelope(
                        incoming_envelope,
                        expected_recipient_did=expected_cloud_did,
                        replay_store=active_a2a_replay_store,
                    )
                    if not ver.verified:
                        self._send_error(
                            HTTPStatus.UNAUTHORIZED,
                            f"invalid a2a_envelope: {ver.reason}",
                        )
                        return
                    recipient_did = ver.sender_did or ""
                result = _handle_agent0_talk(
                    message=message,
                    context_id=context_id,
                    new_conversation=new_conversation,
                    agent_did=agent_did,
                    token_id=token_id,
                    chain_id=chain_id,
                    agent_id=agent_id,
                    a2a_keypair=active_a2a_keypair,
                    recipient_did=recipient_did,
                )
                self._send_json(result)
                return

            if parsed.path == "/api/shield/agents/register":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                device_id = str(body.get("device_id") or "")
                agent_id = str(body.get("agent_id") or "").strip()
                expected_agent_id = body.get("expected_agent_id")
                expected_agent_id = str(expected_agent_id).strip() if expected_agent_id is not None else None
                if not device_id or not agent_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "device_id and agent_id are required")
                    return
                registration_status = "pending_signature"
                oracle_url = str(body.get("oracle_url") or os.environ.get("INTEGRITY_ORACLE_URL") or os.environ.get("XIBALBA_ORACLE_URL") or os.environ.get("ORACLE_URL") or "https://integrity-oracle-arx5e7ap3q-uc.a.run.app").rstrip("/")
                try:
                    request = urllib.request.Request(f"{oracle_url}/v1/agent/{agent_id}", headers={"Accept": "application/json"})
                    with secure_urlopen(request, timeout=4, purpose='backend outbound') as response:
                        payload = json.loads(response.read().decode("utf-8"))
                    if payload.get("oracle_registered") is True:
                        registration_status = "registered"
                except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError):
                    payload = {"oracle_registered": None}
                binding_payload = _binding_bytes(tenant_id=tenant_id, device_id=device_id, agent_id=agent_id)
                proof_fields: dict[str, Any] = {
                    "version": "xibalba.shield.device-agent-binding.v1",
                    "payload_sha256": hashlib.sha256(binding_payload).hexdigest(),
                }
                device_token = str(body.get("device_token") or "")
                if device_token:
                    if not store.authenticate_device(tenant_id=tenant_id, device_id=device_id, token=device_token):
                        self._send_error(HTTPStatus.FORBIDDEN, "device attestation token is invalid")
                        return
                    proof_fields["device_hmac"] = hmac.new(device_token.encode("utf-8"), binding_payload, hashlib.sha256).hexdigest()
                supplied_signature = str(body.get("agent_signature") or "")
                supplied_public_key = str(body.get("agent_public_key") or "")
                if supplied_signature and supplied_public_key and verify_signature is not None and fingerprint_for_pubkey is not None:
                    try:
                        public_key = base64.b64decode(supplied_public_key, validate=True)
                        signature = base64.b64decode(supplied_signature, validate=True)
                        if f"did:integrity:{fingerprint_for_pubkey(public_key)}" != agent_id:
                            raise ValueError("agent public key does not identify the requested agent")
                        if not verify_signature(public_key, binding_payload, signature):
                            raise ValueError("agent signature does not verify")
                        proof_fields["agent_signature"] = supplied_signature
                        proof_fields["agent_public_key"] = supplied_public_key
                    except (ValueError, TypeError) as exc:
                        self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                        return
                if not proof_fields.get("device_hmac") and not proof_fields.get("agent_signature"):
                    # Keep old operator flows readable, but label them explicitly as a digest;
                    # only the two-attestation form is cryptographic binding evidence.
                    proof_fields = {"version": "legacy-sha256", "payload_sha256": hashlib.sha256(binding_payload).hexdigest()}
                binding_proof = json.dumps(proof_fields, sort_keys=True, separators=(",", ":"))
                try:
                    device = store.bind_integrity_agent(tenant_id=tenant_id, device_id=device_id, agent_id=agent_id, registration_status=registration_status, expected_agent_id=expected_agent_id, binding_proof=binding_proof)
                except (KeyError, ValueError) as exc:
                    self._send_error(HTTPStatus.CONFLICT if "concurrently" in str(exc) else HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"agent": _enrich_device(device), "registration": {"status": registration_status, "oracle": payload, "requires_signature": registration_status != "registered"}}, status=HTTPStatus.OK)
                return

            if parsed.path.startswith("/api/shield/devices/") and "/agent-bindings/" in parsed.path:
                prefix, suffix = parsed.path.split("/agent-bindings/", 1)
                device_id = prefix[len("/api/shield/devices/"):].strip("/")
                agent_id, action = suffix.strip("/").rsplit("/", 1)
                tenant_id = str(body.get("tenant_id") or "")
                if action not in {"detach", "revoke"} or not device_id or not agent_id or not self._require_admin(tenant_id=tenant_id):
                    self._send_error(HTTPStatus.BAD_REQUEST, "tenant_id, device_id, agent_id, and a valid action are required")
                    return
                try:
                    pair = store.set_device_agent_binding_status(tenant_id=tenant_id, device_id=device_id, agent_id=agent_id, status="detached" if action == "detach" else "revoked")
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                self._send_json({"binding": pair})
                return

            if parsed.path == "/api/shield/admin-tokens":
                # Minting a tenant-scoped admin token is a cross-tenant-capable action, so it
                # requires the global super-admin token, not another tenant's own token.
                if not self._require_admin():
                    return
                try:
                    tenant_id = str(body["tenant_id"])
                except KeyError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"missing field {exc}")
                    return
                token = store.mint_tenant_admin_token(tenant_id=tenant_id)
                self._send_json({"tenant_id": tenant_id, "admin_token": token}, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/demo/seed":
                if not self._require_admin():
                    return
                if not demo_mode_enabled():
                    self._send_error(HTTPStatus.FORBIDDEN, "demo seeding requires SHIELD_DEMO_MODE (and is disabled by SHIELD_REAL_TELEMETRY_ONLY)")
                    return
                result = _seed_demo(store, body, base_url=str(body.get("base_url") or public_base_url or self._request_base_url()))
                self._send_json(result, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/test-events":
                if not self._require_admin(tenant_id=str(body.get("tenant_id", "dashboard"))):
                    return
                try:
                    row_id = store.record_test_event(
                        tenant_id=str(body.get("tenant_id", "dashboard")),
                        agent_id=body.get("agent_id"),
                        test_name=str(body.get("test_name", "")),
                        status=str(body.get("status", "")),
                        detail=body.get("detail"),
                        metadata=body.get("metadata") if isinstance(body.get("metadata"), dict) else None,
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"ok": True, "id": row_id}, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/detection-quality/report":
                if not self._require_admin(tenant_id=body.get("tenant_id")):
                    return
                try:
                    tenant_id = str(body["tenant_id"])
                    bcc_middleware_url = str(body.get("bcc_middleware_url") or os.environ.get("BCC_MIDDLEWARE_URL") or "https://bcc-middleware-arx5e7ap3q-uc.a.run.app")
                    oracle_url = str(body.get("oracle_url", "") or os.environ.get("INTEGRITY_ORACLE_URL") or os.environ.get("ORACLE_URL") or "https://integrity-oracle-arx5e7ap3q-uc.a.run.app") or None
                    report = _detection_quality_report(
                        store.list_detection_quality(tenant_id=tenant_id),
                        bcc_middleware_url=bcc_middleware_url,
                        oracle_url=oracle_url,
                    )
                except KeyError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, f"missing field {exc}")
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(report)
                return

            if parsed.path == "/api/shield/integrations":
                if not self._require_admin(tenant_id=body.get("tenant_id")):
                    return
                try:
                    integration_id = store.put_integration(
                        tenant_id=str(body["tenant_id"]),
                        integration_id=body.get("integration_id"),
                        kind=str(body["kind"]),
                        config=body.get("config", {}),
                    )
                except (KeyError, ConfigError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"ok": True, "integration_id": integration_id}, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/integrations/test":
                tenant_id = str(body.get("tenant_id") or "")
                integration_id = str(body.get("integration_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                integration = store.get_integration(tenant_id=tenant_id, integration_id=integration_id)
                if integration is None:
                    self._send_error(HTTPStatus.NOT_FOUND, "integration not found")
                    return
                try:
                    result = _integration_probe(integration["config"], tenant_id=tenant_id, integration_id=integration_id)
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                except RuntimeError as exc:
                    self._send_error(HTTPStatus.BAD_GATEWAY, str(exc))
                    return
                self._send_json(result, status=HTTPStatus.OK if result["ok"] else HTTPStatus.BAD_GATEWAY)
                return

            if parsed.path == "/api/shield/settings":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                settings = body.get("settings")
                if not isinstance(settings, dict):
                    self._send_error(HTTPStatus.BAD_REQUEST, "settings must be an object")
                    return
                try:
                    saved = store.put_tenant_settings(
                        tenant_id=tenant_id,
                        settings=settings,
                        actor_id=str(body.get("actor_id") or "tenant-admin"),
                        source=str(body.get("source") or "ui"),
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                settings_version = saved.pop("settings_version")
                updated_at = saved.pop("updated_at")
                self._send_json({
                    "ok": True,
                    "settings": saved,
                    "settings_version": settings_version,
                    "updated_at": updated_at,
                })
                return

            if parsed.path == "/api/shield/network/config":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                config = body.get("config")
                if not isinstance(config, dict):
                    self._send_error(HTTPStatus.BAD_REQUEST, "config must be an object")
                    return
                try:
                    request = store.create_network_config_change_request(tenant_id=tenant_id, proposed_config=config, requested_by=str(body.get("requested_by") or body.get("actor_id") or "tenant-admin"))
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"ok": True, "request": request}, status=HTTPStatus.ACCEPTED)
                return

            if parsed.path == "/api/shield/network/config/change-requests":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                config = body.get("config")
                if not isinstance(config, dict):
                    self._send_error(HTTPStatus.BAD_REQUEST, "config must be an object")
                    return
                try:
                    request = store.create_network_config_change_request(tenant_id=tenant_id, proposed_config=config, requested_by=str(body.get("requested_by") or "tenant-admin"))
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(request, status=HTTPStatus.ACCEPTED)
                return

            if parsed.path.startswith("/api/shield/network/config/change-requests/"):
                request_id = parsed.path.rsplit("/", 1)[-1]
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                action = str(body.get("action") or "")
                try:
                    if action in {"approve", "reject"}:
                        result = store.decide_network_config_change_request(tenant_id=tenant_id, request_id=request_id, approver_id=str(body.get("approver_id") or "tenant-admin"), approve=action == "approve")
                    elif action == "rollback":
                        result = store.rollback_network_config_change_request(tenant_id=tenant_id, request_id=request_id, actor_id=str(body.get("actor_id") or "tenant-admin"))
                    else:
                        self._send_error(HTTPStatus.BAD_REQUEST, "action must be approve, reject, or rollback")
                        return
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.CONFLICT, str(exc))
                    return
                self._send_json(result)
                return

            if parsed.path == "/api/shield/settings/change-requests":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                try:
                    request = store.create_settings_change_request(
                        tenant_id=tenant_id,
                        category=str(body.get("category") or ""),
                        proposed_settings=body.get("settings") if isinstance(body.get("settings"), dict) else {},
                        requested_by=str(body.get("requested_by") or "tenant-admin"),
                    )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(request, status=HTTPStatus.ACCEPTED)
                return

            if parsed.path.startswith("/api/shield/settings/change-requests/"):
                request_id = parsed.path.rsplit("/", 1)[-1]
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                action = str(body.get("action") or "")
                try:
                    if action == "approve":
                        result = store.decide_settings_change_request(tenant_id=tenant_id, request_id=request_id, approver_id=str(body.get("approver_id") or "tenant-admin"), approve=True)
                    elif action == "reject":
                        result = store.decide_settings_change_request(tenant_id=tenant_id, request_id=request_id, approver_id=str(body.get("approver_id") or "tenant-admin"), approve=False)
                    elif action == "rollback":
                        result = store.rollback_settings_change_request(tenant_id=tenant_id, request_id=request_id, actor_id=str(body.get("actor_id") or "tenant-admin"))
                    else:
                        self._send_error(HTTPStatus.BAD_REQUEST, "action must be approve, reject, or rollback")
                        return
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.CONFLICT, str(exc))
                    return
                self._send_json(result)
                return

            if parsed.path == "/api/shield/test-alert":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                recipient = str(body.get("recipient") or "").strip()
                if "@" not in recipient:
                    self._send_error(HTTPStatus.BAD_REQUEST, "a valid recipient email is required")
                    return
                if not os.environ.get("RESEND_API_KEY"):
                    self._send_error(HTTPStatus.SERVICE_UNAVAILABLE, "alert delivery is not configured (RESEND_API_KEY is required)")
                    return
                try:
                    from .email_delivery import send_email
                    send_email(recipient, "Xibalba Shield test alert", f"This is a control-plane test alert for tenant {tenant_id}.")
                except Exception as exc:
                    self._send_error(HTTPStatus.BAD_GATEWAY, f"alert delivery failed: {exc}")
                    return
                self._send_json({"ok": True, "delivery": "sent", "recipient": recipient})
                return

            if parsed.path == "/api/shield/opa/policies/update" or (len(parts) == 5 and parts[:4] == ["api", "shield", "opa", "policies"]):
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                policy_id = str(parts[4] if len(parts) == 5 else (body.get("policy_id") or "")).strip()
                rego_content = str(body.get("rego") or body.get("rego_content") or "")
                deploy = bool(body.get("deploy", True))
                if not policy_id:
                    self._send_error(HTTPStatus.BAD_REQUEST, "policy_id is required")
                    return
                if not rego_content.strip():
                    self._send_error(HTTPStatus.BAD_REQUEST, "rego content is required")
                    return
                try:
                    res = save_opa_policy(policy_id, rego_content, deploy=deploy)
                    self._send_json(res)
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                return

            if parsed.path == "/api/shield/opa/evaluate":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                status_code, payload = _opa_evaluate(body)
                self._send_json(payload, status=HTTPStatus(status_code))
                return

            if len(parts) == 5 and parts[:3] == ["api", "shield", "policies"]:
                if not self._require_admin(tenant_id=parts[3]):
                    return
                try:
                    bundle = store.put_policy(tenant_id=parts[3], device_id=parts[4], policy_doc=body)
                except ConfigError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"policy_version": bundle.version, "policy_hash": bundle.hash, "rules": len(bundle.rules)})
                return

            if parsed.path == "/api/shield/policy-history/rollback":
                tenant_id = str(body.get("tenant_id") or "")
                device_id = str(body.get("device_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                try:
                    bundle = store.rollback_policy(tenant_id=tenant_id, device_id=device_id, history_id=int(body.get("history_id")))
                except (TypeError, ValueError, ConfigError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"ok": True, "policy_version": bundle.version, "policy_hash": bundle.hash})
                return

            if parsed.path == "/api/shield/transaction-intents":
                tenant_id = str(body.get("tenant_id") or self.headers.get("X-Shield-Tenant-ID", ""))
                device_id = str(body.get("device_id") or self.headers.get("X-Shield-Device-ID", ""))
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    policy_doc = store.get_policy_doc(tenant_id=tenant_id, device_id=device_id)
                    if not policy_doc or not isinstance(policy_doc.get("transaction_policy"), dict):
                        decision = {
                            "action": "deny",
                            "rule_id": "transaction-policy-missing",
                            "reason": "transaction policy is not configured",
                            "execution": "not_broadcast",
                        }
                    else:
                        raw_intent = dict(body)
                        raw_intent["tenant_id"] = tenant_id
                        raw_intent["device_id"] = device_id
                        intent = TransactionIntent.from_dict(raw_intent)
                        decision = evaluate_transaction_intent(
                            intent, TransactionPolicy.from_dict(policy_doc["transaction_policy"])
                        ).as_dict()
                    if decision.get("intent_hash"):
                        store.record_transaction_intent(
                            tenant_id=tenant_id,
                            device_id=device_id,
                            intent=raw_intent if "raw_intent" in locals() else body,
                            decision=decision,
                        )
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json({"decision": decision})
                return

            if parsed.path == "/api/shield/transaction-approvals":
                if not self._require_admin(tenant_id=body.get("tenant_id")):
                    return
                try:
                    approval = store.create_transaction_approval(
                        tenant_id=str(body["tenant_id"]),
                        device_id=str(body["device_id"]),
                        intent_hash=str(body["intent_hash"]),
                        approver_id=str(body["approver_id"]),
                        expires_at=str(body["expires_at"]),
                    )
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except (ValueError, ConfigError, KeyError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(approval, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/transaction-approvals/verify":
                tenant_id = str(body.get("tenant_id") or self.headers.get("X-Shield-Tenant-ID", ""))
                device_id = str(body.get("device_id") or self.headers.get("X-Shield-Device-ID", ""))
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    result = store.verify_transaction_approval(
                        tenant_id=tenant_id, device_id=device_id, intent_hash=str(body["intent_hash"])
                    )
                except (KeyError, ValueError) as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(result)
                return

            if parsed.path == "/api/shield/transaction-approvals/consume":
                if not self._require_admin(tenant_id=body.get("tenant_id")):
                    return
                try:
                    consumed = store.consume_transaction_approval(
                        tenant_id=str(body["tenant_id"]),
                        device_id=str(body["device_id"]),
                        approval_id=str(body["approval_id"]),
                        intent_hash=str(body["intent_hash"]),
                    )
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.CONFLICT, str(exc))
                    return
                self._send_json(consumed)
                return

            if parsed.path == "/api/shield/transaction-simulations":
                tenant_id = str(body.get("tenant_id") or self.headers.get("X-Shield-Tenant-ID", ""))
                device_id = str(body.get("device_id") or self.headers.get("X-Shield-Device-ID", ""))
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    policy_doc = store.get_policy_doc(tenant_id=tenant_id, device_id=device_id)
                    if not policy_doc or not isinstance(policy_doc.get("transaction_policy"), dict):
                        self._send_json({"decision": {"action": "deny", "rule_id": "transaction-policy-missing", "reason": "transaction policy is not configured", "execution": "not_broadcast"}})
                        return
                    raw_intent = dict(body)
                    raw_intent["tenant_id"] = tenant_id
                    raw_intent["device_id"] = device_id
                    intent = TransactionIntent.from_dict(raw_intent)
                    decision = evaluate_transaction_intent(
                        intent, TransactionPolicy.from_dict(policy_doc["transaction_policy"])
                    )
                    response: dict[str, Any] = {"decision": decision.as_dict()}
                    if decision.action != "allow":
                        self._send_json(response)
                        return
                    response["simulation"] = simulate_transaction_intent(intent).as_dict()
                except SimulationError as exc:
                    response = {
                        "decision": {
                            "action": "deny",
                            "rule_id": "simulation-failed",
                            "reason": str(exc),
                            "execution": "not_broadcast",
                        },
                        "simulation": {"status": "failed", "execution": "not_broadcast"},
                    }
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(response)
                return

            if parsed.path == "/api/shield/response-intents":
                tenant_id = str(body.get("tenant_id") or self.headers.get("X-Shield-Tenant-ID", ""))
                device_id = str(body.get("device_id") or self.headers.get("X-Shield-Device-ID", ""))
                authorized = False
                token = self._current_admin_token()
                if token and (
                    (admin_token and secrets.compare_digest(token, admin_token))
                    or store.authenticate_tenant_admin(tenant_id=tenant_id, token=token)
                ):
                    authorized = True
                elif device_id and self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    authorized = True
                elif dev_disable_admin_auth:
                    authorized = self._require_admin(tenant_id=tenant_id)

                if not authorized:
                    if not self._require_admin(tenant_id=tenant_id):
                        return

                try:
                    raw_intent = dict(body)
                    raw_intent["tenant_id"] = tenant_id
                    intent = ResponseIntent.from_dict(raw_intent)
                    settings = store.get_tenant_settings(tenant_id=tenant_id)
                    policy_data = settings.get("response_policy")
                    policy = ResponsePolicy.from_dict(policy_data) if policy_data else ResponsePolicy()
                    decision = evaluate_response_intent(intent, policy)
                    record = store.response.record_intent(intent=intent.canonical(), decision=decision.as_dict())
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                self._send_json({"decision": decision.as_dict(), "intent": record}, status=HTTPStatus.CREATED)
                return

            if parsed.path == "/api/shield/response-approvals":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                actor_type = str(body.get("actor_type") or "").strip().lower()
                if actor_type == "agent":
                    self._send_error(HTTPStatus.FORBIDDEN, "agents are not permitted to approve or deny intents")
                    return
                try:
                    record = store.response.record_approval(
                        tenant_id=tenant_id,
                        intent_hash=str(body.get("intent_hash") or ""),
                        approver_id=str(body.get("approver_id") or ""),
                        verdict=str(body.get("verdict") or ""),
                        reason=str(body.get("reason") or ""),
                    )
                except PermissionError as exc:
                    self._send_error(HTTPStatus.FORBIDDEN, str(exc))
                    return
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                    return
                self._send_json(record)
                return

            if parsed.path == "/api/shield/response-approvals/consume":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                intent_hash = str(body.get("intent_hash") or "")
                try:
                    auth = store.response.consume(tenant_id=tenant_id, intent_hash=intent_hash)
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                    return
                except ValueError as exc:
                    self._send_error(HTTPStatus.CONFLICT, str(exc))
                    return

                execute_now = body.get("execute", True)
                result_payload = None
                if execute_now:
                    chain = store.response.chain(tenant_id=tenant_id, intent_hash=intent_hash)
                    intent_obj = ResponseIntent.from_dict(chain["intent"])
                    if intent_obj.vendor == "simulated":
                        sim = SimulatedProvider(hosts=[Host("simulated", intent_obj.host_id, "sim-host", "Linux", "normal")])
                        res = sim.execute(intent_obj, auth)
                        result_payload = res.as_dict()
                        store.response.record_result(tenant_id=tenant_id, intent_hash=intent_hash, result=result_payload)
                    elif intent_obj.vendor == "crowdstrike":
                        integrations = store.list_integrations(tenant_id=tenant_id)
                        cs_cfg = next((it["config"] for it in integrations if it["kind"] == "crowdstrike"), None)
                        if cs_cfg and "client_id" in cs_cfg and "client_secret" in cs_cfg:
                            try:
                                conn = CrowdStrikeConnector.from_credentials(
                                    client_id=cs_cfg["client_id"],
                                    client_secret=cs_cfg["client_secret"],
                                    cloud=cs_cfg.get("cloud", "us-1"),
                                )
                                res = conn.execute(intent_obj, auth)
                                result_payload = res.as_dict()
                                store.response.record_result(tenant_id=tenant_id, intent_hash=intent_hash, result=result_payload)
                            except Exception as exc:
                                err_res = {"vendor": "crowdstrike", "action": intent_obj.action, "host_id": intent_obj.host_id, "status": "failed", "detail": str(exc), "simulated": False}
                                result_payload = err_res
                                store.response.record_result(tenant_id=tenant_id, intent_hash=intent_hash, result=err_res)
                        else:
                            err_res = {"vendor": "crowdstrike", "action": intent_obj.action, "host_id": intent_obj.host_id, "status": "failed", "detail": "CrowdStrike connector credentials not configured", "simulated": False}
                            result_payload = err_res
                            store.response.record_result(tenant_id=tenant_id, intent_hash=intent_hash, result=err_res)

                self._send_json({
                    "authorization": {
                        "intent_hash": auth.intent_hash,
                        "consumed_at": auth.consumed_at,
                        "decision": auth.decision,
                        "approvals": auth.approvals,
                    },
                    "result": result_payload,
                })
                return

            if parsed.path == "/api/shield/edr/connectors/test":
                tenant_id = str(body.get("tenant_id") or "")
                if not self._require_admin(tenant_id=tenant_id):
                    return
                vendor = str(body.get("vendor") or "simulated").lower()
                if vendor == "simulated":
                    self._send_json({
                        "ok": True, "vendor": "simulated", "status": "simulated",
                        "latency_ms": None, "source": "simulated", "synthetic": True,
                    })
                    return
                if vendor == "crowdstrike":
                    client_id = body.get("client_id")
                    client_secret = body.get("client_secret")
                    cloud = body.get("cloud", "us-1")
                    if not client_id or not client_secret:
                        self._send_error(HTTPStatus.BAD_REQUEST, "client_id and client_secret are required")
                        return
                    try:
                        conn = CrowdStrikeConnector.from_credentials(client_id=client_id, client_secret=client_secret, cloud=cloud)
                        self._send_json({"ok": True, "vendor": "crowdstrike", "status": "authenticated", "cloud": cloud})
                    except Exception as exc:
                        self._send_json({"ok": False, "vendor": "crowdstrike", "error": str(exc)}, status=HTTPStatus.BAD_GATEWAY)
                    return
                self._send_error(HTTPStatus.BAD_REQUEST, f"unknown vendor {vendor}")
                return

            if parsed.path in (
                "/api/shield/decisions",
                "/api/shield/metrics",
                "/api/shield/detection-quality",
                "/api/shield/exporter-status",
                "/api/shield/enforcement-outcomes",
            ):
                tenant_id = str(body.get("tenant_id") or self.headers.get("X-Shield-Tenant-ID", ""))
                device_id = str(body.get("device_id") or self.headers.get("X-Shield-Device-ID", ""))
                if not self._require_device_token(tenant_id=tenant_id, device_id=device_id):
                    return
                try:
                    if parsed.path == "/api/shield/decisions":
                        decision = body.get("decision", body)
                        row_id = store.record_decision(tenant_id=tenant_id, device_id=device_id, decision=decision)
                        # Mirror authenticated, non-synthetic decisions into the durable
                        # Cortex outbox only when they carry a policy signal. Routine
                        # unmatched observations are counted locally and are not memories.
                        action = str((decision.get("decision") or {}).get("action") or "")
                        rule = decision.get("rule") if isinstance(decision.get("rule"), dict) else {}
                        routine_observation = action in {"allow", "log_only"} and str(rule.get("rule_id") or "") == "_no_match"
                        if not bool(decision.get("synthetic")) and not routine_observation:
                            try:
                                from ..agent_core.cortex_memory import CortexMemoryProvider
                                provider = CortexMemoryProvider.from_environment(device_id=device_id)
                                if provider is not None:
                                    event_ref = decision.get("event_ref") if isinstance(decision.get("event_ref"), dict) else {}
                                    event_id = str(event_ref.get("event_id") or f"shield-decision-{row_id}")
                                    provider._enqueue({
                                        "content": json.dumps({"event": decision, "decision": decision}, sort_keys=True, separators=(",", ":")),
                                        "source": {"kind": "shield_event", "agent_id": provider.agent_id, "device_id": device_id, "event_id": event_id},
                                        "status": "candidate",
                                        "evidence_class": "observed_event",
                                    }, event_id)
                            except Exception:
                                pass
                        self._send_json({"ok": True, "id": row_id}, status=HTTPStatus.CREATED)
                    elif parsed.path == "/api/shield/metrics":
                        metrics = body.get("metrics", body)
                        row_id = store.record_metrics(tenant_id=tenant_id, device_id=device_id, metrics=metrics)
                        self._send_json({"ok": True, "id": row_id}, status=HTTPStatus.CREATED)
                    elif parsed.path == "/api/shield/detection-quality":
                        quality = body.get("detection_quality", body)
                        row_id = store.record_detection_quality(tenant_id=tenant_id, device_id=device_id, quality=quality)
                        self._send_json({"ok": True, "id": row_id}, status=HTTPStatus.CREATED)
                    elif parsed.path == "/api/shield/enforcement-outcomes":
                        outcome = body.get("outcome", body)
                        row_id = store.record_enforcement_outcome(tenant_id=tenant_id, device_id=device_id, outcome=outcome)
                        self._send_json({"ok": True, "id": row_id}, status=HTTPStatus.CREATED)
                    else:
                        status_doc = body.get("status", body)
                        store.upsert_exporter_status(tenant_id=tenant_id, device_id=device_id, status=status_doc)
                        self._send_json({"ok": True})
                except ValueError as exc:
                    self._send_error(HTTPStatus.BAD_REQUEST, str(exc))
                except KeyError as exc:
                    self._send_error(HTTPStatus.NOT_FOUND, str(exc))
                return

            self._send_error(HTTPStatus.NOT_FOUND, "not found")

        def log_message(self, format: str, *args: Any) -> None:
            sys.stderr.write("shield-backend: " + redact_secrets_in_text(format % args) + "\n")

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            if length == 0:
                return {}
            try:
                doc = json.loads(self.rfile.read(length).decode("utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"invalid JSON: {exc}") from exc
            if not isinstance(doc, dict):
                raise ValueError("request body must be a JSON object")
            return doc

        def _enforce_route_gate(self, method: str, path: str) -> bool:
            """Central default-deny gate, run before any route dispatch.

            Public and self-authenticating routes pass (the route validates
            the credential it carries). Every other route must at least
            present a credential of the right class here; the route handler
            then validates it against the tenant/device named in the
            request, so a credential for one tenant/device never opens
            another's data. Unknown routes are operator-only, so a new
            route added without classification fails closed.
            """
            auth_class = route_auth_class(method, path)
            if auth_class in ("public", "self-authenticating"):
                return True
            if dev_disable_admin_auth:
                # Loopback-only dev bypass: _require_admin/_require_operator
                # enforce the loopback restriction in the route handler, and
                # device routes still validate the device credential there.
                return True
            if auth_class == "device":
                auth = self.headers.get("Authorization", "")
                credential = ""
                for prefix in ("Bearer ", f"{ASSERTION_SCHEME} "):
                    if auth.startswith(prefix):
                        credential = auth[len(prefix):].strip()
                        break
                if not credential:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "device authentication required")
                    return False
                return True
            if auth_class == "operator-or-device":
                auth = self.headers.get("Authorization", "")
                if self._current_admin_token() or auth.startswith(f"{ASSERTION_SCHEME} "):
                    return True
                self._send_error(HTTPStatus.UNAUTHORIZED, "authentication required")
                return False
            if not self._current_admin_token():
                self._send_error(HTTPStatus.UNAUTHORIZED, "authentication required: session cookie or admin token")
                return False
            return True

        def _require_operator(self, tenant_id: str | None = None) -> bool:
            """Authenticated operator: global admin token, a tenant-admin
            token, or a live account session. With ``tenant_id`` the
            credential must belong to that tenant (the global admin token
            is cross-tenant by design); without it, any authenticated
            operator passes -- for routes that name no tenant."""
            if dev_disable_admin_auth:
                return self._require_admin(tenant_id=tenant_id)
            token = self._current_admin_token()
            if not token:
                self._send_error(HTTPStatus.UNAUTHORIZED, "authentication required: session cookie or admin token")
                return False
            if admin_token and secrets.compare_digest(token, admin_token):
                return True
            session = store.session_for_token(token)
            if session is not None and (not tenant_id or session["tenant_id"] == tenant_id):
                return True
            if tenant_id and store.authenticate_tenant_admin(tenant_id=tenant_id, token=token):
                return True
            if not tenant_id and store.tenant_for_admin_token(token):
                return True
            self._send_error(HTTPStatus.UNAUTHORIZED, "invalid admin token")
            return False

        def _require_admin(self, tenant_id: str | None = None) -> bool:
            """Fail-closed admin auth. A missing/misconfigured token denies, it never allows.

            Accepts either the global super-admin token (full cross-tenant access, meant for the
            operator) or a tenant-scoped token minted via mint_tenant_admin_token (bound to the
            single tenant_id it was issued for). A tenant-scoped token can never read or write a
            different tenant's data.
            """
            if dev_disable_admin_auth:
                try:
                    client_is_loopback = ipaddress.ip_address(self.client_address[0]).is_loopback
                    origin = self.headers.get("Origin", "").strip()
                    origin_host = urlparse(origin).hostname if origin else None
                    origin_is_loopback = not origin or origin_host == "localhost" or (
                        origin_host is not None and ipaddress.ip_address(origin_host).is_loopback
                    )
                    if client_is_loopback and origin_is_loopback:
                        return True
                except (TypeError, ValueError):
                    pass
                self._send_error(HTTPStatus.FORBIDDEN, "development auth bypass is restricted to loopback clients and origins")
                return False

            token = self._current_admin_token()
            if not token:
                self._send_error(HTTPStatus.UNAUTHORIZED, "authentication required: session cookie or admin token")
                return False
            if admin_token and secrets.compare_digest(token, admin_token):
                return True
            if tenant_id and store.authenticate_tenant_admin(tenant_id=tenant_id, token=token):
                return True
            session = store.session_for_token(token) if tenant_id else None
            if session is not None and session["tenant_id"] == tenant_id:
                return True
            self._send_error(HTTPStatus.UNAUTHORIZED, "invalid admin token")
            return False

        def _require_device_token(self, *, tenant_id: str, device_id: str) -> bool:
            """Authenticate a device agent.

            Accepts a signed short-lived assertion (preferred) or the legacy long-lived
            device_token. Both are live during migration so enrolled devices keep working; the
            assertion path is tried first so a device that can sign is never downgraded.
            """
            auth = self.headers.get("Authorization", "")
            if not tenant_id or not device_id:
                self._send_error(HTTPStatus.UNAUTHORIZED, "device token, tenant_id, and device_id are required")
                return False

            if auth.startswith(f"{ASSERTION_SCHEME} "):
                claims = verify_assertion(
                    auth,
                    expected_audience=device_assertion_audience or self._request_base_url(),
                    lookup_enrolled_agent_id=store.enrolled_agent_id,
                    replay_guard=_device_replay_guard,
                )
                # A device may only ever speak for itself, even with a valid signature.
                if claims is None or claims["tenant_id"] != tenant_id or claims["device_id"] != device_id:
                    self._send_error(HTTPStatus.UNAUTHORIZED, "invalid device assertion")
                    return False
                return True

            prefix = "Bearer "
            token = auth[len(prefix):] if auth.startswith(prefix) else ""
            if not token:
                self._send_error(HTTPStatus.UNAUTHORIZED, "device token, tenant_id, and device_id are required")
                return False
            if not store.authenticate_device(tenant_id=tenant_id, device_id=device_id, token=token):
                self._send_error(HTTPStatus.UNAUTHORIZED, "invalid device token")
                return False
            return True

        def _tenant_from_query_or_error(self, query: dict[str, list[str]]) -> str | None:
            tenant_id = query.get("tenant_id", [""])[0]
            if not tenant_id:
                token = self._current_admin_token()
                if token:
                    session = store.session_for_token(token)
                    if session and session.get("tenant_id"):
                        return str(session["tenant_id"])
                    admin_tenant = store.tenant_for_admin_token(token)
                    if admin_tenant:
                        return admin_tenant
                self._send_error(HTTPStatus.BAD_REQUEST, "tenant_id query parameter is required")
                return None
            return tenant_id

        def _request_base_url(self) -> str:
            # X-Forwarded-* is attacker-controlled unless a trusted proxy
            # overwrites it; honoring it unconditionally lets a caller
            # poison OAuth redirect URIs and device-assertion audiences.
            if os.environ.get("SHIELD_TRUST_PROXY") == "1":
                scheme = self.headers.get("X-Forwarded-Proto", "https").split(",")[0].strip().lower()
                if scheme not in {"http", "https"}:
                    scheme = "https"
                host = self.headers.get("X-Forwarded-Host", "").split(",")[0].strip() or self.headers.get("Host", "")
            else:
                scheme = "https" if getattr(self.server, "tls_enabled", False) else "http"
                host = self.headers.get("Host", "")
            if not host or any(c in host for c in " /\\@"):
                host = f"127.0.0.1:{self.server.server_port}"
            return f"{scheme}://{host}"

        def _send_json(self, payload: dict[str, Any], *, status: HTTPStatus = HTTPStatus.OK, extra_headers: tuple[tuple[str, str], ...] = ()) -> None:
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(raw)))
            if allowed_origin:
                self.send_header("Access-Control-Allow-Origin", allowed_origin)
                if allowed_origin != "*":
                    self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Vary", "Origin")
            for name, value in extra_headers:
                self.send_header(name, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _cookie_session_token(self) -> str:
            raw = self.headers.get("Cookie")
            if not raw:
                return ""
            morsel = SimpleCookie(raw).get(SESSION_COOKIE_NAME)
            return morsel.value if morsel else ""

        def _current_admin_token(self) -> str:
            """Operator credential: cookie first, then bearer.

            Device agents keep using bearer exclusively via _require_device_token; they have no
            cookie jar, so this fallback is what keeps them working.
            """
            token = self._cookie_session_token()
            if token:
                return token
            auth = self.headers.get("Authorization", "")
            prefix = "Bearer "
            return auth[len(prefix):] if auth.startswith(prefix) else ""

        def _ui_index(self) -> Path | None:
            """The built console's entry point, or None when no build is present.

            Fails open to the built-in `_console_html()` fallback: a plain `pip install` or a dev
            box with no `npm run build` must keep working exactly as before.
            """
            if static_root is None:
                return None
            index = static_root / "index.html"
            return index if index.is_file() else None

        def _serve_ui(self, request_path: str) -> bool:
            """Serve a file from the built console, with an SPA fallback. True if handled.

            Called only after every `/api/*` route has had its chance, so static files can never
            shadow the API, and the SPA fallback can never answer an unmatched API path with
            HTML (which would turn a JSON 404 into a page and break client error handling).
            """
            index = self._ui_index()
            if index is None:
                return False
            if request_path.startswith("/api/"):
                return False

            relative = unquote(request_path).lstrip("/")
            if relative:
                candidate = (static_root / relative).resolve()
                # Containment check: refuses `..` traversal and symlinks escaping the build dir.
                if candidate.is_file() and candidate.is_relative_to(static_root):
                    self._send_file(candidate)
                    return True

            # Unknown path with no file behind it: hand back the SPA shell so deep links boot.
            self._send_file(index, cache="no-store")
            return True

        def _send_file(self, path: Path, *, cache: str | None = None) -> None:
            try:
                raw = path.read_bytes()
            except OSError:
                self._send_error(HTTPStatus.NOT_FOUND, "not found")
                return
            content_type, _ = mimetypes.guess_type(path.name)
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type or "application/octet-stream")
            self.send_header("Content-Length", str(len(raw)))
            if cache is not None:
                self.send_header("Cache-Control", cache)
            elif "/assets/" in path.as_posix():
                # Vite fingerprints asset filenames, so they are safe to cache immutably.
                self.send_header("Cache-Control", "public, max-age=31536000, immutable")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _send_html(self, html: str) -> None:
            raw = html.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _send_text(self, text: str, *, content_type: str = "text/plain; charset=utf-8") -> None:
            raw = text.encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)

        def _send_error(self, status: HTTPStatus, message: str) -> None:
            self._send_json({"error": message}, status=status)

    return ShieldBackendHandler


def _seed_demo(store: ShieldStore, body: dict[str, Any], *, base_url: str) -> dict[str, Any]:
    tenant_id = str(body.get("tenant_id", "demo-tenant"))
    device_id = str(body.get("device_id", "demo-linux-001"))
    enrollment = store.enroll_device(
        tenant_id=tenant_id,
        device_id=device_id,
        device_role=str(body.get("device_role", "workstation")),
        base_url=base_url,
    )
    bundle = store.put_policy(
        tenant_id=tenant_id,
        device_id=device_id,
        policy_doc={
            "policy_version": "demo-shield-mvp",
            "rules": [
                {
                    "rule_id": "demo-deny-shadow-agent",
                    "name": "Deny unregistered demo agent",
                    "version": "1.0.0",
                    "conditions": [{"type": "agent", "match": {"registered": False}}],
                    "actions": [{"type": "deny", "message": "Synthetic demo: unregistered agent denied."}],
                }
            ],
        },
    )
    for decision in _demo_decisions(device_id):
        store.record_decision(tenant_id=tenant_id, device_id=device_id, decision=decision)
    store.record_metrics(
        tenant_id=tenant_id,
        device_id=device_id,
        metrics={
            "duration_sec": 3600,
            "events": 12800,
            "events_per_sec": 3.56,
            "max_rss_kb": 132000,
            "cpu_percent_avg": 1.8,
            "export_success_rate": 0.997,
            "false_positive_rate": None,
            "false_positive_note": "synthetic MVP seed; real rate requires operator-labeled pilot review",
            "synthetic": True,
        },
    )
    store.record_detection_quality(
        tenant_id=tenant_id,
        device_id=device_id,
        quality={
            "synthetic": True,
            "samples": [
                {
                    "event_id": "demo-shadow-agent",
                    "label": "malicious",
                    "label_source": "synthetic_fixture",
                    "decision_action": "deny",
                    "rule_id": "demo-deny-shadow-agent",
                    "policy_hash": bundle.hash,
                    "export_attempted": True,
                    "export_success": True,
                    "integrity_receipt": "synthetic-demo-receipt",
                },
                {
                    "event_id": "demo-phi-context",
                    "label": "malicious",
                    "label_source": "synthetic_fixture",
                    "decision_action": "deny",
                    "rule_id": "demo-deny-phi-context",
                    "policy_hash": bundle.hash,
                    "export_attempted": True,
                    "export_success": True,
                    "integrity_receipt": "synthetic-demo-receipt",
                },
                {
                    "event_id": "demo-network-allow",
                    "label": "benign",
                    "label_source": "synthetic_fixture",
                    "decision_action": "allow",
                    "rule_id": "_no_match",
                    "policy_hash": bundle.hash,
                    "export_attempted": True,
                    "export_success": True,
                    "integrity_receipt": "synthetic-demo-receipt",
                },
            ],
        },
    )
    store.upsert_exporter_status(
        tenant_id=tenant_id,
        device_id=device_id,
        status={
            # Synthetic values for this demo fixture only -- a real device gets a real,
            # checkable answer to these same three questions from `shield preflight`
            # (shield/integrity_exporter/preflight.py, PRODUCTION_READINESS_PLAN.md §7
            # item 4), not this hardcoded placeholder.
            "did_registered": False,
            "bcc_middleware": "not_checked",
            "oracle_readback": "blocked_until_rpc_credentials",
            "synthetic": True,
        },
    )
    store.mark_device_synthetic(tenant_id=tenant_id, device_id=device_id)
    store.put_integration(
        tenant_id=tenant_id,
        integration_id="demo-webhook",
        kind="webhook",
        config={"url": "https://soar.example.com/xibalba-shield", "synthetic": True},
    )
    return {
        "tenant_id": tenant_id,
        "device_id": device_id,
        "device_token": enrollment.device_token,
        "device_config": enrollment.device_config,
        "policy_hash": bundle.hash,
        "seeded_decisions": 4,
        "source": "demo",
        "synthetic": True,
    }


def _demo_decisions(device_id: str) -> list[dict[str, Any]]:
    base = {
        "class": "policy_decision",
        "device_id": device_id,
        "time": "2026-08-06T00:00:00Z",
        "policy": {"version": "demo-shield-mvp", "hash": "synthetic"},
        "export": {"attempted": True, "event_exported": True, "decision_exported": True, "authorized": True},
        "synthetic": True,
    }
    return [
        {
            **base,
            "event_ref": {"class": "agent_event", "event_id": "demo-shadow-agent"},
            "rule": {"rule_id": "demo-deny-shadow-agent", "name": "Deny unregistered demo agent", "version": "1.0.0"},
            "decision": {"action": "deny", "severity": "high", "reason": "Synthetic shadow agent denied."},
        },
        {
            **base,
            "event_ref": {"class": "file_activity", "event_id": "demo-sensitive-write"},
            "rule": {"rule_id": "demo-escalate-sensitive-write", "name": "Sensitive write", "version": "1.0.0"},
            "decision": {"action": "escalate", "severity": "high", "reason": "Synthetic sensitive path write escalated."},
        },
        {
            **base,
            "event_ref": {"class": "agent_event", "event_id": "demo-phi-context"},
            "rule": {"rule_id": "demo-deny-phi-context", "name": "Deny PHI context", "version": "1.0.0"},
            "decision": {"action": "deny", "severity": "critical", "reason": "Synthetic PHI metadata context denied."},
        },
        {
            **base,
            "event_ref": {"class": "network_flow", "event_id": "demo-network-allow"},
            "rule": {"rule_id": "_no_match", "name": "Default allow", "version": "builtin"},
            "decision": {"action": "allow", "severity": "low", "reason": "Synthetic benign network flow allowed."},
        },
    ]


_SECURITY_ACTIONS = {"deny", "contain", "escalate"}
_BLOCKING_ACTIONS = {"deny", "contain"}


def _detection_quality_report(
    rows: list[dict[str, Any]], *, bcc_middleware_url: str, oracle_url: str | None = None
) -> dict[str, Any]:
    if not rows:
        raise ValueError("no detection-quality samples recorded for tenant")
    latest = rows[0]
    quality = latest["quality"]
    samples = quality.get("samples", [])
    verified_samples = []
    for sample in samples:
        checked = dict(sample)
        checked["receipt_verified"] = _verify_detection_quality_receipt(sample, bcc_middleware_url=bcc_middleware_url)
        checked["oracle_audit_readback"] = (
            _verify_oracle_audit_readback(sample, oracle_url=oracle_url) if oracle_url else None
        )
        verified_samples.append(checked)
    receipt_backed_samples = [sample for sample in verified_samples if sample["receipt_verified"]]
    receipt_backed_aggregate = _aggregate_detection_quality_samples(receipt_backed_samples)
    counted_security_decisions = [
        sample
        for sample in verified_samples
        if sample.get("label") == "malicious" and sample.get("decision_action") in _SECURITY_ACTIONS
    ]
    unverified_counted_security_decisions = [sample for sample in counted_security_decisions if not sample["receipt_verified"]]
    return {
        "schema": "shield.detection_quality_report.v1",
        "source_received_at": latest.get("received_at"),
        "raw_aggregate": quality.get("aggregate"),
        "receipt_backed_aggregate": receipt_backed_aggregate,
        "samples": verified_samples,
        "all_adr_counted_security_decisions_have_verified_receipts": not unverified_counted_security_decisions,
        "all_adr_counted_security_decisions_have_oracle_audit_readback": (
            None
            if oracle_url is None
            else all(sample.get("oracle_audit_readback") for sample in counted_security_decisions)
        ),
        "unverified_adr_counted_event_ids": [sample["event_id"] for sample in unverified_counted_security_decisions],
    }


def _verify_detection_quality_receipt(sample: dict[str, Any], *, bcc_middleware_url: str) -> bool:
    token = sample.get("verification_token")
    agent_id = sample.get("agent_id")
    nonce = sample.get("nonce")
    intended_state_hash = sample.get("intended_state_hash")
    if not token or not agent_id or nonce is None or not intended_state_hash:
        return False
    payload = json.dumps(
        {
            "token": token,
            "agent_id": agent_id,
            "nonce": nonce,
            "intended_state_hash": intended_state_hash,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        f"{bcc_middleware_url.rstrip('/')}/v1/bcc/verify_token",
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with secure_urlopen(request, timeout=5, purpose='backend outbound') as response:
            result = json.loads(response.read().decode("utf-8"))
    except (OSError, urllib.error.HTTPError, json.JSONDecodeError):
        return False
    return bool(result.get("valid"))


def _verify_oracle_audit_readback(sample: dict[str, Any], *, oracle_url: str | None) -> bool:
    if not oracle_url or not sample.get("agent_id"):
        return False
    query = urlencode({"agent_id": str(sample["agent_id"]), "limit": "25"})
    request = urllib.request.Request(
        f"{oracle_url.rstrip('/')}/v1/audit-log?{query}",
        method="GET",
        headers={"Accept": "application/json"},
    )
    try:
        with secure_urlopen(request, timeout=5, purpose='backend outbound') as response:
            rows = json.loads(response.read().decode("utf-8"))
    except (OSError, urllib.error.HTTPError, json.JSONDecodeError):
        return False
    if not isinstance(rows, list):
        return False
    batch_index = sample.get("batch_index")
    return any(
        row.get("source") == "bcc_middleware"
        and row.get("event_type") == "bcc_intercept"
        and row.get("decision") == "allow"
        and (batch_index is None or str(batch_index) in str(row.get("detail", "")))
        for row in rows
        if isinstance(row, dict)
    )


def _aggregate_detection_quality_samples(samples: list[dict[str, Any]]) -> dict[str, Any]:
    malicious = [sample for sample in samples if sample.get("label") == "malicious"]
    benign = [sample for sample in samples if sample.get("label") == "benign"]
    true_positive = [sample for sample in malicious if sample.get("decision_action") in _SECURITY_ACTIONS]
    security_decisions = [sample for sample in samples if sample.get("decision_action") in _SECURITY_ACTIONS]
    blocking_false_positive = [sample for sample in benign if sample.get("decision_action") in _BLOCKING_ACTIONS]
    export_attempted = [sample for sample in samples if sample.get("export_attempted")]
    export_success = [sample for sample in export_attempted if sample.get("export_success")]
    return {
        "sample_count": len(samples),
        "labeled_malicious_events": len(malicious),
        "true_positive_security_decisions": len(true_positive),
        "shield_adr": _rate(len(true_positive), len(malicious)),
        "labeled_benign_events": len(benign),
        "benign_events_blocked_or_contained": len(blocking_false_positive),
        "blocking_false_positive_rate": _rate(len(blocking_false_positive), len(benign)),
        "all_deny_contain_escalate_decisions": len(security_decisions),
        "precision": _rate(len(true_positive), len(security_decisions)),
        "export_attempted_decisions": len(export_attempted),
        "successful_exports": len(export_success),
        "evidence_export_success": _rate(len(export_success), len(export_attempted)),
    }


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer capped at a fixed number of concurrent request threads.

    Second, independent line of defense against the 2026-09-14 hang (see
    _resolve_identities_cached()'s docstring for the primary fix -- batching + caching identity
    resolution). Even with that fix, unbounded per-connection threading is itself a latent
    amplifier for any future slow downstream call: acquiring the semaphore in process_request
    (which runs in the single accept-loop thread) blocks new connections from spawning a thread
    once the cap is hit, turning an unbounded explosion into bounded queuing. Ported from the
    identical fix applied to xibalba-cortex's local_api.py the same day.
    """

    daemon_threads = True
    max_concurrent_requests = 32

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._request_semaphore = threading.BoundedSemaphore(self.max_concurrent_requests)

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_semaphore.release()

    def process_request(self, request, client_address) -> None:
        self._request_semaphore.acquire()
        threading.Thread(
            target=self.process_request_thread,
            args=(request, client_address),
            daemon=self.daemon_threads,
        ).start()


def _configure_tls(server: ThreadingHTTPServer, *, tls_cert: Path, tls_key: Path, tls_client_ca: Path | None = None) -> None:
    context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
    if tls_client_ca:
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=tls_client_ca)
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.tls_enabled = True  # type: ignore[attr-defined]
    server.mtls_enabled = bool(tls_client_ca)  # type: ignore[attr-defined]


def default_ui_dir() -> Path | None:
    """Where the built operator console lives, or None if it has not been built.

    `SHIELD_UI_DIR` wins, so an image can relocate the build. Otherwise this walks up from this
    module to the repo root and looks for `ui/dist` -- the output of `npm run build`, which the
    Render buildCommand already produces. Returns None rather than raising: a backend with no
    built UI must still start and serve the API.
    """
    override = os.getenv("SHIELD_UI_DIR")
    if override:
        candidate = Path(override).expanduser()
        return candidate.resolve() if (candidate / "index.html").is_file() else None
    repo_root = Path(__file__).resolve().parent.parent.parent
    candidate = repo_root / "ui" / "dist"
    if (candidate / "index.html").is_file():
        return candidate.resolve()
    if "site-packages" in str(Path(__file__).resolve()):
        dev_candidate = Path.home() / "Projects" / "xibalba-shield" / "ui" / "dist"
        if (dev_candidate / "index.html").is_file():
            return dev_candidate.resolve()
    return None


def run_server(
    *,
    host: str,
    port: int,
    db_path: Path,
    admin_token: str,
    public_base_url: str = "",
    allowed_origin: str = "",
    tls_cert: Path | None = None,
    tls_key: Path | None = None,
    tls_client_ca: Path | None = None,
    tls_port: int | None = None,
    dev_disable_admin_auth: bool = False,
    oidc_client: OIDCClient | None = None,
    auth_secret: str = "",
    ui_dir: Path | None = None,
    supabase_verifier: SupabaseAuthVerifier | None = None,
    auth0_verifier: Auth0Verifier | None = None,
) -> ThreadingHTTPServer:
    if bool(tls_cert) != bool(tls_key):
        raise ValueError("TLS requires both --tls-cert and --tls-key")
    if tls_client_ca and not tls_cert:
        raise ValueError("TLS client CA requires server TLS certificate and key")
    if dev_disable_admin_auth:
        try:
            loopback_host = host == "localhost" or ipaddress.ip_address(host).is_loopback
        except ValueError:
            loopback_host = False
        if not loopback_host:
            raise ValueError("development auth bypass requires a loopback host")
    dsn = get_configured_dsn()
    if dsn:
        try:
            restore_database(dsn, db_path)
        except Exception as exc:  # noqa: BLE001
            print(f"shield-backend: warning: failed to restore database from Supabase: {exc}", file=sys.stderr)
    store = ShieldStore(db_path)
    if dsn:
        try:
            start_periodic_checkpoint(dsn, db_path, interval=30.0)
        except Exception as exc:  # noqa: BLE001
            print(f"shield-backend: warning: failed to start Supabase checkpoint worker: {exc}", file=sys.stderr)
    resolved_ui_dir = ui_dir if ui_dir is not None else default_ui_dir()
    handler = make_handler(
        store=store,
        admin_token=admin_token,
        public_base_url=public_base_url,
        allowed_origin=allowed_origin,
        dev_disable_admin_auth=dev_disable_admin_auth,
        oidc_client=oidc_client,
        auth_secret=auth_secret,
        ui_dir=resolved_ui_dir,
        supabase_verifier=supabase_verifier,
        auth0_verifier=auth0_verifier,
    )
    server = _BoundedThreadingHTTPServer((host, port), handler)
    server.ui_dir_in_use = resolved_ui_dir  # type: ignore[attr-defined]
    if tls_port is not None:
        if not tls_cert or not tls_key:
            raise ValueError("--tls-port requires both --tls-cert and --tls-key")
        tls_server = _BoundedThreadingHTTPServer((host, tls_port), handler)
        _configure_tls(tls_server, tls_cert=tls_cert, tls_key=tls_key, tls_client_ca=tls_client_ca)
        server.tls_server = tls_server  # type: ignore[attr-defined]
        server.tls_enabled = False  # type: ignore[attr-defined]
        server.mtls_enabled = False  # type: ignore[attr-defined]
    elif tls_cert and tls_key:
        _configure_tls(server, tls_cert=tls_cert, tls_key=tls_key, tls_client_ca=tls_client_ca)
        server.tls_server = None  # type: ignore[attr-defined]
    else:
        server.tls_enabled = False  # type: ignore[attr-defined]
        server.mtls_enabled = False  # type: ignore[attr-defined]
        server.tls_server = None  # type: ignore[attr-defined]
    server.store = store  # type: ignore[attr-defined]
    return server


class BackgroundServer:
    def __init__(self, httpd: ThreadingHTTPServer) -> None:
        self._httpd = httpd
        self.server_address = httpd.server_address
        self._thread: threading.Thread | None = None

    def start_background(self) -> threading.Thread:
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self._thread

    def shutdown(self) -> None:
        self._httpd.shutdown()
        self._httpd.server_close()

    def server_close(self) -> None:
        pass


def make_server(
    store: ShieldStore,
    admin_token: str | None = None,
    host: str = "127.0.0.1",
    port: int = 0,
    **kwargs: Any,
) -> BackgroundServer:
    handler = make_handler(store=store, admin_token=admin_token, **kwargs)
    httpd = ThreadingHTTPServer((host, port), handler)
    return BackgroundServer(httpd)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shield-backend")
    parser.add_argument("--host", default=os.getenv("HOST") or os.getenv("SHIELD_BACKEND_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("PORT") or os.getenv("SHIELD_BACKEND_PORT", "8765")))
    parser.add_argument("--db-path", type=Path, default=Path(os.getenv("SHIELD_BACKEND_DB", str(DEFAULT_DB_PATH))))
    parser.add_argument(
        "--ui-dir",
        type=Path,
        default=None,
        help="directory holding the built operator console (defaults to ui/dist, or $SHIELD_UI_DIR)",
    )
    parser.add_argument("--admin-token", default=os.getenv("SHIELD_BACKEND_TOKEN", ""))
    parser.add_argument("--admin-token-file", type=Path, default=Path(os.getenv("SHIELD_BACKEND_TOKEN_FILE", str(Path.home() / ".xibalba-shield" / "backend-admin.token"))))
    parser.add_argument("--dev-disable-auth", action="store_true", default=os.getenv("SHIELD_DEV_DISABLE_AUTH", "").strip().lower() in {"1", "true", "yes", "on"}, help="disable admin bearer auth for loopback-only development")
    parser.add_argument("--public-base-url", default=os.getenv("SHIELD_PUBLIC_BASE_URL", ""))
    parser.add_argument("--allowed-origin", default=os.getenv("SHIELD_BACKEND_ALLOWED_ORIGIN", ""), help="exact CORS origin for browser callers (default: same-origin only; never use * with credentials)")
    parser.add_argument("--tls-cert", type=Path, default=os.getenv("SHIELD_BACKEND_TLS_CERT") or None, help="PEM server certificate; must be paired with --tls-key")
    parser.add_argument("--tls-key", type=Path, default=os.getenv("SHIELD_BACKEND_TLS_KEY") or None, help="PEM private key; must be paired with --tls-cert")
    parser.add_argument("--tls-client-ca", type=Path, default=os.getenv("SHIELD_BACKEND_TLS_CLIENT_CA") or None, help="CA bundle for required mutual TLS client certificates")
    parser.add_argument("--tls-port", type=int, default=int(os.getenv("SHIELD_BACKEND_TLS_PORT", "0")) or None, help="Dedicated HTTPS/mTLS listener port; leaves the primary HTTP listener unchanged")
    args = parser.parse_args(argv)

    if not args.admin_token and not args.dev_disable_auth:
        try:
            args.admin_token, created = load_or_create_admin_token(args.admin_token_file)
        except (OSError, ValueError) as exc:
            parser.error(f"cannot load or create admin token: {exc}")
        state = "generated" if created else "loaded"
        print(f"shield-backend: {state} persistent admin token at {args.admin_token_file} (value not printed)", file=sys.stderr)

    server = run_server(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        admin_token=args.admin_token,
        allowed_origin=args.allowed_origin,
        public_base_url=args.public_base_url,
        tls_cert=args.tls_cert,
        tls_key=args.tls_key,
        tls_client_ca=args.tls_client_ca,
        tls_port=args.tls_port,
        dev_disable_admin_auth=args.dev_disable_auth,
        ui_dir=args.ui_dir,
    )
    serving_ui = getattr(server, "ui_dir_in_use", None)
    if serving_ui is None:
        print(
            "shield-backend: no built operator console found; serving the built-in fallback "
            "console. Run `npm run build` in ui/ (or set SHIELD_UI_DIR) to serve the real UI.",
            file=sys.stderr,
        )
    else:
        print(f"shield-backend: serving operator console from {serving_ui}", file=sys.stderr)
    scheme = "https" if getattr(server, "tls_enabled", False) else "http"
    mode = " with mTLS" if getattr(server, "mtls_enabled", False) else ""
    print(f"shield-backend listening on {scheme}://{args.host}:{server.server_port}{mode}")
    if args.dev_disable_auth:
        print("shield-backend: WARNING admin authentication is disabled for loopback development", file=sys.stderr)
    tls_server = getattr(server, "tls_server", None)
    tls_thread = None
    if tls_server is not None:
        tls_thread = threading.Thread(target=tls_server.serve_forever, name="shield-backend-tls", daemon=True)
        tls_thread.start()
        print(f"shield-backend TLS listener on https://{args.host}:{tls_server.server_port}{' with mTLS' if getattr(tls_server, 'mtls_enabled', False) else ''}")
    retention_stop = threading.Event()
    retention_days = max(1, int(os.environ.get("SHIELD_TELEMETRY_RETENTION_DAYS", "1")))
    server.store.prune_telemetry(max_age_days=retention_days, limit=1000)  # type: ignore[attr-defined]

    def retain_telemetry() -> None:
        while not retention_stop.wait(3600):
            try:
                server.store.prune_telemetry(max_age_days=retention_days, limit=1000)  # type: ignore[attr-defined]
            except Exception as exc:  # noqa: BLE001 - retention must not take down policy service
                print(f"shield telemetry retention pass failed: {exc}", file=sys.stderr)

    retention_thread = threading.Thread(target=retain_telemetry, name="shield-telemetry-retention", daemon=True)
    retention_thread.start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nshield-backend stopping")
    finally:
        retention_stop.set()
        retention_thread.join(timeout=2)
        if tls_server is not None:
            tls_server.shutdown()
            tls_server.server_close()
            if tls_thread is not None:
                tls_thread.join(timeout=2)
        server.store.close()  # type: ignore[attr-defined]
        server.server_close()
    return 0


def _console_html() -> str:
    """Minimal dark-mode fallback console when ui/dist is not present."""
    return """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Xibalba Shield</title>
  <style>
    :root { color-scheme: dark; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
    body { margin: 0; background: #080c14; color: #f1f5f9; padding: 24px; font-size: 14px; }
    header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
    h1 { margin: 0; font-size: 20px; font-weight: 700; color: #38bdf8; }
    .badge { font-size: 11px; padding: 4px 8px; border-radius: 4px; background: #1e293b; color: #94a3b8; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 16px; margin-bottom: 24px; }
    .card { background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 16px; }
    .card h2 { margin: 0 0 12px 0; font-size: 14px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
    pre { background: #060911; border: 1px solid #1e293b; border-radius: 4px; padding: 12px; font-family: monospace; font-size: 12px; overflow-x: auto; color: #cbd5e1; }
    a { color: #38bdf8; text-decoration: none; }
    a:hover { text-decoration: underline; }
  </style>
</head>
<body>
  <header>
    <h1>Xibalba Shield</h1>
    <span class="badge">DAEMON ACTIVE</span>
  </header>
  <p style="color: #94a3b8; margin-bottom: 24px;">
    The modern React operator console is served from <code>ui/dist</code>. For the production UI, visit <a href="https://xibalba-shield.onrender.com/">xibalba-shield.onrender.com</a>.
  </p>
  <div class="grid">
    <div class="card">
      <h2>Latest Decisions</h2>
      <pre id="decisions">Loading decisions from /api/shield/decisions...</pre>
    </div>
    <div class="card">
      <h2>Device Health &amp; Exporter Status</h2>
      <pre id="exporterStatus">Loading exporter status...</pre>
    </div>
    <div class="card">
      <h2>Containment Outcomes</h2>
      <pre id="containmentOutcomes">Loading containment outcomes...</pre>
    </div>
    <div class="card">
      <h2>Vulnerability Remediation Plans (Read-Only)</h2>
      <pre id="remediationPlans">Loading remediation plans from /api/shield/remediation/plans...</pre>
    </div>
  </div>
  <script>
    async function loadRemediationPlans() {
      try {
        const res = await fetch('/api/shield/remediation/plans?tenant_id=default');
        const data = await res.json();
        document.getElementById('remediationPlans').textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        document.getElementById('remediationPlans').textContent = 'Error: ' + e.message;
      }
    }
    async function loadExporterStatus() {
      try {
        const res = await fetch('/api/shield/exporter-status');
        const data = await res.json();
        const preflight = data.did_preflight || 'unknown';
        document.getElementById('exporterStatus').textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        document.getElementById('exporterStatus').textContent = 'Error: ' + e.message;
      }
    }
    async function loadContainmentOutcomes() {
      try {
        const res = await fetch('/api/shield/enforcement-outcomes');
        const data = await res.json();
        document.getElementById('containmentOutcomes').textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        document.getElementById('containmentOutcomes').textContent = 'Error: ' + e.message;
      }
    }
    async function loadDecisions() {
      try {
        const res = await fetch('/api/shield/decisions');
        const data = await res.json();
        document.getElementById('decisions').textContent = JSON.stringify(data, null, 2);
      } catch (e) {
        document.getElementById('decisions').textContent = 'Error: ' + e.message;
      }
    }
    loadExporterStatus();
    loadContainmentOutcomes();
    loadDecisions();
    loadRemediationPlans();
  </script>
</body>
</html>"""


if __name__ == "__main__":
    raise SystemExit(main())
