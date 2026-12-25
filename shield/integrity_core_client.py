"""Resilient client for live Integrity Core components deployed on Render.

Shared by both Shield HTTP surfaces:
  - Cloud control plane (``shield/backend/api.py``):
      ``GET /api/shield/integrity-core/status``
      ``GET /api/shield/integrity-core/agent/<did>``
  - Local device cockpit (``shield/local_api.py``):
      ``GET /local/integrity-core/status``
      ``GET /local/integrity-core/agent/<did>``

Design rules:
  - Always URL-encode DID path segments (``quote(did, safe="")``).
  - Never crash on HTML error responses and never leak raw HTML upstream bodies.
  - Classify Render edge / lifecycle responses explicitly:
      * ``online``       - HTTP 200 with valid JSON (or text ``"ok"`` for ``/healthz``)
      * ``rate_limited`` - HTTP 429 or Cloudflare challenge HTML
      * ``suspended``    - HTTP 503 with ``"Service Suspended"``
      * ``auth_required``- HTTP 401 / 403
      * ``offline``      - network error, timeout, or other non-2xx status
  - Cache responses in-memory (60s for status/snapshot, 30s for per-agent detail)
    so operator UI tab switching does not burst Render free-tier services.
  - Never fabricate hashes, AIS scores, or healthy status stubs on failure.
"""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from typing import Any, Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

DEFAULT_ORACLE_URL = "https://integrity-oracle.onrender.com"
DEFAULT_BCC_URL = "https://bcc-middleware.onrender.com"
DEFAULT_TIMEOUT_SECONDS = 6.0
STATUS_CACHE_TTL_SECONDS = 60.0
AGENT_CACHE_TTL_SECONDS = 30.0
MAX_BODY_BYTES = 512 * 1024

_CACHE_LOCK = threading.Lock()
_CACHE: dict[tuple[str, ...], tuple[float, dict[str, Any]]] = {}


def clear_cache() -> None:
    """Clear the in-memory upstream cache (used by tests and manual refreshes)."""
    with _CACHE_LOCK:
        _CACHE.clear()


def oracle_base_url(explicit: str | None = None) -> str:
    raw = (
        explicit
        or os.environ.get("INTEGRITY_ORACLE_URL")
        or os.environ.get("XIBALBA_ORACLE_URL")
        or os.environ.get("ORACLE_URL")
        or DEFAULT_ORACLE_URL
    )
    return raw.strip().rstrip("/")


def bcc_base_url(explicit: str | None = None) -> str:
    raw = (
        explicit
        or os.environ.get("BCC_MIDDLEWARE_URL")
        or os.environ.get("INTEGRITY_BCC_URL")
        or DEFAULT_BCC_URL
    )
    return raw.strip().rstrip("/")


def encode_did(did: str) -> str:
    """Strictly percent-encode a DID for URL path segments."""
    return quote(str(did or "").strip(), safe="")


@dataclass(frozen=True)
class UpstreamResult:
    state: str
    ok: bool
    http_status: int | None
    latency_ms: int | None
    url: str
    data: Any = None
    detail: str | None = None

    def to_meta(self) -> dict[str, Any]:
        return {
            "state": self.state,
            "ok": self.ok,
            "http_status": self.http_status,
            "latency_ms": self.latency_ms,
            "url": self.url,
            "detail": self.detail,
        }


def _looks_like_cloudflare_challenge(body_text: str) -> bool:
    lower = body_text[:2048].lower()
    return (
        "just a moment" in lower
        or "challenges.cloudflare.com" in lower
        or "cf-browser-verification" in lower
    )


def _looks_like_render_suspended(body_text: str) -> bool:
    lower = body_text[:2048].lower()
    return "service suspended" in lower or "this service has been suspended" in lower


def classify_http_response(
    url: str,
    status_code: int,
    content_type: str,
    body_bytes: bytes,
    latency_ms: int | None,
    *,
    allow_plain_ok: bool = False,
) -> UpstreamResult:
    """Classify an upstream HTTP response without leaking raw HTML."""
    ct = (content_type or "").lower()
    text = body_bytes[:MAX_BODY_BYTES].decode("utf-8", errors="replace")

    if status_code == 429 or _looks_like_cloudflare_challenge(text):
        return UpstreamResult(
            state="rate_limited",
            ok=False,
            http_status=status_code,
            latency_ms=latency_ms,
            url=url,
            detail="Upstream edge rate-limited (HTTP 429)"
            if status_code == 429
            else f"Upstream edge challenge received (HTTP {status_code})",
        )

    if status_code == 503 and _looks_like_render_suspended(text):
        return UpstreamResult(
            state="suspended",
            ok=False,
            http_status=status_code,
            latency_ms=latency_ms,
            url=url,
            detail="Render service suspended (HTTP 503)",
        )

    if status_code in (401, 403):
        return UpstreamResult(
            state="auth_required",
            ok=False,
            http_status=status_code,
            latency_ms=latency_ms,
            url=url,
            detail=f"Authentication required (HTTP {status_code})",
        )

    if status_code == 404:
        return UpstreamResult(
            state="not_found",
            ok=False,
            http_status=status_code,
            latency_ms=latency_ms,
            url=url,
            detail="Resource not found (HTTP 404)",
        )

    if 200 <= status_code < 300:
        if allow_plain_ok and text.strip().lower() == "ok" and "json" not in ct:
            return UpstreamResult(
                state="online",
                ok=True,
                http_status=status_code,
                latency_ms=latency_ms,
                url=url,
                data={"status": "ok"},
            )
        if "html" in ct and "json" not in ct:
            return UpstreamResult(
                state="offline",
                ok=False,
                http_status=status_code,
                latency_ms=latency_ms,
                url=url,
                detail="Upstream returned HTML instead of JSON",
            )
        try:
            parsed = json.loads(text) if text.strip() else {}
        except ValueError:
            return UpstreamResult(
                state="offline",
                ok=False,
                http_status=status_code,
                latency_ms=latency_ms,
                url=url,
                detail="Upstream returned invalid JSON",
            )
        return UpstreamResult(
            state="online",
            ok=True,
            http_status=status_code,
            latency_ms=latency_ms,
            url=url,
            data=parsed,
        )

    return UpstreamResult(
        state="offline",
        ok=False,
        http_status=status_code,
        latency_ms=latency_ms,
        url=url,
        detail=f"Upstream returned HTTP {status_code}",
    )


def _default_fetch(url: str, timeout: float, allow_plain_ok: bool) -> UpstreamResult:
    req = Request(
        url,
        headers={
            "Accept": "application/json, text/plain;q=0.5",
            "User-Agent": "xibalba-shield-core-client/0.7",
        },
        method="GET",
    )
    started = time.monotonic()
    try:
        with urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_BODY_BYTES)
            latency_ms = int((time.monotonic() - started) * 1000)
            return classify_http_response(
                url,
                int(resp.status),
                resp.headers.get("Content-Type", ""),
                raw,
                latency_ms,
                allow_plain_ok=allow_plain_ok,
            )
    except HTTPError as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        try:
            raw = exc.read(MAX_BODY_BYTES)
        except Exception:
            raw = b""
        ct = exc.headers.get("Content-Type", "") if exc.headers else ""
        return classify_http_response(
            url,
            int(exc.code),
            ct,
            raw,
            latency_ms,
            allow_plain_ok=allow_plain_ok,
        )
    except (URLError, TimeoutError, OSError) as exc:
        latency_ms = int((time.monotonic() - started) * 1000)
        reason = getattr(exc, "reason", None) or str(exc) or "connection failed"
        return UpstreamResult(
            state="offline",
            ok=False,
            http_status=None,
            latency_ms=latency_ms,
            url=url,
            detail=str(reason)[:160],
        )


def _get_cached(key: tuple[str, ...], ttl: float) -> dict[str, Any] | None:
    now = time.monotonic()
    with _CACHE_LOCK:
        entry = _CACHE.get(key)
        if entry is None:
            return None
        expires_at, payload = entry
        if now >= expires_at:
            _CACHE.pop(key, None)
            return None
        return dict(payload)


def _set_cached(key: tuple[str, ...], ttl: float, payload: dict[str, Any]) -> None:
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic() + ttl, dict(payload))


def _worst_state(results: list[UpstreamResult]) -> str:
    if all(r.ok for r in results):
        return "online"
    states = {r.state for r in results if not r.ok}
    for priority in ("suspended", "rate_limited", "auth_required", "offline", "not_found"):
        if priority in states:
            return priority
    return "offline"


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def fetch_integrity_core_status(
    *,
    oracle_url: str | None = None,
    bcc_url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    force_refresh: bool = False,
    fetcher: Callable[[str, float, bool], UpstreamResult] | None = None,
) -> dict[str, Any]:
    """Fetch aggregated live status for Render-deployed Integrity Core services."""
    o_base = oracle_base_url(oracle_url)
    b_base = bcc_base_url(bcc_url)
    cache_key = ("status", o_base, b_base)
    if not force_refresh and fetcher is None:
        cached = _get_cached(cache_key, STATUS_CACHE_TTL_SECONDS)
        if cached is not None:
            return {**cached, "cached": True}

    do_fetch = fetcher or _default_fetch

    tasks: dict[str, tuple[str, bool]] = {
        "oracle_health": (f"{o_base}/healthz", True),
        "oracle_snapshot": (f"{o_base}/v1/agents/snapshot", False),
        "oracle_unregistered": (f"{o_base}/v1/shield/unregistered-agents", False),
        "oracle_leaderboard": (f"{o_base}/v1/leaderboard", False),
        "bcc_health": (f"{b_base}/health", False),
        "bcc_spool": (f"{b_base}/v1/audit/spool/status", False),
        "bcc_receipts": (f"{b_base}/v1/audit/spool/receipts?limit=15", False),
    }

    results: dict[str, UpstreamResult] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {
            name: pool.submit(do_fetch, url, timeout, allow_plain)
            for name, (url, allow_plain) in tasks.items()
        }
        for name, fut in futures.items():
            results[name] = fut.result()

    o_health = results["oracle_health"]
    o_snap = results["oracle_snapshot"]
    o_unreg = results["oracle_unregistered"]
    o_board = results["oracle_leaderboard"]
    b_health = results["bcc_health"]
    b_spool = results["bcc_spool"]
    b_receipts = results["bcc_receipts"]

    snap_data = o_snap.data if o_snap.ok and isinstance(o_snap.data, dict) else None
    snap_agents = snap_data.get("agents") if snap_data and isinstance(snap_data.get("agents"), list) else []
    unreg_list = o_unreg.data if o_unreg.ok and isinstance(o_unreg.data, list) else []
    board_list = o_board.data if o_board.ok and isinstance(o_board.data, list) else []
    bcc_health_data = b_health.data if b_health.ok and isinstance(b_health.data, dict) else None
    bcc_spool_data = b_spool.data if b_spool.ok and isinstance(b_spool.data, dict) else None
    receipt_rows = (
        b_receipts.data.get("receipts", [])
        if b_receipts.ok and isinstance(b_receipts.data, dict) and isinstance(b_receipts.data.get("receipts"), list)
        else []
    )

    oracle_state = o_health.state if o_health.ok else _worst_state([o_health, o_snap])
    if o_health.ok and not o_snap.ok:
        oracle_state = "degraded"
    bcc_state = b_health.state if b_health.ok else _worst_state([b_health, b_spool])
    if b_health.ok and not b_spool.ok:
        bcc_state = "degraded"

    payload: dict[str, Any] = {
        "ontology_version": "0.7.0",
        "generated_at": _now_iso(),
        "cached": False,
        "oracle": {
            "url": o_base,
            "state": oracle_state,
            "ok": o_health.ok,
            "latency_ms": o_health.latency_ms,
            "detail": o_health.detail or (o_snap.detail if not o_snap.ok else None),
            "http_status": o_health.http_status,
            "directory": {
                "ok": o_snap.ok,
                "state": o_snap.state,
                "detail": o_snap.detail,
                "schema_version": snap_data.get("schema_version") if snap_data else None,
                "chain_id": snap_data.get("chain_id") if snap_data else None,
                "block_number": snap_data.get("block_number") if snap_data else None,
                "finalized_block_number": snap_data.get("finalized_block_number") if snap_data else None,
                "finalized_block_hash": snap_data.get("finalized_block_hash") if snap_data else None,
                "finalized": snap_data.get("finalized") if snap_data else None,
                "snapshot_id": snap_data.get("snapshot_id") if snap_data else None,
                "agent_count": len(snap_agents) if snap_data else None,
                "agents": snap_agents[:50],
            },
            "unregistered_agents": unreg_list,
            "unregistered_count": len(unreg_list) if o_unreg.ok else None,
            "leaderboard": board_list[:20],
            "leaderboard_ok": o_board.ok,
        },
        "bcc": {
            "url": b_base,
            "state": bcc_state,
            "ok": b_health.ok,
            "latency_ms": b_health.latency_ms,
            "detail": b_health.detail or (b_spool.detail if not b_spool.ok else None),
            "http_status": b_health.http_status,
            "health": bcc_health_data,
            "spool": bcc_spool_data,
            "spool_state": b_spool.state,
            "receipts": receipt_rows,
            "receipts_state": b_receipts.state,
        },
    }

    if fetcher is None:
        _set_cached(cache_key, STATUS_CACHE_TTL_SECONDS, payload)
    return payload


def fetch_integrity_core_agent(
    did: str,
    *,
    oracle_url: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
    force_refresh: bool = False,
    fetcher: Callable[[str, float, bool], UpstreamResult] | None = None,
) -> dict[str, Any]:
    """Fetch live per-DID Integrity Oracle details (always URL-encoding the DID)."""
    clean_did = str(did or "").strip()
    if not clean_did:
        return {
            "ontology_version": "0.7.0",
            "generated_at": _now_iso(),
            "did": "",
            "state": "not_found",
            "ok": False,
            "detail": "DID is required",
        }

    o_base = oracle_base_url(oracle_url)
    cache_key = ("agent", o_base, clean_did)
    if not force_refresh and fetcher is None:
        cached = _get_cached(cache_key, AGENT_CACHE_TTL_SECONDS)
        if cached is not None:
            return {**cached, "cached": True}

    encoded = encode_did(clean_did)
    do_fetch = fetcher or _default_fetch

    tasks: dict[str, str] = {
        "agent": f"{o_base}/v1/agent/{encoded}",
        "ais": f"{o_base}/v1/agent/{encoded}/ais",
        "verify": f"{o_base}/v1/agent/{encoded}/verify",
        "erc8004": f"{o_base}/v1/agent/{encoded}/erc8004",
        "anchoring_coverage": f"{o_base}/v1/agent/{encoded}/anchoring-coverage",
        "provenance": f"{o_base}/v1/agent/{encoded}/provenance",
    }

    results: dict[str, UpstreamResult] = {}
    with ThreadPoolExecutor(max_workers=4) as pool:
        futures = {
            name: pool.submit(do_fetch, url, timeout, False)
            for name, url in tasks.items()
        }
        for name, fut in futures.items():
            results[name] = fut.result()

    primary = results["agent"]
    any_ok = any(r.ok for r in results.values())
    overall_state = "online" if primary.ok else (
        "degraded" if any_ok else _worst_state(list(results.values()))
    )

    payload: dict[str, Any] = {
        "ontology_version": "0.7.0",
        "generated_at": _now_iso(),
        "cached": False,
        "oracle_url": o_base,
        "did": clean_did,
        "encoded_did": encoded,
        "state": overall_state,
        "ok": primary.ok,
        "detail": primary.detail if not primary.ok else None,
        "agent": primary.data if primary.ok else None,
        "ais": results["ais"].data if results["ais"].ok else None,
        "verify": results["verify"].data if results["verify"].ok else None,
        "erc8004": results["erc8004"].data if results["erc8004"].ok else None,
        "anchoring_coverage": (
            results["anchoring_coverage"].data if results["anchoring_coverage"].ok else None
        ),
        "provenance": results["provenance"].data if results["provenance"].ok else None,
        "sources": {name: res.to_meta() for name, res in results.items()},
    }

    if fetcher is None:
        _set_cached(cache_key, AGENT_CACHE_TTL_SECONDS, payload)
    return payload
