"""Standard A2A Agent Card (`/.well-known/agent.json`) and suite negotiation.

Supports Ed25519 by default for zero-dependency thin-client compatibility,
with automatic capability-based upgrade to ``hybrid-ed25519-ml-dsa-65``
when both endpoints support it and post-quantum mode is preferred or required.
"""

from __future__ import annotations

from typing import Any, Sequence

from .envelope import A2A_CANONICALIZATION, A2A_PROTOCOL, A2A_VERSION
from .schemas import SUPPORTED_TASK_TYPES

DEFAULT_CRYPTO_SUITE = "ed25519"
PQ_HYBRID_SUITE = "hybrid-ed25519-ml-dsa-65"
DEFAULT_SUPPORTED_SUITES: tuple[str, ...] = (DEFAULT_CRYPTO_SUITE, PQ_HYBRID_SUITE)


def build_agent_card(
    *,
    agent_id: str,
    name: str,
    description: str,
    did: str,
    endpoint_url: str,
    public_key_multibase: str | None = None,
    supported_suites: Sequence[str] = DEFAULT_SUPPORTED_SUITES,
    default_suite: str = DEFAULT_CRYPTO_SUITE,
    task_types: Sequence[str] = SUPPORTED_TASK_TYPES,
    capabilities: Sequence[str] = (),
) -> dict[str, Any]:
    """Build an A2A Agent Card document suitable for ``/.well-known/agent.json``."""
    suites = list(dict.fromkeys(str(s) for s in supported_suites if str(s).strip()))
    if default_suite not in suites:
        suites.insert(0, default_suite)

    card: dict[str, Any] = {
        "schema": "xibalba.a2a.agent-card.v1",
        "protocol": A2A_PROTOCOL,
        "version": A2A_VERSION,
        "canonicalization": A2A_CANONICALIZATION,
        "agent_id": agent_id,
        "name": name,
        "description": description,
        "did": did,
        "url": endpoint_url.rstrip("/"),
        "endpoints": {
            "messages": f"{endpoint_url.rstrip('/')}/api/a2a/messages",
            "inbox": f"{endpoint_url.rstrip('/')}/api/a2a/inbox",
            "talk": f"{endpoint_url.rstrip('/')}/api/shield/agent0/talk",
        },
        "crypto": {
            "default_suite": default_suite,
            "supported_suites": suites,
            "public_key_multibase": public_key_multibase,
        },
        "task_types": list(task_types),
        "capabilities": list(capabilities),
        "transport": {
            "model": "device-dials-out",
            "inbound_required": False,
        },
    }
    return card


def negotiate_crypto_suite(
    local_suites: Sequence[str],
    remote_card: dict[str, Any],
    *,
    prefer_post_quantum: bool = False,
) -> str | None:
    """Select a mutually supported A2A cryptographic suite.

    Returns ``None`` if no common suite exists (fail-closed).
    When ``prefer_post_quantum=True``, selects ``hybrid-ed25519-ml-dsa-65``
    if both peers support it; otherwise defaults to ``ed25519`` when mutually
    supported, falling back to the first common suite in ``local_suites`` order.
    """
    crypto = remote_card.get("crypto")
    if not isinstance(crypto, dict):
        return None
    remote_raw = crypto.get("supported_suites")
    if not isinstance(remote_raw, list):
        return None
    remote_set = {str(s) for s in remote_raw if isinstance(s, str)}
    common = [s for s in local_suites if s in remote_set]
    if not common:
        return None
    if prefer_post_quantum and PQ_HYBRID_SUITE in common:
        return PQ_HYBRID_SUITE
    if not prefer_post_quantum and DEFAULT_CRYPTO_SUITE in common:
        return DEFAULT_CRYPTO_SUITE
    return common[0]
