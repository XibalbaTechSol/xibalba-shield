"""PKCE generation and HMAC-signed OAuth state for the Auth0 code flow.

The Auth0 verifier itself lives in the shared ``xibalba_auth0`` package;
this module only carries the per-flow CSRF/replay protection state that
Shield's backend signs itself (it must not round-trip through the client
unsigned). Formerly part of oidc.py, which also contained direct-Google
OIDC and GitHub OAuth clients — deleted when Auth0 became the only broker.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any


class OAuthError(RuntimeError):
    """Raised when OAuth state validation fails."""


def generate_pkce() -> tuple[str, str]:
    """Generate a high-entropy PKCE code_verifier and code_challenge (S256). RFC 7636."""
    code_verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    code_challenge = base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")
    return code_verifier, code_challenge


def sign_oauth_state(
    secret: bytes | str,
    *,
    provider: str = "auth0",
    code_verifier: str,
    redirect_uri: str = "",
    tenant_id: str = "",
    nonce: str = "",
    next_url: str = "",
    ttl_seconds: int = 600,
) -> str:
    """Pack and sign an HMAC-SHA256 state string to protect against CSRF and replay attacks."""
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    now = int(time.time())
    payload = {
        "p": provider,
        "v": code_verifier,
        "r": redirect_uri,
        "ten": tenant_id,
        "nonce": nonce,
        "next": next_url,
        "t": now,
        "exp": now + ttl_seconds,
        "n": secrets.token_hex(16),
    }
    raw_json = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = hmac.new(secret_bytes, raw_json, hashlib.sha256).digest()
    p_b64 = base64.urlsafe_b64encode(raw_json).decode("ascii").rstrip("=")
    s_b64 = base64.urlsafe_b64encode(sig).decode("ascii").rstrip("=")
    return f"{p_b64}.{s_b64}"


def verify_oauth_state(
    secret: bytes | str,
    state_token: str,
    expected_provider: str = "auth0",
) -> dict[str, Any]:
    """Verify state token signature, expiration, and provider binding."""
    if not state_token or not secret:
        raise OAuthError("State token and secret are required")
    secret_bytes = secret.encode("utf-8") if isinstance(secret, str) else secret
    parts = state_token.split(".")
    if len(parts) != 2:
        raise OAuthError("Malformed OAuth state token")
    p_b64, s_b64 = parts
    try:
        p_padding = "=" * (-len(p_b64) % 4)
        raw_json = base64.urlsafe_b64decode(p_b64 + p_padding)
        s_padding = "=" * (-len(s_b64) % 4)
        expected_sig = base64.urlsafe_b64decode(s_b64 + s_padding)
    except Exception as exc:
        raise OAuthError("Invalid base64 encoding in state token") from exc

    actual_sig = hmac.new(secret_bytes, raw_json, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_sig, expected_sig):
        raise OAuthError("Invalid or tampered OAuth state signature")

    try:
        payload = json.loads(raw_json.decode("utf-8"))
    except Exception as exc:
        raise OAuthError("Invalid JSON in OAuth state") from exc

    if payload.get("p") != expected_provider:
        raise OAuthError(f"OAuth state provider mismatch: expected {expected_provider}, got {payload.get('p')}")

    now = int(time.time())
    if payload.get("exp", 0) < now:
        raise OAuthError("OAuth state has expired; please restart the sign-in flow")

    return payload
