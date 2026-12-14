"""Signed OAuth state + PKCE helpers backing the Auth0 code flow."""
from __future__ import annotations

import pytest

from shield.backend.oauth_state import OAuthError, generate_pkce, sign_oauth_state, verify_oauth_state


def test_pkce_pair_shape():
    verifier, challenge = generate_pkce()
    assert len(verifier) >= 43
    assert challenge and "=" not in challenge
    assert generate_pkce()[0] != verifier


def test_state_roundtrip_carries_flow_fields():
    state = sign_oauth_state(
        "test-secret", provider="auth0", code_verifier="v-1",
        redirect_uri="https://shield.example/api/shield/auth/auth0/callback",
        tenant_id="tenant-a", nonce="n-1", next_url="/dashboard",
    )
    payload = verify_oauth_state("test-secret", state, expected_provider="auth0")
    assert payload["v"] == "v-1"
    assert payload["ten"] == "tenant-a"
    assert payload["nonce"] == "n-1"
    assert payload["next"] == "/dashboard"


def test_state_rejects_tamper_wrong_secret_and_provider():
    state = sign_oauth_state("test-secret", provider="auth0", code_verifier="v-1")
    with pytest.raises(OAuthError, match="signature"):
        verify_oauth_state("test-secret", state + "x", expected_provider="auth0")
    with pytest.raises(OAuthError, match="signature"):
        verify_oauth_state("other-secret", state, expected_provider="auth0")
    with pytest.raises(OAuthError, match="provider mismatch"):
        verify_oauth_state("test-secret", state, expected_provider="google")


def test_state_rejects_expired():
    state = sign_oauth_state("test-secret", provider="auth0", code_verifier="v-1", ttl_seconds=-1)
    with pytest.raises(OAuthError, match="expired"):
        verify_oauth_state("test-secret", state, expected_provider="auth0")
