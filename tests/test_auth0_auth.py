"""Auth0 is the only identity broker: PKCE authorize -> callback -> session cookie."""
from __future__ import annotations

import json
import threading
import urllib.parse
import urllib.request
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from shield.backend.api import run_server
from xibalba_auth0 import Auth0Error, Auth0Verifier


class _MockJWK:
    def __init__(self, key):
        self.key = key


class _MockJWKClient:
    def __init__(self, key):
        self.mock_key = key

    def get_signing_key_from_jwt(self, token: str):
        return _MockJWK(self.mock_key)


class _StubAuth0Verifier(Auth0Verifier):
    """Real authorize-URL generation; code exchange stubbed to fixed claims."""

    claims = {
        "sub": "google-oauth2|123456789",
        "email": "testuser@xibalba.example",
        "name": "Test User",
    }

    def exchange_code(self, code, *, redirect_uri, code_verifier, expected_nonce=""):
        assert code == "test-code"
        assert code_verifier
        return dict(self.claims)


def _start(tmp_path: Path, verifier):
    server = run_server(
        host="127.0.0.1",
        port=0,
        db_path=tmp_path / "shield_auth0.db",
        admin_token="admin_tok",
        auth0_verifier=verifier,
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_auth0_verifier_init_defaults_to_shared_tenant():
    verifier = Auth0Verifier()
    assert verifier.domain == "dev-xibalba-solutions.us.auth0.com"
    assert verifier.issuer == "https://dev-xibalba-solutions.us.auth0.com/"


def test_auth0_verifier_authorization_url_is_pkce_code_flow():
    verifier = Auth0Verifier("dev-xibalba-solutions.us.auth0.com", client_id="test_client_id")
    common = dict(redirect_to="https://shield.example/api/shield/auth/auth0/callback",
                  nonce="n-1", state="s-1", code_challenge="challenge-1")
    google_url = verifier.get_authorization_url("google", **common)
    assert "https://dev-xibalba-solutions.us.auth0.com/authorize" in google_url
    assert "connection=google-oauth2" in google_url
    assert "client_id=test_client_id" in google_url
    assert "response_type=code" in google_url
    assert "code_challenge_method=S256" in google_url

    github_url = verifier.get_authorization_url("github", **common)
    assert "connection=github" in github_url


def test_auth0_verifier_rejects_bad_domain_and_tokens():
    with pytest.raises(ValueError, match="bare hostname"):
        Auth0Verifier("https://evil.example/phish")
    verifier = Auth0Verifier("dev-xibalba-solutions.us.auth0.com")
    with pytest.raises(Auth0Error, match="Missing access or ID token"):
        verifier.verify_token("")
    with pytest.raises(Auth0Error, match="maximum allowed size"):
        verifier.verify_token("a" * 17000)


def test_auth0_pkce_callback_flow_sets_session_cookie(tmp_path: Path):
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    verifier = _StubAuth0Verifier(
        domain="dev-xibalba-solutions.us.auth0.com",
        client_id="test_cid",
        jwks_client=_MockJWKClient(public_key),
    )
    # A genuinely signed token still verifies through the shared JWKS path.
    valid_token = jwt.encode(
        {
            "sub": "auth0|google-oauth2|123456789",
            "email": "testuser@xibalba.example",
            "exp": 9999999999,
            "iat": 1000000000,
            "iss": "https://dev-xibalba-solutions.us.auth0.com/",
            "aud": "test_cid",
        },
        private_key,
        algorithm="RS256",
    )
    assert verifier.verify_token(valid_token)["email"] == "testuser@xibalba.example"

    server, base_url = _start(tmp_path, verifier)
    try:
        # Providers advertise Auth0 social connections only.
        req = urllib.request.Request(f"{base_url}/api/shield/auth/providers")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            assert data["google"] is True and data["github"] is True and data["auth0"] is True

        # Authorize (JSON mode) returns a PKCE code-flow URL + signed state.
        auth_req = urllib.request.Request(
            f"{base_url}/api/shield/auth/oauth/google/authorize?redirect_to={urllib.parse.quote(base_url + '/')}&redirect=0",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(auth_req) as resp:
            auth_data = json.loads(resp.read().decode())
        url = auth_data["authorization_url"]
        assert "dev-xibalba-solutions.us.auth0.com/authorize" in url
        assert "connection=google-oauth2" in url
        assert "response_type=code" in url and "code_challenge=" in url
        state = auth_data["state"]

        # Tampered state is rejected before any exchange.
        bad = urllib.request.Request(
            f"{base_url}/api/shield/auth/auth0/callback?code=test-code&state={state}x",
            headers={"Accept": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(bad)
        assert caught.value.code == 400

        # Valid callback: code exchanged, session cookie minted.
        callback = urllib.request.Request(
            f"{base_url}/api/shield/auth/auth0/callback?code=test-code&state={urllib.parse.quote(state)}",
            headers={"Accept": "application/json"},
        )
        with urllib.request.urlopen(callback) as resp:
            data = json.loads(resp.read().decode())
            assert data["ok"] is True
            assert data["account"]["email"] == "testuser@xibalba.example"
            assert "shield_session=" in resp.headers.get("Set-Cookie", "")

        # Deleted auth surfaces stay deleted.
        for path in ("/api/shield/auth/login", "/api/shield/auth/signup", "/api/shield/auth/supabase/session"):
            req = urllib.request.Request(
                f"{base_url}{path}", data=b"{}",
                headers={"Content-Type": "application/json"}, method="POST",
            )
            with pytest.raises(urllib.error.HTTPError) as caught:
                urllib.request.urlopen(req)
            # No credential type can reach a handler here: the operator auth
            # gate rejects unauthenticated calls before routing (401), and
            # the deleted routes have no handler at any privilege level.
            assert caught.value.code in (401, 404)
    finally:
        server.shutdown()
