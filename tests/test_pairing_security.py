"""Security tests for the device-pairing protocol.

Covers the token-leak fix: status polling (including with the short user
code) returns status only, the device token is delivered exactly once via
redemption with proof of possession of a device-held secret (stored hashed
at rest), client TTLs are capped server-side, and callback URLs can never
carry a token or point at a non-loopback host.

The store/api wiring that calls ``shield.backend.pairing_security`` is
tracked separately; the client flow test below drives the real client
against an in-process fake implementing the same protocol functions.
"""
from __future__ import annotations

import hashlib
import io
import json
import socketserver
import sqlite3
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from shield.backend.pairing_security import (
    MAX_PAIRING_TTL_SECONDS,
    PairingRedemptionError,
    capped_ttl_seconds,
    claim_redemption,
    ensure_pairing_security_schema,
    hash_redemption_secret,
    public_pairing_status,
    release_redemption,
    validate_callback_url,
)
from shield.device_pairing import DevicePairingFlow, _LoopbackHandler

SECRET = "device-held-redemption-secret-for-tests"
DEVICE_CODE = "long-device-code-for-tests"
USER_CODE = "SHLD-TEST"


def _pairing_db(tmp_path: Path, *, status: str = "approved", expires_in: int = 600) -> sqlite3.Connection:
    """A device_pairing_requests table in the pre-fix shape (plaintext token column)."""
    conn = sqlite3.connect(tmp_path / "pairing.db")
    conn.row_factory = sqlite3.Row
    conn.execute(
        """
        CREATE TABLE device_pairing_requests (
            id TEXT PRIMARY KEY, user_code TEXT NOT NULL UNIQUE,
            device_id TEXT NOT NULL, device_name TEXT NOT NULL,
            device_type TEXT NOT NULL DEFAULT 'virtual', agent_did TEXT NOT NULL,
            agent_name TEXT NOT NULL DEFAULT 'shield-agent', agent_public_key TEXT,
            callback_url TEXT, created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending', approved_account_id TEXT,
            approved_tenant_id TEXT, issued_device_token TEXT, redeemed_at TEXT
        )
        """
    )
    now = datetime.now(timezone.utc)
    conn.execute(
        "INSERT INTO device_pairing_requests (id, user_code, device_id, device_name,"
        " agent_did, callback_url, created_at, expires_at, status,"
        " approved_account_id, approved_tenant_id, issued_device_token)"
        " VALUES (?, ?, 'dev-1', 'WS', 'did:integrity:x', 'http://127.0.0.1:8436/callback',"
        " ?, ?, ?, 'op@example.com', 'tenant-a', 'legacy-plaintext-token')",
        (
            DEVICE_CODE,
            USER_CODE,
            now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            (now + timedelta(seconds=expires_in)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            status,
        ),
    )
    conn.commit()
    ensure_pairing_security_schema(conn)
    conn.execute(
        "UPDATE device_pairing_requests SET redemption_secret_hash=? WHERE id=?",
        (hash_redemption_secret(SECRET), DEVICE_CODE),
    )
    conn.commit()
    return conn


def test_ttl_is_capped_server_side():
    assert capped_ttl_seconds(10**9) == MAX_PAIRING_TTL_SECONDS
    assert capped_ttl_seconds(MAX_PAIRING_TTL_SECONDS + 1) == MAX_PAIRING_TTL_SECONDS
    assert capped_ttl_seconds(300) == 300
    assert capped_ttl_seconds(1) >= 60
    assert capped_ttl_seconds(0) == MAX_PAIRING_TTL_SECONDS
    assert capped_ttl_seconds(None) == MAX_PAIRING_TTL_SECONDS
    assert capped_ttl_seconds("junk") == MAX_PAIRING_TTL_SECONDS


@pytest.mark.parametrize(
    "url",
    [
        "https://evil.example/callback",
        "http://evil.example/callback",
        "http://127.0.0.1.evil.example/callback",
        "http://user@127.0.0.1:8436/callback",
        "http://127.0.0.1:8436/callback?token=abc",
        "http://127.0.0.1:8436/callback#frag",
        "http://127.0.0.1:8436/other",
        "javascript:alert(1)",
    ],
)
def test_callback_url_rejects_non_loopback_and_token_bearing_urls(url: str):
    with pytest.raises(ValueError):
        validate_callback_url(url)


def test_callback_url_accepts_bare_loopback():
    assert validate_callback_url("http://127.0.0.1:8436/callback") == "http://127.0.0.1:8436/callback"
    assert validate_callback_url("http://localhost/callback") == "http://localhost/callback"
    assert validate_callback_url(None) is None
    assert validate_callback_url("") is None


def test_status_polling_never_leaks_token_or_tenant():
    row = {
        "status": "approved",
        "expires_in": 500,
        "issued_device_token": "should-never-appear",
        "approved_tenant_id": "tenant-a",
        "callback_url": "http://127.0.0.1:8436/callback",
        "redemption_secret_hash": hash_redemption_secret(SECRET),
    }
    for _ in range(3):  # repeated polling changes nothing
        status = public_pairing_status(row)
        assert status["status"] == "approved"
        assert "device_token" not in status
        assert "issued_device_token" not in status
        assert "tenant_id" not in status
        assert "callback_url" not in status
        assert "redemption_secret_hash" not in status
        assert "should-never-appear" not in json.dumps(status)


def test_schema_migration_scrubs_legacy_plaintext_token(tmp_path: Path):
    conn = _pairing_db(tmp_path)
    row = conn.execute("SELECT * FROM device_pairing_requests").fetchone()
    assert row["issued_device_token"] is None
    # The redemption secret is stored only as its hash.
    assert row["redemption_secret_hash"] == hashlib.sha256(SECRET.encode()).hexdigest()
    assert SECRET not in json.dumps(dict(row))


def test_redemption_requires_secret_and_happens_exactly_once(tmp_path: Path):
    conn = _pairing_db(tmp_path)
    with pytest.raises(PairingRedemptionError):
        claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret="wrong-secret")
    # The short user code is not a redemption credential.
    with pytest.raises(PairingRedemptionError):
        claim_redemption(conn, device_code=USER_CODE, redemption_secret=SECRET)

    claimed = claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)
    assert claimed["device_id"] == "dev-1"
    assert claimed["approved_tenant_id"] == "tenant-a"
    assert "issued_device_token" not in claimed
    assert "redemption_secret_hash" not in claimed

    # Replay — even with the correct secret — is refused.
    with pytest.raises(PairingRedemptionError):
        claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)


def test_redemption_refused_before_approval_and_after_expiry(tmp_path: Path):
    conn = _pairing_db(tmp_path, status="pending")
    with pytest.raises(PairingRedemptionError):
        claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)

    expired_dir = tmp_path / "expired"
    expired_dir.mkdir()
    conn = _pairing_db(expired_dir, expires_in=-10)
    with pytest.raises(PairingRedemptionError):
        claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)


def test_release_redemption_allows_retry_after_enrollment_failure(tmp_path: Path):
    conn = _pairing_db(tmp_path)
    claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)
    release_redemption(conn, device_code=DEVICE_CODE)
    claimed = claim_redemption(conn, device_code=DEVICE_CODE, redemption_secret=SECRET)
    assert claimed["status"] == "redeemed"


def test_loopback_callback_ignores_token_parameters():
    _LoopbackHandler.result_holder = {}
    _LoopbackHandler.done_event = threading.Event()
    server = socketserver.TCPServer(("127.0.0.1", 0), _LoopbackHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = (
            f"http://127.0.0.1:{server.server_address[1]}/callback"
            "?token=injected-token&tenant_id=evil-tenant&status=approved"
        )
        with urllib.request.urlopen(url, timeout=5) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()
    assert _LoopbackHandler.result_holder == {"approved": True}


class _FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_client_flow_redeems_token_exactly_once(tmp_path: Path, monkeypatch):
    """Real DevicePairingFlow against the pairing_security protocol functions."""
    conn = _pairing_db(tmp_path, status="pending")
    # Reset the row to a blank slate the fake server will fill at initiation.
    conn.execute("DELETE FROM device_pairing_requests")
    conn.commit()
    sent: list[tuple[str, dict]] = []
    minted: list[str] = []

    def fake_urlopen(req, timeout=None, **_kwargs):
        url = req.full_url
        body = json.loads(req.data.decode()) if req.data else {}
        sent.append((url, body))
        if url.endswith("/pair/request"):
            now = datetime.now(timezone.utc)
            conn.execute(
                "INSERT INTO device_pairing_requests (id, user_code, device_id, device_name,"
                " agent_did, callback_url, created_at, expires_at, status,"
                " approved_tenant_id, redemption_secret_hash)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'approved', 'tenant-a', ?)",
                (
                    DEVICE_CODE, USER_CODE, body["device_id"], body["device_name"],
                    body["agent_did"], body.get("callback_url"),
                    now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                    (now + timedelta(seconds=capped_ttl_seconds(body.get("ttl_seconds"))))
                    .strftime("%Y-%m-%dT%H:%M:%SZ"),
                    body["redemption_secret_hash"],
                ),
            )
            conn.commit()
            payload = {"device_code": DEVICE_CODE, "user_code": USER_CODE, "interval": 0}
        elif url.endswith("/status"):
            row = conn.execute(
                "SELECT * FROM device_pairing_requests WHERE id=?", (DEVICE_CODE,)
            ).fetchone()
            payload = public_pairing_status(dict(row))
            assert "device_token" not in payload
        elif url.endswith("/pair/redeem"):
            try:
                claimed = claim_redemption(
                    conn,
                    device_code=body["device_code"],
                    redemption_secret=body["redemption_secret"],
                )
            except PairingRedemptionError as exc:  # as the API layer would
                raise urllib.error.HTTPError(url, 403, str(exc), None, io.BytesIO(b"{}")) from exc
            minted.append("minted-once-token")
            payload = {
                "status": "redeemed",
                "tenant_id": claimed["approved_tenant_id"],
                "device_token": minted[-1],
                "gate_zone": {"entitlement_keys": ["key-1"]},
            }
        else:  # pragma: no cover
            raise AssertionError(f"unexpected URL {url}")
        return _FakeResponse(json.dumps(payload).encode())

    monkeypatch.setattr("shield.device_pairing.secure_urlopen", fake_urlopen)
    flow = DevicePairingFlow(backend_url="https://backend.invalid", shield_home=tmp_path / "home")
    config = flow.run_pairing(open_browser=False, use_loopback=False, timeout_seconds=30)

    assert config["device_token"] == "minted-once-token"
    assert config["tenant_id"] == "tenant-a"
    assert config["gate_zone"] == {"entitlement_keys": ["key-1"]}
    assert len(minted) == 1

    initiation = next(body for url, body in sent if url.endswith("/pair/request"))
    secret = flow._redemption_secret
    assert secret and secret not in json.dumps(initiation)
    assert initiation["redemption_secret_hash"] == hash_redemption_secret(secret)

    # A second redemption with the same secret is refused server-side.
    with pytest.raises(RuntimeError):
        flow.redeem(DEVICE_CODE)
    assert len(minted) == 1
