"""Tests for hybrid endpoint device pairing and installation."""
from __future__ import annotations

import json
import secrets
import sys
import threading
import time
import urllib.parse
import urllib.request
from http import HTTPStatus
from pathlib import Path
from typing import Any

import pytest

from shield.backend.api import SESSION_COOKIE_NAME, run_server
from shield.backend.store import ShieldStore
from shield.device_pairing import (
    DevicePairingFlow,
    detect_device_id,
    detect_device_type,
    load_or_create_device_did,
)
from shield.cli import main


def test_device_detection():
    device_id = detect_device_id()
    assert isinstance(device_id, str)
    assert len(device_id) > 0

    device_type = detect_device_type()
    assert isinstance(device_type, str)
    assert any(k in device_type.lower() for k in ("real", "physical", "virtual", "container", "wsl", "vm"))


def test_load_or_create_device_did(tmp_path: Path):
    shield_home = tmp_path / ".shield"
    agent_did, pub_b64, kp = load_or_create_device_did(shield_home)

    assert agent_did.startswith("did:integrity:")
    assert len(pub_b64) > 10
    key_path = shield_home / "private_key.pem"
    assert key_path.exists()
    if sys.platform != "win32":
        assert key_path.stat().st_mode & 0o777 == 0o600

    # Running a second time reloads the exact same DID
    agent_did_2, pub_b64_2, kp_2 = load_or_create_device_did(shield_home)
    assert agent_did_2 == agent_did
    assert pub_b64_2 == pub_b64


def test_store_device_pairing_lifecycle(tmp_path: Path):
    db_path = tmp_path / "pairing_test.db"
    store = ShieldStore(str(db_path))

    # 1. Request pairing
    from shield.backend.pairing_security import hash_redemption_secret

    req = store.create_device_pairing_request(
        device_id="test-endpoint-dev-01",
        device_name="Operator Workstation",
        device_type="physical",
        agent_did="did:integrity:abcdef1234567890",
        callback_url="http://127.0.0.1:8436/callback",
        redemption_secret_hash=hash_redemption_secret("device-held-secret"),
        ttl_seconds=10**9,  # must be capped server-side
    )
    assert req["expires_in"] <= 900

    code = req["code"]
    device_code = req["device_code"]
    assert code.startswith("SHLD-")
    assert len(device_code) > 20
    assert req["status"] == "pending"

    # 2. Get pairing by user code
    fetched = store.get_device_pairing_request(code)
    assert fetched is not None
    assert fetched["device_id"] == "test-endpoint-dev-01"
    assert fetched["device_name"] == "Operator Workstation"
    assert fetched["device_type"] == "physical"
    assert fetched["status"] == "pending"

    # 3. Poll status before approval: status only, by either code.
    for poll_code in (code, device_code):
        poll_1 = store.poll_device_pairing_status(poll_code)
        assert poll_1["status"] == "pending"
        assert "device_token" not in poll_1 and "tenant_id" not in poll_1

    # 4. Approve pairing: marks approved, returns NO token, enrolls nothing yet.
    approved = store.approve_device_pairing_request(
        code=code,
        tenant_id="tenant-acme",
        account_id="user@acme.com",
    )
    assert approved["ok"] is True
    assert approved["tenant_id"] == "tenant-acme"
    assert "device_token" not in approved
    assert approved["callback_url"] == "http://127.0.0.1:8436/callback"
    assert store.get_device(tenant_id="tenant-acme", device_id="test-endpoint-dev-01") is None

    # 5. Polling after approval (either code, repeatedly) is status-only.
    for poll_code in (code, device_code, device_code):
        poll_2 = store.poll_device_pairing_status(poll_code)
        assert poll_2["status"] == "approved"
        assert "device_token" not in poll_2 and "tenant_id" not in poll_2

    # Wrong secret / user code cannot redeem.
    from shield.backend.pairing_security import PairingRedemptionError

    with pytest.raises(PairingRedemptionError):
        store.redeem_device_pairing(device_code=device_code, redemption_secret="wrong-secret")
    with pytest.raises(PairingRedemptionError):
        store.redeem_device_pairing(device_code=code, redemption_secret="device-held-secret")

    # 5b. Proof of possession redeems exactly once and mints the token then.
    redeemed = store.redeem_device_pairing(
        device_code=device_code, redemption_secret="device-held-secret"
    )
    assert redeemed["status"] == "redeemed"
    assert redeemed["tenant_id"] == "tenant-acme"
    assert isinstance(redeemed["device_token"], str) and len(redeemed["device_token"]) > 20
    assert redeemed["device_id"] == "test-endpoint-dev-01"
    assert redeemed["agent_did"] == "did:integrity:abcdef1234567890"
    with pytest.raises(PairingRedemptionError):
        store.redeem_device_pairing(device_code=device_code, redemption_secret="device-held-secret")
    assert "device_token" not in store.poll_device_pairing_status(device_code)

    # 6. Verify enrolled device record in store
    dev = store.get_device(tenant_id="tenant-acme", device_id="test-endpoint-dev-01")
    assert dev is not None
    assert dev["tenant_id"] == "tenant-acme"
    assert dev["integrity_agent_id"] == "did:integrity:abcdef1234567890"
    proof = json.loads(dev["binding_proof"])
    assert proof["device_type"] == "physical"
    assert proof["device_confinement"] == "confined_to_endpoint"
    assert proof["device_hmac"] is not None


def test_backend_pairing_endpoints_and_scripts(tmp_path: Path):
    db_path = tmp_path / "backend_pairing.db"
    store = ShieldStore(str(db_path))

    # Pre-create an authenticated operator account + session
    account, session_token = store.authenticate_or_create_oauth_account(
        email="dev.operator@xibalba.io",
        provider="google",
        provider_user_id="google-sub-555",
        display_name="Dev Operator",
    )
    tenant_id = account["tenant_id"]

    admin_token = secrets.token_hex(16)
    server = run_server(
        host="127.0.0.1",
        port=0,
        db_path=db_path,
        admin_token=admin_token,
        auth_secret="test-auth-secret",
    )
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    base_url = f"http://127.0.0.1:{server.server_port}"

    try:
        # 1. Test GET /install.sh
        req = urllib.request.Request(f"{base_url}/install.sh")
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode()
            assert "#!/usr/bin/env bash" in content
            assert "shield install" in content

        # 2. Test GET /install.ps1
        req = urllib.request.Request(f"{base_url}/install.ps1")
        with urllib.request.urlopen(req) as resp:
            content = resp.read().decode()
            assert "PowerShell" in content
            assert "shield install" in content

        # 3. Test POST /api/shield/device/pair/request
        from shield.backend.pairing_security import hash_redemption_secret

        req_body = {
            "device_id": "laptop-thinkpad-x1",
            "device_name": "Alice ThinkPad",
            "device_type": "physical",
            "agent_did": "did:integrity:thinkpad_device_did_001",
            "callback_url": "http://127.0.0.1:8436/callback",
            "redemption_secret_hash": hash_redemption_secret("device-held-secret"),
            "ttl_seconds": 10**9,  # must be capped server-side
        }
        req = urllib.request.Request(
            f"{base_url}/api/shield/device/pair/request",
            data=json.dumps(req_body).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            assert data["ok"] is True
            code = data["code"]
            device_code = data["device_code"]
            assert code.startswith("SHLD-")
            assert "verification_uri" in data
            assert f"code={code}" in data["verification_uri"]

        # 4. Test GET /api/shield/device/pair/{code}: operator-only read
        req = urllib.request.Request(f"{base_url}/api/shield/device/pair/{code}")
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req)
        assert exc_info.value.code == HTTPStatus.UNAUTHORIZED
        req = urllib.request.Request(
            f"{base_url}/api/shield/device/pair/{code}",
            headers={"Cookie": f"{SESSION_COOKIE_NAME}={session_token}"},
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            assert data["code"] == code
            assert data["device_name"] == "Alice ThinkPad"
            assert data["device_type"] == "physical"
            assert data["agent_did"] == "did:integrity:thinkpad_device_did_001"
            assert data["status"] == "pending"

        # 5. Unauthenticated POST approve fails with 401
        req = urllib.request.Request(
            f"{base_url}/api/shield/device/pair/{code}/approve",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(req)
        assert exc_info.value.code == HTTPStatus.UNAUTHORIZED

        # 6. Authenticated POST approve succeeds
        req = urllib.request.Request(
            f"{base_url}/api/shield/device/pair/{code}/approve",
            data=b"{}",
            headers={
                "Content-Type": "application/json",
                "Cookie": f"{SESSION_COOKIE_NAME}={session_token}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            assert data["ok"] is True
            assert data["device_id"] == "laptop-thinkpad-x1"
            assert data["tenant_id"] == tenant_id
            # Approval returns no token; callback is a token-free wake-up only.
            assert "device_token" not in data
            assert data["callback_url"] == "http://127.0.0.1:8436/callback"

        # 7. Polling /status (device code or short user code) returns status
        #    only — never the token, however often it is called.
        for poll_code in (device_code, code, code):
            status_url = f"{base_url}/api/shield/device/pair/{poll_code}/status"
            req = urllib.request.Request(status_url)
            with urllib.request.urlopen(req) as resp:
                data = json.loads(resp.read().decode())
                assert data["status"] == "approved"
                assert "device_token" not in data
                assert "tenant_id" not in data

        # 7b. The device redeems the token exactly once with its secret.
        redeem_req = urllib.request.Request(
            f"{base_url}/api/shield/device/pair/redeem",
            data=json.dumps(
                {"device_code": device_code, "redemption_secret": "device-held-secret"}
            ).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(redeem_req) as resp:
            data = json.loads(resp.read().decode())
            assert isinstance(data["device_token"], str) and len(data["device_token"]) > 20
            assert data["tenant_id"] == tenant_id
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen(redeem_req)

        # 7b. Polling with the short user code (not the device_code)
        # must not return the device token.
        req = urllib.request.Request(f"{base_url}/api/shield/device/pair/{code}/status")
        with urllib.request.urlopen(req) as resp:
            data = json.loads(resp.read().decode())
            assert "device_token" not in data

        # 8. Check device listing via API returns hybrid architecture
        devices_req = urllib.request.Request(
            f"{base_url}/api/shield/devices?tenant_id={tenant_id}",
            headers={"Cookie": f"{SESSION_COOKIE_NAME}={session_token}"},
        )
        with urllib.request.urlopen(devices_req) as resp:
            data = json.loads(resp.read().decode())
            dev_list = data.get("devices", [])
            matching = [d for d in dev_list if d.get("device_id") == "laptop-thinkpad-x1"]
            assert len(matching) == 1
            device_entry = matching[0]
            assert device_entry["device_type"] == "physical"
            assert device_entry["device_confinement"] == "confined_to_endpoint"
            # No fabricated enrichment: unknown network/kernel/eBPF, no
            # universal Agent0 token, enforcement not claimed active.
            assert device_entry["mac_address"] is None
            assert device_entry["ip_address"] is None
            assert device_entry["kernel_version"] is None
            assert device_entry["ebpf_sensor"] is None
            assert device_entry["agent0_token_id"] is None
            assert device_entry["agent0_verified"] is False
            assert device_entry["status"] != "protected"
            hybrid = device_entry.get("hybrid_architecture", {})
            assert hybrid.get("mode") == "hybrid"
            assert hybrid.get("local_enforcement", {}).get("status") == "unknown"
            assert hybrid.get("local_enforcement", {}).get("confinement") == "confined_to_endpoint"
            assert hybrid.get("cloud_reasoning", {}).get("status") in ("configured", "not_configured")

    finally:
        server.shutdown()
        server.server_close()


def test_cli_pair_and_install_help():
    with pytest.raises(SystemExit) as exc:
        main(["pair", "--help"])
    assert exc.value.code == 0

    with pytest.raises(SystemExit) as exc:
        main(["install", "--help"])
    assert exc.value.code == 0


def test_store_startup_scrubs_legacy_plaintext_pairing_token(tmp_path: Path):
    """Legacy DB: schema migration adds redemption_secret_hash and scrubs
    any plaintext issued_device_token; legacy rows cannot redeem."""
    import sqlite3

    from shield.backend.pairing_security import PairingRedemptionError

    db_path = tmp_path / "legacy.db"
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE device_pairing_requests (
            id TEXT PRIMARY KEY, user_code TEXT NOT NULL UNIQUE,
            device_id TEXT NOT NULL, device_name TEXT NOT NULL,
            device_type TEXT NOT NULL DEFAULT 'virtual',
            agent_did TEXT NOT NULL, agent_name TEXT NOT NULL DEFAULT 'shield-agent',
            agent_public_key TEXT, callback_url TEXT,
            created_at TEXT NOT NULL, expires_at TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            approved_account_id TEXT, approved_tenant_id TEXT,
            issued_device_token TEXT, redeemed_at TEXT
        )
        """
    )
    conn.execute(
        "INSERT INTO device_pairing_requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        ("legacy-device-code", "SHLD-LEG1", "dev-legacy", "Legacy", "physical",
         "did:integrity:legacy", "shield-agent", None, None,
         "2026-01-01T00:00:00Z", "2999-01-01T00:00:00Z", "approved",
         "op@example.com", "tenant-a", "legacy-plaintext-token", None),
    )
    conn.commit()
    conn.close()

    store = ShieldStore(str(db_path))
    try:
        row = store._conn.execute(
            "SELECT issued_device_token, redemption_secret_hash FROM device_pairing_requests WHERE id=?",
            ("legacy-device-code",),
        ).fetchone()
        assert row["issued_device_token"] is None
        assert row["redemption_secret_hash"] is None
        assert "device_token" not in store.poll_device_pairing_status("SHLD-LEG1")
        with pytest.raises(PairingRedemptionError):
            store.redeem_device_pairing(device_code="legacy-device-code", redemption_secret="anything")
        # Secret-less / bad-hash / non-loopback initiation fails closed.
        with pytest.raises(ValueError):
            store.create_device_pairing_request(
                device_id="d1", device_name="D", agent_did="did:integrity:x")
        with pytest.raises(ValueError):
            store.create_device_pairing_request(
                device_id="d1", device_name="D", agent_did="did:integrity:x",
                redemption_secret_hash="not-a-hash")
        from shield.backend.pairing_security import hash_redemption_secret

        with pytest.raises(ValueError):
            store.create_device_pairing_request(
                device_id="d1", device_name="D", agent_did="did:integrity:x",
                redemption_secret_hash=hash_redemption_secret("s"),
                callback_url="https://evil.example/callback?token=x")
    finally:
        store.close()
