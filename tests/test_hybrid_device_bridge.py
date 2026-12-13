"""Tests for Hybrid Cloud-to-Device Loopback Bridge and Pairing Handshake."""
from __future__ import annotations

import base64
import json
import socket
import threading
import time
import urllib.request
import urllib.error
import pytest

from integrity_sdk.did import Keypair

from shield.local_api import LocalCockpitState, create_local_cockpit_server


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_unauthenticated_cors_probe() -> None:
    port = _find_free_port()
    kp = Keypair.generate()
    state = LocalCockpitState(
        device_id="dev-test-probe",
        device_keypair=kp,
    )
    server, token = create_local_cockpit_server(
        state=state,
        host="127.0.0.1",
        port=port,
        bearer_token="secret-token-xyz",
    )
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    time.sleep(0.15)

    try:
        # 1. Unauthenticated OPTIONS preflight
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/probe",
            method="OPTIONS",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 204
            assert resp.headers.get("Access-Control-Allow-Origin") == "*"
            assert "GET" in resp.headers.get("Access-Control-Allow-Methods", "")

        # 2. Unauthenticated GET /local/probe
        req_get = urllib.request.Request(f"http://127.0.0.1:{port}/local/probe")
        with urllib.request.urlopen(req_get) as resp_get:
            assert resp_get.status == 200
            assert resp_get.headers.get("Access-Control-Allow-Origin") == "*"
            body = json.loads(resp_get.read().decode("utf-8"))
            assert body["status"] == "online"
            assert body["device_id"] == "dev-test-probe"
            assert body["device_did"] == state.device_did
            assert body["quarantined"] is False
            assert body["enforcement_mode"] == "enforce"
    finally:
        server.shutdown()
        server.server_close()


def test_device_enrollment_and_sync() -> None:
    port = _find_free_port()
    kp = Keypair.generate()
    state = LocalCockpitState(
        device_id="dev-test-enroll",
        device_keypair=kp,
    )
    server, token = create_local_cockpit_server(
        state=state,
        host="127.0.0.1",
        port=port,
        bearer_token="auth-token-abc",
    )
    th = threading.Thread(target=server.serve_forever, daemon=True)
    th.start()
    time.sleep(0.15)

    try:
        # Create enrollment token
        payload = {
            "tenant_id": "tenant-corp-99",
            "gateway_url": "https://gateway.example.com",
            "gateway_did": "did:integrity:gw001",
            "nonce": "test-nonce-1234",
        }
        encoded_token = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8")

        # 1. Call /local/enroll with Bearer auth
        enroll_body = json.dumps({"enrollment_token": encoded_token}).encode("utf-8")
        req_enroll = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/enroll",
            data=enroll_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req_enroll) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["ok"] is True
            # No gateway is contacted: enrollment is pending, never fabricated.
            assert data["enrolled"] is False
            assert data["status"] == "pending_verification"
            assert data["source"] == "local_unverified"
            assert data["tenant_id"] == "tenant-corp-99"
            assert data["gateway_url"] == "https://gateway.example.com"
            assert data["device_id"] == "dev-test-enroll"

        # 2. Call /local/cloud/sync
        sync_body = json.dumps({}).encode("utf-8")
        req_sync = urllib.request.Request(
            f"http://127.0.0.1:{port}/local/cloud/sync",
            data=sync_body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req_sync) as resp:
            assert resp.status == 200
            data = json.loads(resp.read().decode("utf-8"))
            assert data["ok"] is True
            assert data["synced"] is False
            assert data["source"] == "local_snapshot"
            assert data["device_id"] == "dev-test-enroll"
            assert data["enforcement_mode"] == "enforce"
    finally:
        server.shutdown()
        server.server_close()
