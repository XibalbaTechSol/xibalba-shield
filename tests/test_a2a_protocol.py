"""Comprehensive unit, adversarial, and HTTP integration tests for shield.a2a (Phase 1)."""

from __future__ import annotations

import base64
import copy
import json
import threading
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

import pytest
from integrity_sdk.did import Keypair

from shield.a2a import (
    DEFAULT_CRYPTO_SUITE,
    DEFAULT_SUPPORTED_SUITES,
    PQ_HYBRID_SUITE,
    TASK_ADJUDICATION,
    TASK_COMMAND,
    TASK_ESCALATION,
    TASK_HITL_DECISION,
    TASK_HITL_REQUEST,
    TASK_POLICY_SYNC,
    TASK_TALK,
    NonceReplayStore,
    build_agent_card,
    did_for_keypair,
    negotiate_crypto_suite,
    sign_a2a_envelope,
    validate_task_payload,
    verify_a2a_envelope,
)
from shield.backend.api import _handle_agent0_talk, make_handler
from shield.backend.store import ShieldStore


@pytest.mark.parametrize("suite", [DEFAULT_CRYPTO_SUITE, PQ_HYBRID_SUITE])
def test_sign_and_verify_roundtrip_ed25519_and_pq_hybrid(suite: str, tmp_path):
    sender = Keypair.generate(suite=suite)
    recipient = Keypair.generate(suite=DEFAULT_CRYPTO_SUITE)
    replay = NonceReplayStore(tmp_path / "nonces.sqlite3")
    try:
        env = sign_a2a_envelope(
            keypair=sender,
            recipient_did=did_for_keypair(recipient),
            task_type=TASK_ESCALATION,
            payload={
                "event_id": "evt-001",
                "device_id": "dev-linux-01",
                "evidence": {"tool_name": "Bash", "digest": "sha256:abc"},
            },
        )
        assert env["protocol"] == "integrity.a2a/v1"
        assert env["crypto_suite"] == suite

        res = verify_a2a_envelope(
            env,
            expected_recipient_did=did_for_keypair(recipient),
            trusted_sender_keys={did_for_keypair(sender): sender.public_key_multibase()},
            replay_store=replay,
        )
        assert res.verified is True
        assert res.reason is None
        assert res.crypto_suite == suite
        assert res.sender_did == did_for_keypair(sender)
        assert res.task_type == TASK_ESCALATION

        # Replaying the exact same valid envelope must fail closed.
        replay_res = verify_a2a_envelope(
            env,
            expected_recipient_did=did_for_keypair(recipient),
            trusted_sender_keys={did_for_keypair(sender): sender.public_key_multibase()},
            replay_store=replay,
        )
        assert replay_res.verified is False
        assert "replayed nonce" in (replay_res.reason or "")
    finally:
        replay.close()


def test_tampered_payload_header_and_signature_rejected(tmp_path):
    sender = Keypair.generate()
    recipient_did = did_for_keypair(Keypair.generate())
    replay = NonceReplayStore(tmp_path / "nonces.sqlite3")
    try:
        env = sign_a2a_envelope(
            keypair=sender,
            recipient_did=recipient_did,
            task_type=TASK_ADJUDICATION,
            payload={"event_id": "evt-2", "verdict": "release", "reason": "benign build"},
        )

        # 1. Tamper payload
        tampered_payload = copy.deepcopy(env)
        tampered_payload["payload"]["verdict"] = "confirm"
        res = verify_a2a_envelope(tampered_payload, replay_store=replay)
        assert res.verified is False
        assert "signature verification failed" in (res.reason or "")
        # Crucially: failed verification must NOT poison the nonce store.
        assert replay.count() == 0

        # 2. Tamper recipient_did
        tampered_recipient = copy.deepcopy(env)
        tampered_recipient["recipient_did"] = "did:integrity:" + "0" * 64
        res = verify_a2a_envelope(tampered_recipient, replay_store=replay)
        assert res.verified is False
        assert replay.count() == 0

        # 3. Wrong expected_recipient_did
        res = verify_a2a_envelope(
            env,
            expected_recipient_did="did:integrity:" + "f" * 64,
            replay_store=replay,
        )
        assert res.verified is False
        assert "recipient_did mismatch" in (res.reason or "")
        assert replay.count() == 0

        # 4. Original valid envelope still succeeds because attacker could not poison nonce store.
        ok = verify_a2a_envelope(env, expected_recipient_did=recipient_did, replay_store=replay)
        assert ok.verified is True
        assert replay.count() == 1
    finally:
        replay.close()


def test_algorithm_downgrade_and_did_spoofing_rejected():
    sender_a = Keypair.generate(suite=DEFAULT_CRYPTO_SUITE)
    sender_b = Keypair.generate(suite=PQ_HYBRID_SUITE)
    recipient_did = did_for_keypair(Keypair.generate())

    env_pq = sign_a2a_envelope(
        keypair=sender_b,
        recipient_did=recipient_did,
        task_type=TASK_POLICY_SYNC,
        payload={"policy_version": "2026.12.1", "bundle_sha256": "a" * 64},
    )

    # Algorithm downgrade: declare ed25519 while signer_public_key is hybrid-ed25519-ml-dsa-65
    downgraded = copy.deepcopy(env_pq)
    downgraded["crypto_suite"] = "ed25519"
    res = verify_a2a_envelope(downgraded)
    assert res.verified is False
    assert "crypto_suite mismatch" in (res.reason or "")

    # DID spoofing: claim sender_a's DID with sender_b's key
    spoofed = copy.deepcopy(env_pq)
    spoofed["sender_did"] = did_for_keypair(sender_a)
    res_spoof = verify_a2a_envelope(spoofed)
    assert res_spoof.verified is False
    assert "does not match signer_public_key fingerprint" in (res_spoof.reason or "")

    # Strict PQ policy rejects ed25519 envelopes
    env_ed = sign_a2a_envelope(
        keypair=sender_a,
        recipient_did=recipient_did,
        task_type=TASK_POLICY_SYNC,
        payload={"policy_version": "2026.12.1", "bundle_sha256": "a" * 64},
    )
    res_strict = verify_a2a_envelope(env_ed, allowed_suites={PQ_HYBRID_SUITE})
    assert res_strict.verified is False
    assert "not permitted by policy" in (res_strict.reason or "")
    assert verify_a2a_envelope(env_pq, allowed_suites={PQ_HYBRID_SUITE}).verified is True


def test_expiry_and_clock_skew_enforced():
    sender = Keypair.generate()
    recipient_did = did_for_keypair(Keypair.generate())
    t0 = datetime(2026, 12, 5, 18, 0, 0, tzinfo=timezone.utc)

    env = sign_a2a_envelope(
        keypair=sender,
        recipient_did=recipient_did,
        task_type=TASK_HITL_REQUEST,
        payload={
            "request_id": "req-1",
            "device_id": "dev-1",
            "tool_name": "Bash",
            "params_hash": "sha256:1234",
        },
        ttl_seconds=60,
        now=t0,
    )
    # Valid inside window
    assert verify_a2a_envelope(env, now=t0 + timedelta(seconds=30)).verified is True
    # Expired at t0 + 61s
    expired = verify_a2a_envelope(env, now=t0 + timedelta(seconds=61))
    assert expired.verified is False
    assert "expired" in (expired.reason or "")
    # Future clock skew beyond 60s
    future = verify_a2a_envelope(env, now=t0 - timedelta(seconds=120))
    assert future.verified is False
    assert "clock skew" in (future.reason or "")


def test_task_payload_validators():
    assert validate_task_payload(TASK_COMMAND, {"device_id": "d1", "action": "contain", "pid": 4242, "reason": "c2"}) is None
    assert validate_task_payload(TASK_COMMAND, {"device_id": "d1", "action": "contain", "pid": -1, "reason": "c2"}) is not None
    assert validate_task_payload(TASK_COMMAND, {"device_id": "d1", "action": "wipe_disk", "reason": "bad"}) is not None
    assert validate_task_payload(TASK_HITL_DECISION, {"request_id": "r1", "decision": "approve", "approver": "alice"}) is None
    assert validate_task_payload(TASK_HITL_DECISION, {"request_id": "r1", "decision": "maybe", "approver": "alice"}) is not None
    assert validate_task_payload("shield.unknown.v1", {"x": 1}) is not None


def test_agent_card_and_suite_negotiation():
    kp = Keypair.generate()
    card = build_agent_card(
        agent_id="shield.cloud",
        name="Shield Cloud",
        description="Control plane",
        did=did_for_keypair(kp),
        endpoint_url="https://shield.xibalba.solutions/",
        public_key_multibase=kp.public_key_multibase(),
    )
    assert card["protocol"] == "integrity.a2a/v1"
    assert card["transport"]["model"] == "device-dials-out"
    assert card["transport"]["inbound_required"] is False
    assert card["endpoints"]["inbox"] == "https://shield.xibalba.solutions/api/a2a/inbox"

    # Default prefers ed25519; prefer_post_quantum upgrades to hybrid-ed25519-ml-dsa-65
    assert negotiate_crypto_suite(DEFAULT_SUPPORTED_SUITES, card, prefer_post_quantum=False) == DEFAULT_CRYPTO_SUITE
    assert negotiate_crypto_suite(DEFAULT_SUPPORTED_SUITES, card, prefer_post_quantum=True) == PQ_HYBRID_SUITE
    assert negotiate_crypto_suite(["ml-dsa-87"], card) is None


def test_agent0_talk_honest_unsigned_vs_real_signed():
    # Without a signing keypair, never fake signature_verified=True
    unsigned = _handle_agent0_talk(message="Audit policy confinement", new_conversation=True)
    assert unsigned["a2a_envelope"]["signature_verified"] is False
    assert unsigned["a2a_envelope"]["unsigned_reason"] == "no_a2a_signing_key_configured"

    # With a real keypair, produce a cryptographically verifiable A2AEnvelope
    kp = Keypair.generate(suite=PQ_HYBRID_SUITE)
    signed = _handle_agent0_talk(message="Audit policy confinement", new_conversation=True, a2a_keypair=kp)
    env = signed["a2a_envelope"]
    assert env["signature_verified"] is True
    assert env["crypto_suite"] == PQ_HYBRID_SUITE
    ver = verify_a2a_envelope(env)
    assert ver.verified is True
    assert ver.sender_did == did_for_keypair(kp)


def test_http_well_known_agent_card_and_signed_talk(tmp_path):
    cloud_kp = Keypair.generate()
    edge_kp = Keypair.generate(suite=PQ_HYBRID_SUITE)
    store = ShieldStore(db_path=str(tmp_path / "shield.sqlite3"))
    handler = make_handler(
        store=store,
        admin_token="test-admin-token",
        public_base_url="http://127.0.0.1:0",
        a2a_keypair=cloud_kp,
        a2a_replay_store=NonceReplayStore(tmp_path / "a2a_nonces.sqlite3"),
    )
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 1. GET /.well-known/agent.json
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/.well-known/agent.json", timeout=5) as resp:
            assert resp.status == 200
            card = json.loads(resp.read().decode("utf-8"))
        assert card["did"] == did_for_keypair(cloud_kp)
        assert card["crypto"]["public_key_multibase"] == cloud_kp.public_key_multibase()

        # 2. POST /api/shield/agent0/talk with valid signed A2A envelope -> 200 + signed reply
        valid_env = sign_a2a_envelope(
            keypair=edge_kp,
            recipient_did=card["did"],
            task_type=TASK_TALK,
            payload={"message": "Audit policy confinement"},
        )
        auth_headers = {
            "Content-Type": "application/json",
            "Authorization": "Bearer test-admin-token",
        }
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/shield/agent0/talk",
            data=json.dumps(
                {"tenant_id": "tenant-a", "message": "Audit policy confinement", "a2a_envelope": valid_env}
            ).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
            body = json.loads(resp.read().decode("utf-8"))
        reply_ver = verify_a2a_envelope(body["a2a_envelope"])
        assert reply_ver.verified is True
        assert reply_ver.sender_did == did_for_keypair(cloud_kp)

        # 3. Replaying the exact same signed envelope -> HTTP 401
        replay_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/shield/agent0/talk",
            data=json.dumps(
                {"tenant_id": "tenant-a", "message": "Audit policy confinement", "a2a_envelope": valid_env}
            ).encode("utf-8"),
            headers=auth_headers,
            method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(replay_req, timeout=5)
        assert exc_info.value.code == 401
    finally:
        server.shutdown()
        server.server_close()
