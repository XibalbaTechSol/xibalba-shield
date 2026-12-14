"""Default-deny auth gate + secure admin bootstrap regression tests.

Previously-open routes (Sentry data/actions, PCA OS evaluate/policy-pack,
pairing reads, unknown API routes) must reject unauthenticated requests,
while authenticated operator/device flows keep working. There are no
default accounts: the first admin is provisioned only from
SHIELD_ADMIN_EMAIL/SHIELD_ADMIN_PASSWORD on first run.
"""
from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

from shield.backend.api import make_handler, route_auth_class
from shield.backend.store import ShieldStore

ADMIN = "test-admin-token-for-auth-gate"


@pytest.fixture()
def backend(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    handler = make_handler(store=store, admin_token=ADMIN)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield store, f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    store.close()


def _call(base, path, *, method="GET", body=None, token=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            raw = response.read().decode("utf-8")
            return response.status, json.loads(raw) if raw else {}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            return exc.code, json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            return exc.code, {}


# ---------------------------------------------------------------- classification

def test_route_auth_classification_defaults_to_operator():
    assert route_auth_class("GET", "/api/shield/health") == "public"
    assert route_auth_class("GET", "/install.sh") == "public"
    assert route_auth_class("GET", "/api/shield/auth/auth0/callback") == "self-authenticating"
    assert route_auth_class("GET", "/api/shield/device/pair/abc123/status") == "self-authenticating"
    assert route_auth_class("POST", "/api/shield/device/pair/request") == "self-authenticating"
    assert route_auth_class("POST", "/api/shield/device/pair/redeem") == "self-authenticating"
    assert route_auth_class("GET", "/api/shield/policies/tenant-a/dev-1") == "device"
    assert route_auth_class("POST", "/api/shield/decisions") == "device"
    assert route_auth_class("POST", "/api/shield/response-intents") == "operator-or-device"
    # Previously open, now operator-only:
    for method, path in [
        ("GET", "/api/sentry/status"),
        ("GET", "/api/sentry/siem/ocsf"),
        ("GET", "/api/sentry/audit/summary"),
        ("POST", "/api/sentry/ingress/taint"),
        ("POST", "/api/sentry/canary/check"),
        ("POST", "/api/sentry/authorize-action"),
        ("POST", "/api/sentry/verify-ticket"),
        ("POST", "/api/sentry/hitl/approve"),
        ("GET", "/api/shield/nurse-rachel/policy-pack"),
        ("POST", "/api/shield/nurse-rachel/evaluate"),
        ("GET", "/api/shield/device/pair/SHLD-ABCD"),
        ("POST", "/api/shield/device/pair/SHLD-ABCD/approve"),
        ("GET", "/api/shield/billing"),
        ("POST", "/api/shield/billing/checkout"),
        # Unknown routes fail closed:
        ("GET", "/api/shield/does-not-exist"),
        ("POST", "/api/brand-new-route"),
        ("DELETE", "/api/shield/devices"),
    ]:
        assert route_auth_class(method, path) == "operator", (method, path)


# ---------------------------------------------------------------- unauthenticated

@pytest.mark.parametrize("method,path,body", [
    ("GET", "/api/sentry/status", None),
    ("GET", "/api/sentry/siem/ocsf?tenant_id=tenant-a", None),
    ("GET", "/api/sentry/audit/summary?tenant_id=tenant-a", None),
    ("POST", "/api/sentry/ingress/taint", {"tenant_id": "tenant-a", "content": "hello"}),
    ("POST", "/api/sentry/canary/check", {"tenant_id": "tenant-a", "text": "hello"}),
    ("POST", "/api/sentry/authorize-action", {"tenant_id": "tenant-a", "tool_name": "bash", "params": {}}),
    ("POST", "/api/sentry/verify-ticket", {"ticket_id": "x", "tool_name": "bash", "params": {}}),
    ("POST", "/api/sentry/hitl/approve", {"approver_id": "mallory", "tool_name": "bash", "params": {}}),
    ("GET", "/api/shield/nurse-rachel/policy-pack", None),
    ("POST", "/api/shield/nurse-rachel/evaluate", {"event_class": "clinical.claim"}),
    ("GET", "/api/shield/device/pair/SHLD-ABCD", None),
    ("GET", "/api/shield/dashboard-summary?tenant_id=tenant-a", None),
    ("GET", "/api/shield/does-not-exist", None),
    ("POST", "/api/brand-new-route", {}),
    ("DELETE", "/api/shield/devices", None),
    # Device routes without a device credential:
    ("GET", "/api/shield/device-settings?tenant_id=tenant-a&device_id=dev-1", None),
    ("POST", "/api/shield/decisions", {"tenant_id": "tenant-a", "device_id": "dev-1", "decision": {}}),
    ("POST", "/api/shield/response-intents", {"tenant_id": "tenant-a"}),
])
def test_unauthenticated_requests_are_rejected(backend, method, path, body):
    _store, base = backend
    status, _payload = _call(base, path, method=method, body=body)
    assert status in (401, 403), (method, path, status)


def test_wrong_operator_token_is_rejected(backend):
    _store, base = backend
    status, _ = _call(base, "/api/sentry/status", token="not-the-admin-token")
    assert status in (401, 403)
    status, _ = _call(base, "/api/shield/nurse-rachel/policy-pack", token="not-the-admin-token")
    assert status in (401, 403)


def test_public_routes_stay_public(backend):
    _store, base = backend
    for path in ("/api/shield/health", "/healthz", "/api/shield/auth/providers", "/.well-known/agent.json"):
        status, _payload = _call(base, path)
        assert status == 200, path


# ---------------------------------------------------------------- authenticated

def test_authenticated_operator_flows_still_work(backend):
    store, base = backend
    status, payload = _call(base, "/api/sentry/status", token=ADMIN)
    assert status == 200 and payload["ok"] is True

    status, payload = _call(
        base, "/api/sentry/ingress/taint", method="POST", token=ADMIN,
        body={"tenant_id": "tenant-a", "agent_did": "did:integrity:test", "content": "hello"},
    )
    assert status == 200 and payload["ok"] is True

    status, payload = _call(base, "/api/sentry/siem/ocsf?tenant_id=tenant-a", token=ADMIN)
    assert status == 200 and payload["tenant_id"] == "tenant-a"

    status, payload = _call(base, "/api/sentry/audit/summary?tenant_id=tenant-a", token=ADMIN)
    assert status == 200

    status, payload = _call(base, "/api/shield/nurse-rachel/policy-pack", token=ADMIN)
    assert status == 200 and payload["pack_hash"].startswith("sha256:")

    status, payload = _call(
        base, "/api/shield/nurse-rachel/evaluate", method="POST", token=ADMIN,
        body={"event_class": "clinical.claim", "member_inpatient_admitted": False},
    )
    assert status == 200 and "decision" in payload

    # Pairing info read works for an authenticated operator.
    from shield.backend.pairing_security import hash_redemption_secret

    pairing = store.create_device_pairing_request(
        device_id="dev-pair-1", device_name="WS", agent_did="did:integrity:pair-test",
        redemption_secret_hash=hash_redemption_secret("device-held-secret"),
    )
    status, payload = _call(base, f"/api/shield/device/pair/{pairing['code']}", token=ADMIN)
    assert status == 200 and payload["device_id"] == "dev-pair-1"


def test_session_operator_is_tenant_bound_for_sentry(backend):
    store, base = backend
    store.create_account(
        tenant_id="tenant-a", email="op@example.com",
        password="explicit-test-password-123", display_name="Op",
    )
    _account, session_token = store.authenticate_account(
        email="op@example.com", password="explicit-test-password-123",
    )
    status, _ = _call(base, "/api/sentry/siem/ocsf?tenant_id=tenant-a", token=session_token)
    assert status == 200
    # Another tenant's Sentry data is not readable with this session.
    status, _ = _call(base, "/api/sentry/siem/ocsf?tenant_id=tenant-b", token=session_token)
    assert status in (401, 403)


def test_device_routes_still_work_with_device_credential(backend):
    _store, base = backend
    status, enrolled = _call(
        base, "/api/shield/enroll", method="POST", token=ADMIN,
        body={"tenant_id": "tenant-a", "device_id": "dev-1", "device_role": "workstation"},
    )
    assert status == 201
    device_token = enrolled["device_token"]

    status, _payload = _call(
        base, "/api/shield/device-settings?tenant_id=tenant-a&device_id=dev-1", token=device_token,
    )
    assert status == 200

    status, _payload = _call(
        base, "/api/shield/device-settings?tenant_id=tenant-a&device_id=dev-1", token="wrong-device-token",
    )
    assert status in (401, 403)


# ---------------------------------------------------------------- bootstrap

def test_admin_bootstrap_from_env_first_run_only(tmp_path, monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_EMAIL", "admin@example.com")
    monkeypatch.setenv("SHIELD_ADMIN_PASSWORD", "bootstrap-test-password-1")
    monkeypatch.setenv("SHIELD_ADMIN_TENANT_ID", "tenant-boot")
    db_path = tmp_path / "boot.sqlite3"
    store = ShieldStore(db_path)
    try:
        result = store.authenticate_account(email="admin@example.com", password="bootstrap-test-password-1")
        assert result is not None
        account, _token = result
        assert account["tenant_id"] == "tenant-boot"
        assert account["role"] == "tenant_admin"
    finally:
        store.close()

    # Changing the env password later must not reseed/reset the account.
    monkeypatch.setenv("SHIELD_ADMIN_PASSWORD", "bootstrap-test-password-2")
    store = ShieldStore(db_path)
    try:
        assert store.authenticate_account(email="admin@example.com", password="bootstrap-test-password-2") is None
        assert store.authenticate_account(email="admin@example.com", password="bootstrap-test-password-1") is not None
        assert store.bootstrap_admin_from_environment() is False
    finally:
        store.close()


def test_admin_bootstrap_partial_env_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setenv("SHIELD_ADMIN_EMAIL", "admin@example.com")
    monkeypatch.delenv("SHIELD_ADMIN_PASSWORD", raising=False)
    with pytest.raises(ValueError, match="SHIELD_ADMIN_EMAIL and SHIELD_ADMIN_PASSWORD"):
        ShieldStore(tmp_path / "partial.sqlite3")


def test_no_bootstrap_without_env(tmp_path, monkeypatch):
    monkeypatch.delenv("SHIELD_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("SHIELD_ADMIN_PASSWORD", raising=False)
    store = ShieldStore(tmp_path / "empty.sqlite3")
    try:
        assert store.bootstrap_admin_from_environment() is False
        assert store.authenticate_account(email="admin@example.com", password="bootstrap-test-password-1") is None
    finally:
        store.close()
