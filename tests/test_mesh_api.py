"""Phase 2 API tests: device contribution, operator promotion, bundle fetch, isolation."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from shield.backend.api import make_handler
from shield.backend.mesh import MeshControlPlane
from shield.backend.store import ShieldStore
from shield.immunity.privacy import PrivacyAccountant
from tests.mesh_test_support import antibody, new_keypair, public_key_b64

ADMIN = "test-admin-token"


class _ZeroNoise:
    """Laplace noise is exactly zero at 0.5, keeping API count assertions exact."""

    def random(self) -> float:
        return 0.5


def _permissive_plane(store, **kwargs) -> MeshControlPlane:
    """A plane whose DP publication is exact, for tests about API wiring, not privacy."""
    return MeshControlPlane(
        store.mesh,
        privacy=PrivacyAccountant(store.mesh, k_min=0, epsilon_budget=100.0, rng=_ZeroNoise()),
        **kwargs,
    )


def _start_backend(tmp_path):
    store = ShieldStore(tmp_path / "shield.sqlite3")
    handler = make_handler(store=store, admin_token=ADMIN)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, store, f"http://127.0.0.1:{server.server_port}"


def _request(url, *, method="GET", body=None, token=ADMIN):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = {"error": raw}
        return exc.code, payload


def _enroll(base, tenant_id, device_id):
    status, enrolled = _request(
        f"{base}/api/shield/enroll",
        method="POST",
        body={"tenant_id": tenant_id, "device_id": device_id, "device_role": "workstation"},
    )
    assert status == 201
    return enrolled["device_token"]


def _contribute(base, token, tenant_id, device_id, record):
    return _request(
        f"{base}/api/shield/mesh/antibodies",
        method="POST",
        token=token,
        body={"tenant_id": tenant_id, "device_id": device_id, "antibody": record.to_dict()},
    )


def test_mesh_api_contribute_promote_fetch_round_trip(tmp_path):
    server, store, base = _start_backend(tmp_path)
    try:
        signer = new_keypair()
        store.mesh_control = _permissive_plane(store, signer_keypair=signer)
        device_token = _enroll(base, "tenant-a", "dev-a")

        for index in range(3):
            keypair = new_keypair()
            store.mesh_control.trusted_reporter_keys[f"reporter-{index}"] = public_key_b64(keypair)
            status, _payload = _contribute(
                base,
                device_token,
                "tenant-a",
                "dev-a",
                antibody(reporter_id=f"reporter-{index}", keypair=keypair, nonce=f"nonce-{index}", tenant_ref="tenant-a"),
            )
            assert status == 201

        status, queue = _request(f"{base}/api/shield/mesh/queue?tenant_id=tenant-a")
        assert status == 200
        candidate = queue["candidates"][0]
        assert candidate["reporter_count"] == 3
        assert candidate["eligible"] is True

        status, promoted = _request(
            f"{base}/api/shield/mesh/promote",
            method="POST",
            body={
                "tenant_id": "tenant-a",
                "descriptor_hash": candidate["descriptor_hash"],
                "approved_by": "operator-1",
            },
        )
        assert status == 200
        assert promoted["bundle"]["version"] == 1
        assert promoted["bundle"]["signature"]["key_id"] == "mesh-root-1"

        status, fetched = _request(
            f"{base}/api/shield/mesh/bundles/latest?tenant_id=tenant-a&device_id=dev-a", token=device_token
        )
        assert status == 200
        assert fetched["bundle"]["version"] == 1
        assert fetched["bundle"]["rules"][0]["action"] == "escalate"

        status, summary = _request(f"{base}/api/shield/mesh/status?tenant_id=tenant-a")
        assert status == 200
        assert summary["antibodies"] == 3
        assert summary["bundles"] == 1
        assert summary["latest_bundle"]["version"] == 1
        assert len(summary["active_promotions"]) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_mesh_api_retract_publishes_a_tombstone(tmp_path):
    server, store, base = _start_backend(tmp_path)
    try:
        store.mesh_control = _permissive_plane(store, signer_keypair=new_keypair())
        device_token = _enroll(base, "tenant-a", "dev-a")
        for index in range(3):
            keypair = new_keypair()
            store.mesh_control.trusted_reporter_keys[f"reporter-{index}"] = public_key_b64(keypair)
            _, _payload = _contribute(
                base, device_token, "tenant-a", "dev-a",
                antibody(reporter_id=f"reporter-{index}", keypair=keypair, nonce=f"nonce-{index}", tenant_ref="tenant-a"),
            )
        _, queue = _request(f"{base}/api/shield/mesh/queue?tenant_id=tenant-a")
        descriptor_hash = queue["candidates"][0]["descriptor_hash"]
        _, promoted = _request(
            f"{base}/api/shield/mesh/promote",
            method="POST",
            body={"tenant_id": "tenant-a", "descriptor_hash": descriptor_hash, "approved_by": "operator-1"},
        )

        status, retracted = _request(
            f"{base}/api/shield/mesh/retract",
            method="POST",
            body={"tenant_id": "tenant-a", "rule_id": promoted["rule"]["rule_id"], "approved_by": "operator-1"},
        )
        assert status == 200
        assert retracted["bundle"]["version"] == 2
        assert retracted["bundle"]["rules"] == []

        _, summary = _request(f"{base}/api/shield/mesh/status?tenant_id=tenant-a")
        assert summary["promotions"] == 0
        assert summary["retracted"] == 1
        assert summary["latest_bundle"]["version"] == 2
    finally:
        server.shutdown()
        server.server_close()


def test_mesh_api_rejects_bad_signature(tmp_path):
    server, store, base = _start_backend(tmp_path)
    try:
        store.mesh_control = MeshControlPlane(store.mesh)
        device_token = _enroll(base, "tenant-a", "dev-a")
        trusted = new_keypair()
        attacker = new_keypair()
        store.mesh_control.trusted_reporter_keys["reporter-1"] = public_key_b64(trusted)
        status, payload = _contribute(
            base,
            device_token,
            "tenant-a",
            "dev-a",
            antibody(reporter_id="reporter-1", keypair=attacker, tenant_ref="tenant-a"),
        )
        assert status == 400
        assert "signature" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_mesh_api_replay_is_conflict(tmp_path):
    server, store, base = _start_backend(tmp_path)
    try:
        store.mesh_control = MeshControlPlane(store.mesh)
        device_token = _enroll(base, "tenant-a", "dev-a")
        keypair = new_keypair()
        store.mesh_control.trusted_reporter_keys["reporter-1"] = public_key_b64(keypair)
        record = antibody(reporter_id="reporter-1", keypair=keypair, tenant_ref="tenant-a")
        assert _contribute(base, device_token, "tenant-a", "dev-a", record)[0] == 201
        status, payload = _contribute(base, device_token, "tenant-a", "dev-a", record)
        assert status == 409
        assert "nonce" in payload["error"]
    finally:
        server.shutdown()
        server.server_close()


def test_mesh_api_device_token_is_tenant_scoped(tmp_path):
    server, store, base = _start_backend(tmp_path)
    try:
        store.mesh_control = MeshControlPlane(store.mesh)
        tenant_a_token = _enroll(base, "tenant-a", "dev-a")
        _enroll(base, "tenant-b", "dev-b")
        status, _payload = _request(
            f"{base}/api/shield/mesh/bundles/latest?tenant_id=tenant-a&device_id=dev-b",
            token=tenant_a_token,
        )
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()


def test_mesh_api_operator_routes_require_auth(tmp_path):
    server, _store, base = _start_backend(tmp_path)
    try:
        status, _payload = _request(f"{base}/api/shield/mesh/status?tenant_id=tenant-a", token="")
        assert status == 401
    finally:
        server.shutdown()
        server.server_close()
