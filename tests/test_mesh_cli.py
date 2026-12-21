"""Phase 3 tests: `shield mesh` CLI (verify/status/list/contribute)."""

from __future__ import annotations

import json

from shield.cli import main
from shield.immunity.bundle import BundleCache, sign_bundle
from shield.immunity.client import MeshOutbox
from tests.mesh_test_support import antibody, bundle, new_keypair, public_key_b64


def _signed(tmp_path):
    keypair = new_keypair()
    trusted = {"mesh-root-1": public_key_b64(keypair)}
    signed = sign_bundle(bundle(), keypair, key_id="mesh-root-1")
    path = tmp_path / "bundle.json"
    path.write_text(json.dumps(signed.to_dict()), encoding="utf-8")
    return signed, trusted, path


def test_mesh_verify_accepts_a_signed_bundle(tmp_path, capsys):
    _signed_bundle, trusted, path = _signed(tmp_path)
    code = main(["mesh", "verify", "--bundle", str(path), "--trusted-key", f"mesh-root-1={trusted['mesh-root-1']}"])
    assert code == 0
    assert "verified" in capsys.readouterr().out


def test_mesh_verify_rejects_a_tampered_bundle(tmp_path, capsys):
    signed, trusted, path = _signed(tmp_path)
    raw = signed.to_dict()
    raw["rules"][0]["severity"] = "critical"
    path.write_text(json.dumps(raw), encoding="utf-8")
    code = main(["mesh", "verify", "--bundle", str(path), "--trusted-key", f"mesh-root-1={trusted['mesh-root-1']}"])
    assert code == 1
    assert "rejected" in capsys.readouterr().out


def test_mesh_verify_rejects_a_malformed_key_argument(tmp_path, capsys):
    _signed_bundle, _trusted, path = _signed(tmp_path)
    code = main(["mesh", "verify", "--bundle", str(path), "--trusted-key", "not-a-key"])
    assert code == 2
    assert "error" in capsys.readouterr().out


def test_mesh_status_and_list_read_the_cache(tmp_path, capsys):
    signed, trusted, _path = _signed(tmp_path)
    root = tmp_path / "cache"
    assert BundleCache(root, tenant_id="tenant-a").install(signed, trusted_keys=trusted).verified is True

    assert main(["mesh", "status", "--bundle-dir", str(root), "--tenant-id", "tenant-a"]) == 0
    status_out = capsys.readouterr().out
    assert '"version": 1' in status_out
    assert '"cached": true' in status_out

    assert main(["mesh", "list", "--bundle-dir", str(root), "--tenant-id", "tenant-a"]) == 0
    list_out = capsys.readouterr().out
    assert "current: bnd-0001 v1" in list_out
    assert "previous: (none)" in list_out


def test_mesh_rollback_swaps_to_previous(tmp_path, capsys):
    signer = new_keypair()
    trusted = {"mesh-root-1": public_key_b64(signer)}
    first = sign_bundle(bundle(version=1), signer, key_id="mesh-root-1")
    second = sign_bundle(bundle(version=2), signer, key_id="mesh-root-1")
    root = tmp_path / "cache"
    cache = BundleCache(root, tenant_id="tenant-a")
    assert cache.install(first, trusted_keys=trusted).verified is True
    assert cache.install(second, trusted_keys=trusted).verified is True

    assert main(["mesh", "rollback", "--bundle-dir", str(root), "--tenant-id", "tenant-a"]) == 0
    assert "rolled back to bnd-0001 v1" in capsys.readouterr().out
    assert cache.current().version == 1
    assert cache.previous().version == 2


def test_mesh_contribute_spools_when_the_backend_is_unreachable(tmp_path, capsys):
    keypair = new_keypair()
    record = antibody(reporter_id="reporter-1", keypair=keypair)
    antibody_path = tmp_path / "antibody.json"
    antibody_path.write_text(json.dumps(record.to_dict()), encoding="utf-8")
    outbox_path = tmp_path / "outbox.jsonl"

    code = main([
        "mesh", "contribute",
        "--backend-url", "http://127.0.0.1:1",
        "--tenant-id", "tenant-a",
        "--device-id", "dev-a",
        "--antibody", str(antibody_path),
        "--outbox", str(outbox_path),
    ])
    assert code == 0
    assert "spooled" in capsys.readouterr().out
    assert MeshOutbox(outbox_path).pending_count() == 1


def test_mesh_fetch_reports_transport_failure(tmp_path, capsys):
    code = main([
        "mesh", "fetch",
        "--backend-url", "http://127.0.0.1:1",
        "--tenant-id", "tenant-a",
        "--device-id", "dev-a",
        "--bundle-dir", str(tmp_path / "cache"),
    ])
    assert code == 1
    assert "fetch failed" in capsys.readouterr().out
