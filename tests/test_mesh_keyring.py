"""Signer rotation for the Shield Mesh bundle trust domain.

Covers the keyring's overlap window, retired/expired/unknown rejection, malformed
keyring input, the loader/inspection helper, and backward compatibility with the
legacy flat ``{key_id: public_key}`` mapping.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from shield.immunity.bundle import BundleCache, sign_bundle, verify_bundle, verify_bundle_signature
from shield.immunity.keyring import (
    KEYRING_SCHEMA,
    KeyringEntry,
    KeyringError,
    MeshKeyring,
    keyring_from_dict,
    load_keyring,
    load_keyring_from_env,
)
from tests.mesh_test_support import bundle, new_keypair, public_key_b64

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(days=10)
BUNDLE_TIME = "2026-12-20T10:00:00Z"


def _entry(key_id, keypair, state="active", *, not_before=None, not_after=None):
    return KeyringEntry(
        key_id=key_id,
        public_key=public_key_b64(keypair),
        state=state,
        not_before=not_before,
        not_after=not_after,
    )


def _keyring(*entries):
    return MeshKeyring(tuple(entries))


def _signed(keypair, *, key_id="mesh-root-1", created_at=BUNDLE_TIME):
    return sign_bundle(replace(bundle(), created_at=created_at), keypair, key_id=key_id)


# --- rotation overlap ---------------------------------------------------------------


def test_overlap_window_trusts_both_old_and_new_keys():
    old, new = new_keypair(), new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", old, "active",
            not_before=NOW - timedelta(days=30), not_after=NOW + timedelta(days=1),
        ),
        _entry(
            "mesh-root-2", new, "next",
            not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=30),
        ),
    )
    assert verify_bundle(_signed(old), trusted_keys=ring, now=NOW).verified is True
    assert verify_bundle(_signed(new, key_id="mesh-root-2"), trusted_keys=ring, now=NOW).verified is True


def test_bundle_is_evaluated_at_created_at_not_verification_time():
    signer = new_keypair()
    ring = _keyring(_entry("mesh-root-1", signer, "active", not_after=NOW))
    signed = _signed(signer)  # created at 10:00, inside the window that ends at NOW
    later = NOW + timedelta(days=5)  # key is expired now, but it was valid when signed
    assert verify_bundle(signed, trusted_keys=ring, now=later).verified is True


def test_explicit_reference_time_for_undated_signature_checks():
    signer = new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", signer, "active",
            not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=1),
        )
    )
    signed = _signed(signer)
    assert verify_bundle_signature(signed, ring, at=NOW) is True
    assert verify_bundle_signature(signed, ring, at=NOW + timedelta(days=5)) is False


# --- fail-closed states -------------------------------------------------------------


def test_retired_key_is_rejected_for_acceptance():
    signer = new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", signer, "retired",
            not_before=NOW - timedelta(days=30), not_after=NOW + timedelta(days=60),
        )
    )
    result = verify_bundle(_signed(signer), trusted_keys=ring, now=NOW, require_current_key=True)
    assert result.verified is False
    assert "retired" in (result.reason or "")


def test_expired_key_is_rejected():
    signer = new_keypair()
    ring = _keyring(_entry("mesh-root-1", signer, "active", not_after=NOW - timedelta(days=1)))
    result = verify_bundle(_signed(signer), trusted_keys=ring, now=NOW)
    assert result.verified is False
    assert "expired" in (result.reason or "")


def test_key_not_yet_valid_is_rejected():
    signer = new_keypair()
    ring = _keyring(_entry("mesh-root-1", signer, "next", not_before=NOW + timedelta(days=1)))
    result = verify_bundle(_signed(signer), trusted_keys=ring, now=NOW)
    assert result.verified is False
    assert "not valid before" in (result.reason or "")


def test_unknown_key_id_is_rejected():
    signer, other = new_keypair(), new_keypair()
    ring = _keyring(_entry("mesh-root-9", other, "active"))
    result = verify_bundle(_signed(signer), trusted_keys=ring, now=NOW)
    assert result.verified is False
    assert "unknown" in (result.reason or "")


# --- acceptance vs historical auditing ----------------------------------------------


def test_retired_key_backdated_bundle_audits_but_is_not_accepted(tmp_path):
    signer = new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", signer, "retired",
            not_before=NOW - timedelta(days=30), not_after=NOW + timedelta(days=60),
        )
    )
    signed = _signed(signer)  # created_at 10:00, inside the old key's window

    assert verify_bundle(signed, trusted_keys=ring, now=LATER).verified is True

    rejected = verify_bundle(signed, trusted_keys=ring, now=LATER, require_current_key=True)
    assert rejected.verified is False
    assert "verification time" in (rejected.reason or "")
    assert "retired" in (rejected.reason or "")

    cache = BundleCache(tmp_path / "cache", tenant_id="tenant-a")
    assert cache.install(signed, trusted_keys=ring, now=LATER).verified is False
    assert cache.current() is None


def test_expired_window_backdated_bundle_audits_but_is_not_accepted(tmp_path):
    signer = new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", signer, "active",
            not_before=NOW - timedelta(days=30), not_after=NOW + timedelta(days=1),
        )
    )
    signed = _signed(signer)

    assert verify_bundle(signed, trusted_keys=ring, now=LATER).verified is True

    rejected = verify_bundle(signed, trusted_keys=ring, now=LATER, require_current_key=True)
    assert rejected.verified is False
    assert "verification time" in (rejected.reason or "")
    assert "expired" in (rejected.reason or "")

    cache = BundleCache(tmp_path / "cache", tenant_id="tenant-a")
    assert cache.install(signed, trusted_keys=ring, now=LATER).verified is False
    assert cache.current() is None


def test_active_key_is_accepted_now(tmp_path):
    signer = new_keypair()
    ring = _keyring(
        _entry(
            "mesh-root-1", signer, "active",
            not_before=NOW - timedelta(days=30), not_after=NOW + timedelta(days=60),
        )
    )
    signed = _signed(signer)

    assert verify_bundle(signed, trusted_keys=ring, now=LATER).verified is True
    assert verify_bundle(signed, trusted_keys=ring, now=LATER, require_current_key=True).verified is True

    cache = BundleCache(tmp_path / "cache", tenant_id="tenant-a")
    assert cache.install(signed, trusted_keys=ring, now=LATER).verified is True
    assert cache.current() is not None


# --- malformed keyrings -------------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        [],
        {},
        {"keys": []},
        {"keys": "not-a-list"},
        {"schema": "shield.mesh_keyring/v0", "keys": [{"key_id": "k", "public_key": "AAAA", "state": "active"}]},
        {"keys": [{"key_id": "k", "public_key": "AAAA", "state": "active"}], "extra": True},
        {"keys": [{"key_id": "k", "public_key": "AAAA"}]},
        {"keys": [{"key_id": "k", "public_key": "AAAA", "state": "signing"}]},
        {"keys": [{"key_id": "", "public_key": "AAAA", "state": "active"}]},
        {"keys": [{"key_id": "k", "public_key": "not base64!", "state": "active"}]},
        {"keys": [{"key_id": "k", "public_key": "AAAA", "state": "active", "unknown": 1}]},
        {"keys": [{"key_id": "k", "public_key": "AAAA", "state": "active", "not_before": "yesterday"}]},
        {
            "keys": [
                {
                    "key_id": "k", "public_key": "AAAA", "state": "active",
                    "not_before": "2026-01-02T00:00:00Z", "not_after": "2026-01-01T00:00:00Z",
                }
            ]
        },
    ],
)
def test_malformed_keyring_is_rejected(raw):
    with pytest.raises(KeyringError):
        keyring_from_dict(raw)


def test_duplicate_key_id_is_rejected():
    with pytest.raises(KeyringError, match="duplicate"):
        keyring_from_dict(
            {
                "keys": [
                    {"key_id": "k", "public_key": "AAAA", "state": "active"},
                    {"key_id": "k", "public_key": "BBBB", "state": "next"},
                ]
            }
        )


# --- backward compatibility ---------------------------------------------------------


def test_legacy_trusted_keys_mapping_still_verifies():
    signer = new_keypair()
    signed = _signed(signer)
    trusted = {"mesh-root-1": public_key_b64(signer)}

    assert verify_bundle(signed, trusted_keys=trusted, now=NOW).verified is True
    assert verify_bundle_signature(signed, trusted) is True

    wrong = {"mesh-root-1": public_key_b64(new_keypair())}
    assert verify_bundle(signed, trusted_keys=wrong, now=NOW).verified is False
    assert verify_bundle(signed, trusted_keys={}, now=NOW).verified is False


# --- loader and inspection helper ---------------------------------------------------


def _keyring_document(active, retired):
    return {
        "schema": KEYRING_SCHEMA,
        "keys": [
            {
                "key_id": "mesh-root-2",
                "public_key": public_key_b64(active),
                "state": "active",
                "not_before": "2026-12-01T00:00:00Z",
            },
            {"key_id": "mesh-root-1", "public_key": public_key_b64(retired), "state": "retired"},
        ],
    }


def test_loader_and_inspection_helper_list_key_states(tmp_path, monkeypatch):
    active, retired = new_keypair(), new_keypair()
    path = tmp_path / "keyring.json"
    path.write_text(json.dumps(_keyring_document(active, retired)), encoding="utf-8")

    ring = load_keyring(path)
    assert [entry.key_id for entry in ring.entries] == ["mesh-root-2", "mesh-root-1"]

    described = {item["key_id"]: item for item in ring.describe(at=NOW)}
    assert described["mesh-root-2"]["effective_state"] == "active"
    assert described["mesh-root-2"]["trusted"] is True
    assert described["mesh-root-1"]["effective_state"] == "retired"
    assert described["mesh-root-1"]["trusted"] is False

    monkeypatch.setenv("SHIELD_MESH_KEYRING", str(path))
    loaded = load_keyring_from_env()
    assert loaded is not None and loaded.source == str(path)
    monkeypatch.delenv("SHIELD_MESH_KEYRING")
    assert load_keyring_from_env() is None


def test_loader_reports_unreadable_and_invalid_json(tmp_path):
    with pytest.raises(KeyringError, match="cannot read"):
        load_keyring(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    with pytest.raises(KeyringError, match="not valid JSON"):
        load_keyring(bad)


def test_cli_keyring_inspection_lists_states(tmp_path, capsys):
    from shield.cli import main

    active, retired = new_keypair(), new_keypair()
    path = tmp_path / "keyring.json"
    path.write_text(json.dumps(_keyring_document(active, retired)), encoding="utf-8")

    assert main(["mesh", "keyring", "--keyring", str(path)]) == 0
    out = capsys.readouterr().out
    assert "mesh-root-2" in out
    assert "mesh-root-1" in out
    assert "retired" in out

    assert main(["mesh", "keyring", "--keyring", str(tmp_path / "missing.json")]) == 2
    assert "error" in capsys.readouterr().out



# --- control-plane wiring -----------------------------------------------------------


def test_mesh_control_plane_exposes_keyring_and_guards_the_signer(tmp_path):
    from shield.backend.mesh import MeshControlPlane, MeshError
    from shield.backend.store import ShieldStore

    store = ShieldStore(tmp_path / "shield.sqlite3")
    signer = new_keypair()
    ring = _keyring(_entry("mesh-root-1", signer, "active"))
    plane = MeshControlPlane(store.mesh, signer_keypair=signer, signer_keyring=ring)
    assert plane.trusted_bundle_keys() is ring

    compiled = plane.compile_bundle(tenant_id="tenant-1", force=True)
    assert compiled is not None
    assert verify_bundle_signature(compiled, ring) is True

    unusable = MeshControlPlane(
        store.mesh, signer_keypair=signer, signer_key_id="mesh-root-9", signer_keyring=ring
    )
    with pytest.raises(MeshError, match="signer key"):
        unusable.compile_bundle(tenant_id="tenant-1", force=True)
