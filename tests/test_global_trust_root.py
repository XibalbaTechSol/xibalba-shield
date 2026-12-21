"""Separate GLOBAL trust root for cross-tenant mesh bundles.

The global trust root is a different key, keyring file and key-id namespace from
the tenant mesh signer. These tests cover the domain marker, the no-fallback
rule, rotation overlap and the retired/expired acceptance split. Cross-tenant
sharing itself stays blocked by docs/design/cross-tenant-privacy-review.md; this
only proves the trust-root gate.
"""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from shield.immunity.bundle import sign_bundle, verify_bundle, verify_global_bundle
from shield.immunity.keyring import (
    GLOBAL_KEYRING_ENV,
    GLOBAL_KEY_ID_PREFIX,
    TRUST_DOMAIN_GLOBAL,
    TRUST_DOMAIN_TENANT,
    KeyringEntry,
    KeyringError,
    MeshKeyring,
    key_id_domain,
    keyring_from_dict,
    load_global_keyring,
    load_global_keyring_from_env,
)
from tests.mesh_test_support import bundle, new_keypair, public_key_b64

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
LATER = NOW + timedelta(days=10)
BUNDLE_TIME = "2026-12-20T10:00:00Z"

GLOBAL_KEY_ID = "mesh-global-1"
TENANT_KEY_ID = "mesh-root-1"


def _entry(key_id, keypair, state="active", *, not_before=None, not_after=None):
    return KeyringEntry(
        key_id=key_id,
        public_key=public_key_b64(keypair),
        state=state,
        not_before=not_before,
        not_after=not_after,
    )


def _global_ring(*entries):
    return MeshKeyring(tuple(entries), source="global-keyring", domain=TRUST_DOMAIN_GLOBAL)


def _signed(keypair, *, key_id=GLOBAL_KEY_ID, created_at=BUNDLE_TIME):
    return sign_bundle(replace(bundle(), created_at=created_at), keypair, key_id=key_id)


def _global_entry(keypair, **overrides):
    values = {
        "not_before": NOW - timedelta(days=30),
        "not_after": NOW + timedelta(days=60),
    }
    values.update(overrides)
    return _entry(GLOBAL_KEY_ID, keypair, **values)


def _global_keyring_document(keypair, *, key_id=GLOBAL_KEY_ID, **overrides):
    entry = {
        "key_id": key_id,
        "public_key": public_key_b64(keypair),
        "state": "active",
        "not_before": "2026-01-01T00:00:00Z",
        "not_after": "2026-12-31T00:00:00Z",
    }
    entry.update(overrides)
    return {"schema": "shield.mesh_keyring/v1", "keys": [entry]}


# --- domain marker -------------------------------------------------------------------


def test_key_id_namespace_is_the_domain_marker():
    assert key_id_domain(GLOBAL_KEY_ID) == TRUST_DOMAIN_GLOBAL
    assert key_id_domain(GLOBAL_KEY_ID_PREFIX + "7") == TRUST_DOMAIN_GLOBAL
    assert key_id_domain(TENANT_KEY_ID) == TRUST_DOMAIN_TENANT


# --- the positive path ---------------------------------------------------------------


def test_global_bundle_signed_by_global_key_verifies():
    signer = new_keypair()
    ring = _global_ring(_global_entry(signer))
    signed = _signed(signer)

    result = verify_bundle(
        signed, trusted_keys=ring, now=NOW, require_current_key=True, trust_domain=TRUST_DOMAIN_GLOBAL
    )
    assert result.verified is True
    assert result.bundle == signed

    assert verify_global_bundle(signed, global_keyring=ring, now=NOW).verified is True


# --- domain confusion is refused ------------------------------------------------------


def test_tenant_key_is_rejected_for_a_global_bundle():
    tenant_signer = new_keypair()
    global_ring = _global_ring(_global_entry(new_keypair()))
    signed = _signed(tenant_signer, key_id=TENANT_KEY_ID)

    result = verify_bundle(
        signed, trusted_keys=global_ring, now=NOW, trust_domain=TRUST_DOMAIN_GLOBAL
    )
    assert result.verified is False
    assert "tenant signing key" in (result.reason or "")
    assert "cannot verify a global bundle" in (result.reason or "")

    assert verify_global_bundle(signed, global_keyring=global_ring, now=NOW).verified is False


def test_global_key_is_rejected_for_a_tenant_bundle():
    global_signer = new_keypair()
    signed = _signed(global_signer)
    # A flat mapping can hold a global key id; the namespace check still refuses it.
    trusted = {GLOBAL_KEY_ID: public_key_b64(global_signer)}

    result = verify_bundle(signed, trusted_keys=trusted, now=NOW, trust_domain=TRUST_DOMAIN_TENANT)
    assert result.verified is False
    assert "global signing key" in (result.reason or "")
    assert "cannot verify a tenant bundle" in (result.reason or "")

    global_ring = _global_ring(_global_entry(global_signer))
    assert (
        verify_bundle(signed, trusted_keys=global_ring, now=NOW, trust_domain=TRUST_DOMAIN_TENANT).verified
        is False
    )


def test_keyring_domain_must_match_the_bundle_domain():
    signer = new_keypair()
    tenant_ring = MeshKeyring((_entry(TENANT_KEY_ID, signer),))
    signed = _signed(signer, key_id=TENANT_KEY_ID)

    result = verify_bundle(
        signed, trusted_keys=tenant_ring, now=NOW, trust_domain=TRUST_DOMAIN_GLOBAL
    )
    assert result.verified is False
    # The key id is checked first: a tenant key never verifies a global bundle.
    assert "tenant signing key" in (result.reason or "")


# --- retired / expired: audit vs acceptance -------------------------------------------


def test_retired_global_key_is_not_accepted_but_historical_verify_works():
    signer = new_keypair()
    ring = _global_ring(_global_entry(signer, state="retired"))
    signed = _signed(signer)  # created_at inside the retired key's window

    assert verify_bundle(signed, trusted_keys=ring, now=LATER, trust_domain=TRUST_DOMAIN_GLOBAL).verified is True
    assert verify_global_bundle(
        signed, global_keyring=ring, now=LATER, require_current_key=False
    ).verified is True

    rejected = verify_global_bundle(signed, global_keyring=ring, now=LATER)  # acceptance
    assert rejected.verified is False
    assert "verification time" in (rejected.reason or "")
    assert "retired" in (rejected.reason or "")


def test_expired_global_key_is_not_accepted_but_historical_verify_works():
    signer = new_keypair()
    ring = _global_ring(_global_entry(signer, not_after=NOW))
    signed = _signed(signer)  # created at 10:00, before the 12:00 expiry

    assert verify_bundle(signed, trusted_keys=ring, now=LATER, trust_domain=TRUST_DOMAIN_GLOBAL).verified is True

    rejected = verify_global_bundle(signed, global_keyring=ring, now=LATER)
    assert rejected.verified is False
    assert "expired" in (rejected.reason or "")


# --- no fallback ---------------------------------------------------------------------


def test_missing_global_keyring_refuses_and_never_uses_tenant_keys(tmp_path):
    signer = new_keypair()
    signed = _signed(signer)
    tenant_path = tmp_path / "tenant-keyring.json"
    tenant_path.write_text(
        json.dumps(
            {
                "schema": "shield.mesh_keyring/v1",
                "keys": [
                    {
                        "key_id": GLOBAL_KEY_ID,  # even a tenant file holding the global id is not consulted
                        "public_key": public_key_b64(signer),
                        "state": "active",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    # Only SHIELD_MESH_KEYRING is set: the global root is unconfigured, so refuse.
    result = verify_global_bundle(signed, environ={"SHIELD_MESH_KEYRING": str(tenant_path)})
    assert result.verified is False
    assert "no global mesh keyring is configured" in (result.reason or "")

    assert verify_global_bundle(signed, global_keyring=None, environ={}).verified is False
    # And an empty key set is not a trust root either.
    assert verify_bundle(
        signed, trusted_keys={}, now=NOW, trust_domain=TRUST_DOMAIN_GLOBAL
    ).verified is False


def test_global_keyring_is_loaded_from_its_own_env_var(tmp_path, monkeypatch):
    signer = new_keypair()
    path = tmp_path / "global-keyring.json"
    path.write_text(json.dumps(_global_keyring_document(signer)), encoding="utf-8")
    signed = _signed(signer)

    monkeypatch.setenv(GLOBAL_KEYRING_ENV, str(path))
    loaded = load_global_keyring_from_env()
    assert loaded is not None and loaded.domain == TRUST_DOMAIN_GLOBAL
    assert verify_global_bundle(signed, now=NOW).verified is True

    monkeypatch.delenv(GLOBAL_KEYRING_ENV)
    assert load_global_keyring_from_env() is None


# --- malformed keyrings --------------------------------------------------------------


def test_malformed_global_keyring_refuses(tmp_path):
    signer = new_keypair()
    signed = _signed(signer)

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not json", encoding="utf-8")
    result = verify_global_bundle(signed, environ={GLOBAL_KEYRING_ENV: str(bad_json)})
    assert result.verified is False
    assert "unusable" in (result.reason or "")

    tenant_id_in_global_file = tmp_path / "mixed.json"
    tenant_id_in_global_file.write_text(
        json.dumps(_global_keyring_document(signer, key_id=TENANT_KEY_ID)), encoding="utf-8"
    )
    result = verify_global_bundle(signed, environ={GLOBAL_KEYRING_ENV: str(tenant_id_in_global_file)})
    assert result.verified is False
    assert "unusable" in (result.reason or "")
    with pytest.raises(KeyringError, match="not allowed in a global keyring"):
        load_global_keyring(tenant_id_in_global_file)


def test_mixed_domains_and_overlong_global_windows_are_rejected():
    signer = new_keypair()
    with pytest.raises(KeyringError, match="not allowed in a tenant keyring"):
        keyring_from_dict({"keys": [{"key_id": GLOBAL_KEY_ID, "public_key": public_key_b64(signer), "state": "active"}]})
    with pytest.raises(KeyringError, match="not allowed in a global keyring"):
        keyring_from_dict(
            {"keys": [{"key_id": TENANT_KEY_ID, "public_key": public_key_b64(signer), "state": "active"}]},
            domain=TRUST_DOMAIN_GLOBAL,
        )
    with pytest.raises(KeyringError, match="must declare"):
        keyring_from_dict(
            {"keys": [{"key_id": GLOBAL_KEY_ID, "public_key": public_key_b64(signer), "state": "active"}]},
            domain=TRUST_DOMAIN_GLOBAL,
        )
    with pytest.raises(KeyringError, match="validity window exceeds"):
        keyring_from_dict(
            {
                "keys": [
                    {
                        "key_id": GLOBAL_KEY_ID,
                        "public_key": public_key_b64(signer),
                        "state": "active",
                        "not_before": "2026-01-01T00:00:00Z",
                        "not_after": "2028-01-01T00:00:00Z",
                    }
                ]
            },
            domain=TRUST_DOMAIN_GLOBAL,
        )


# --- rotation overlap ---------------------------------------------------------------


def test_rotation_overlap_accepts_both_global_keys():
    old, new = new_keypair(), new_keypair()
    ring = _global_ring(
        _entry(
            "mesh-global-1", old, "active",
            not_before=NOW - timedelta(days=300), not_after=NOW + timedelta(days=1),
        ),
        _entry(
            "mesh-global-2", new, "next",
            not_before=NOW - timedelta(days=1), not_after=NOW + timedelta(days=300),
        ),
    )

    assert verify_global_bundle(_signed(old, key_id="mesh-global-1"), global_keyring=ring, now=NOW).verified is True
    assert verify_global_bundle(_signed(new, key_id="mesh-global-2"), global_keyring=ring, now=NOW).verified is True

    # After the overlap closes the old key is expired for acceptance.
    later = NOW + timedelta(days=2)
    assert verify_global_bundle(_signed(old, key_id="mesh-global-1"), global_keyring=ring, now=later).verified is False


# --- control-plane wiring -----------------------------------------------------------


def test_control_plane_keeps_the_global_root_separate(tmp_path):
    from shield.backend.mesh import MeshControlPlane
    from shield.backend.store import ShieldStore

    store = ShieldStore(tmp_path / "shield.sqlite3")
    tenant_signer, global_signer = new_keypair(), new_keypair()
    global_ring = _global_ring(_global_entry(global_signer))

    plane = MeshControlPlane(
        store.mesh,
        signer_keypair=tenant_signer,
        global_signer_keypair=global_signer,
        global_signer_keyring=global_ring,
    )
    assert plane.trusted_global_bundle_keys() is global_ring
    assert verify_global_bundle(_signed(global_signer), global_keyring=plane.trusted_global_bundle_keys(), now=NOW).verified is True

    with pytest.raises(ValueError, match="global_signer_keyring"):
        MeshControlPlane(store.mesh, global_signer_keyring=MeshKeyring((_entry(TENANT_KEY_ID, tenant_signer),)))
    with pytest.raises(ValueError, match="global namespace"):
        MeshControlPlane(store.mesh, signer_key_id=GLOBAL_KEY_ID)
    with pytest.raises(ValueError, match="must start with"):
        MeshControlPlane(store.mesh, global_signer_key_id=TENANT_KEY_ID)
    with pytest.raises(ValueError, match="must not reuse"):
        MeshControlPlane(store.mesh, signer_keypair=tenant_signer, global_signer_keypair=tenant_signer)

    no_global = MeshControlPlane(store.mesh, signer_keypair=tenant_signer)
    refused = no_global.verify_global_bundle(_signed(global_signer), now=NOW)
    assert refused.verified is False
    assert "no global mesh keyring is configured" in (refused.reason or "")
