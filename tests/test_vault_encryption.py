"""Encryption-at-rest tests for the patient vault (shield/nurse_rachel/vault.py)."""
from __future__ import annotations

import base64
import json
import os
import sqlite3
from pathlib import Path

import pytest

from shield.nurse_rachel.vault import (
    PatientVault,
    VaultDecryptionError,
    VaultKeyError,
)

KEY = b"vault-test-master-secret-32-bytes!"[:32]
OTHER_KEY = b"different-master-secret-32-bytes!!"[:32]
PATIENT = "patient_wi_medicaid_9901"
NOTE = "distinctive-plaintext-note-xyzzy"


def _vault(tmp_path: Path, key: bytes = KEY) -> PatientVault:
    return PatientVault(storage_root=tmp_path / "vaults", vault_secret_key=key)


def _raw_payloads(vault: PatientVault, patient_id: str) -> list[tuple[str, str]]:
    db_path = vault._get_db_path(patient_id)
    conn = sqlite3.connect(db_path)
    try:
        rows = []
        for table in ("vitals_log", "adl_log", "escalations"):
            rows += [(table, row[0]) for row in conn.execute(f"SELECT payload FROM {table}")]
        return rows
    finally:
        conn.close()


def test_payloads_are_ciphertext_at_rest_and_roundtrip(tmp_path: Path):
    vault = _vault(tmp_path)
    vault.record_vitals(
        PATIENT,
        {"systolic_bp": 128, "notes": NOTE, "recorded_at": "2026-11-07T12:00:00Z"},
    )
    vault.record_adl(
        PATIENT,
        {"category": "bathing", "notes": NOTE, "observed_at": "2026-11-07T13:00:00Z"},
    )
    vault.record_escalation(
        PATIENT,
        {"urgency": "high", "notes": NOTE, "recorded_at": "2026-11-07T14:00:00Z"},
    )

    for _table, stored in _raw_payloads(vault, PATIENT):
        assert stored.startswith("enc:v1:")
        assert NOTE not in stored
        assert "systolic_bp" not in stored
    # Nothing plaintext anywhere in the database file either.
    assert NOTE.encode() not in vault._get_db_path(PATIENT).read_bytes()

    history = vault.get_patient_history(PATIENT)
    assert history["vitals"][0]["systolic_bp"] == 128
    assert history["vitals"][0]["notes"] == NOTE
    assert history["adls"][0]["category"] == "bathing"
    assert history["escalations"][0]["urgency"] == "high"

    # The duplicated plaintext category/urgency columns are no longer populated.
    conn = sqlite3.connect(vault._get_db_path(PATIENT))
    try:
        assert conn.execute("SELECT category FROM adl_log").fetchone()[0] == ""
        assert conn.execute("SELECT urgency FROM escalations").fetchone()[0] == ""
    finally:
        conn.close()


def test_same_payload_encrypts_differently_each_time(tmp_path: Path):
    vault = _vault(tmp_path)
    payload = {"systolic_bp": 120, "recorded_at": "2026-11-07T12:00:00Z"}
    vault.record_vitals(PATIENT, payload)
    vault.record_vitals(PATIENT, payload)
    stored = [s for _t, s in _raw_payloads(vault, PATIENT)]
    assert len(stored) == 2 and stored[0] != stored[1]  # random nonce per record


def test_wrong_key_fails_closed(tmp_path: Path):
    vault = _vault(tmp_path)
    vault.record_vitals(PATIENT, {"notes": NOTE, "recorded_at": "2026-11-07T12:00:00Z"})
    wrong = _vault(tmp_path, key=OTHER_KEY)
    with pytest.raises(VaultDecryptionError):
        wrong.get_patient_history(PATIENT)


def test_tampered_ciphertext_fails_closed(tmp_path: Path):
    vault = _vault(tmp_path)
    vault.record_vitals(PATIENT, {"notes": NOTE, "recorded_at": "2026-11-07T12:00:00Z"})
    db_path = vault._get_db_path(PATIENT)
    conn = sqlite3.connect(db_path)
    stored = conn.execute("SELECT payload FROM vitals_log").fetchone()[0]
    raw = bytearray(base64.b64decode(stored[len("enc:v1:"):]))
    raw[-1] ^= 0x01
    conn.execute(
        "UPDATE vitals_log SET payload=?",
        ("enc:v1:" + base64.b64encode(bytes(raw)).decode(),),
    )
    conn.commit()
    conn.close()
    with pytest.raises(VaultDecryptionError):
        vault.get_patient_history(PATIENT)


def _seed_legacy_plaintext(vault: PatientVault, patient_id: str) -> None:
    db_path = vault._get_db_path(patient_id)
    conn = sqlite3.connect(db_path)
    vault._init_db(conn)
    with conn:
        conn.execute(
            "INSERT INTO vitals_log (recorded_at, payload) VALUES (?, ?)",
            ("2026-11-01T12:00:00Z", json.dumps({"systolic_bp": 131, "notes": NOTE})),
        )
        conn.execute(
            "INSERT INTO adl_log (observed_at, category, payload) VALUES (?, ?, ?)",
            ("2026-11-01T13:00:00Z", "bathing", json.dumps({"category": "bathing", "notes": NOTE})),
        )
        conn.execute(
            "INSERT INTO escalations (dispatched_at, urgency, payload) VALUES (?, ?, ?)",
            ("2026-11-01T14:00:00Z", "high", json.dumps({"urgency": "high", "notes": NOTE})),
        )
    conn.close()


def test_migrate_plaintext_encrypts_legacy_rows(tmp_path: Path):
    vault = _vault(tmp_path)
    _seed_legacy_plaintext(vault, PATIENT)
    assert NOTE.encode() in vault._get_db_path(PATIENT).read_bytes()

    assert vault.migrate_plaintext(PATIENT) == 3
    assert vault.migrate_plaintext(PATIENT) == 0  # idempotent
    for _table, stored in _raw_payloads(vault, PATIENT):
        assert stored.startswith("enc:v1:")
    assert NOTE.encode() not in vault._get_db_path(PATIENT).read_bytes()

    history = vault.get_patient_history(PATIENT)
    assert history["vitals"][0]["systolic_bp"] == 131
    assert history["adls"][0]["category"] == "bathing"
    assert history["escalations"][0]["urgency"] == "high"


def test_legacy_plaintext_is_encrypted_on_read(tmp_path: Path):
    vault = _vault(tmp_path)
    _seed_legacy_plaintext(vault, PATIENT)
    history = vault.get_patient_history(PATIENT)
    assert history["vitals"][0]["notes"] == NOTE
    for _table, stored in _raw_payloads(vault, PATIENT):
        assert stored.startswith("enc:v1:")


def test_migrate_all_patients(tmp_path: Path):
    vault = _vault(tmp_path)
    _seed_legacy_plaintext(vault, PATIENT)
    _seed_legacy_plaintext(vault, "patient_other_1")
    assert vault.migrate_plaintext() == 6


def test_key_from_environment(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SHIELD_VAULT_KEY", base64.b64encode(os.urandom(32)).decode())
    vault = PatientVault(storage_root=tmp_path / "vaults")
    vault.record_vitals(PATIENT, {"notes": NOTE, "recorded_at": "2026-11-07T12:00:00Z"})
    assert vault.get_patient_history(PATIENT)["vitals"][0]["notes"] == NOTE


def test_missing_key_fails_closed_in_production(tmp_path: Path, monkeypatch):
    monkeypatch.delenv("SHIELD_VAULT_KEY", raising=False)
    with pytest.raises(VaultKeyError):
        PatientVault(storage_root=tmp_path / "vaults", production=True)
    # Fail-closed outside production too: no ephemeral/plaintext fallback.
    with pytest.raises(VaultKeyError):
        PatientVault(storage_root=tmp_path / "vaults")


def test_malformed_or_wrong_size_env_key_fails_closed(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("SHIELD_VAULT_KEY", "not!base64!")
    with pytest.raises(VaultKeyError):
        PatientVault(storage_root=tmp_path / "vaults", production=True)
    monkeypatch.setenv("SHIELD_VAULT_KEY", base64.b64encode(b"too-short").decode())
    with pytest.raises(VaultKeyError):
        PatientVault(storage_root=tmp_path / "vaults", production=True)


def test_short_explicit_key_fails_closed(tmp_path: Path):
    with pytest.raises(VaultKeyError):
        PatientVault(storage_root=tmp_path / "vaults", vault_secret_key=b"short")


def test_tokenization_is_deterministic_and_key_bound(tmp_path: Path):
    vault = _vault(tmp_path)
    token = vault.tokenize_patient_id(PATIENT)
    assert token == vault.tokenize_patient_id(PATIENT)
    assert vault.resolve_token(token) == PATIENT
    assert _vault(tmp_path, key=OTHER_KEY).tokenize_patient_id(PATIENT) != token
