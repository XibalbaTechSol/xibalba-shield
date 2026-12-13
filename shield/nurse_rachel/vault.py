"""Patient vault and PHI de-identification boundary for client endpoints.

Payloads are encrypted at rest with AES-256-GCM (random 96-bit nonce per
record, associated data binding each ciphertext to its patient database and
table) before they are written to the per-patient SQLite store.  The stored
form is ``enc:v1:<base64(nonce || ciphertext)>`` in the existing ``payload``
TEXT column, so no schema change is needed.  Rows written by older versions
in plaintext JSON are detected on read, returned to the caller, and
re-encrypted in place; :meth:`PatientVault.migrate_plaintext` does the same
eagerly for one patient or for every patient database under the storage
root.

Key material comes from the ``vault_secret_key`` argument or, when that is
omitted, from the ``SHIELD_VAULT_KEY`` environment variable (base64-encoded
32 bytes).  There is no built-in or fallback key: construction fails closed
with :class:`VaultKeyError` when no usable key is configured, in production
mode and otherwise.  Encryption and patient-tokenization subkeys are derived
from the master secret with HKDF-SHA256 under distinct info labels, so the
two uses never share raw key material.

What this does *not* encrypt: the SQLite file structure itself, the
per-patient filename (a truncated hash of the patient id), and the
``recorded_at``/``observed_at``/``dispatched_at`` timestamp columns, which
are kept in plaintext for retention/ordering.  The duplicated
``category``/``urgency`` columns are no longer populated (the values live
only inside the encrypted payload).  This module supports an
encryption-at-rest control; it does not by itself make a deployment
HIPAA-compliant.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VAULT_KEY_ENV = "SHIELD_VAULT_KEY"
_CIPHERTEXT_PREFIX = "enc:v1:"
_NONCE_BYTES = 12
_MIN_SECRET_BYTES = 16
_TABLES = ("vitals_log", "adl_log", "escalations")


class VaultKeyError(RuntimeError):
    """No usable vault key is configured; the vault refuses to operate."""


class VaultDecryptionError(RuntimeError):
    """A stored payload could not be authenticated/decrypted (wrong key or tampering)."""


def _production_mode(explicit: Optional[bool]) -> bool:
    if explicit is not None:
        return explicit
    if os.environ.get("SHIELD_VAULT_PRODUCTION", "").strip() == "1":
        return True
    return os.environ.get("SHIELD_ENV", "").strip().lower() in ("production", "prod")


def _resolve_master_secret(
    vault_secret_key: Optional[bytes], *, production: bool
) -> bytes:
    if vault_secret_key is not None:
        secret = bytes(vault_secret_key)
        if len(secret) < _MIN_SECRET_BYTES:
            raise VaultKeyError(
                f"vault_secret_key must be at least {_MIN_SECRET_BYTES} bytes; "
                "refusing to operate with a weak key"
            )
        return secret
    encoded = os.environ.get(VAULT_KEY_ENV, "").strip()
    if encoded:
        try:
            secret = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise VaultKeyError(
                f"{VAULT_KEY_ENV} is not valid base64; refusing to operate"
            ) from exc
        if len(secret) != 32:
            raise VaultKeyError(
                f"{VAULT_KEY_ENV} must decode to exactly 32 bytes "
                f"(got {len(secret)}); refusing to operate"
            )
        return secret
    mode = "production" if production else "non-production"
    raise VaultKeyError(
        f"no vault key configured ({mode} mode): pass vault_secret_key or set "
        f"{VAULT_KEY_ENV} to a base64-encoded 32-byte key; the vault fails "
        "closed rather than storing PHI in plaintext or under an ephemeral key"
    )


def _derive_subkey(master_secret: bytes, info: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=info
    ).derive(master_secret)


class PatientVault:
    """Authenticated-encryption per-patient local store and tokenization boundary.

    See the module docstring for the encryption format, key sources, and the
    fields that remain in plaintext.  ``production=True`` (or
    ``SHIELD_VAULT_PRODUCTION=1`` / ``SHIELD_ENV=production``) is recorded
    for callers/diagnostics; key requirements are fail-closed either way.
    """

    def __init__(
        self,
        storage_root: Path,
        vault_secret_key: Optional[bytes] = None,
        *,
        production: Optional[bool] = None,
    ):
        self.production = _production_mode(production)
        master_secret = _resolve_master_secret(
            vault_secret_key, production=self.production
        )
        self._aesgcm = AESGCM(
            _derive_subkey(master_secret, b"shield.patient-vault.payload-encryption.v1")
        )
        self._token_key = _derive_subkey(
            master_secret, b"shield.patient-vault.patient-tokenization.v1"
        )
        self.storage_root = Path(storage_root)
        self.storage_root.mkdir(parents=True, exist_ok=True)
        try:
            self.storage_root.chmod(0o700)
        except OSError:
            pass
        self._token_map: Dict[str, str] = {}  # token -> real patient_id

    # -- tokenization -----------------------------------------------------

    def tokenize_patient_id(self, patient_id: str) -> str:
        """Derive a deterministic, irreversible surrogate token for inference prompts."""
        h = hmac.new(self._token_key, patient_id.encode("utf-8"), hashlib.sha256)
        token = f"SUBJECT_{h.hexdigest()[:12].upper()}"
        self._token_map[token] = patient_id
        return token

    def resolve_token(self, token: str) -> Optional[str]:
        """Resolve surrogate token back to real patient_id within secure local memory."""
        return self._token_map.get(token)

    # -- encryption helpers ------------------------------------------------

    def _aad(self, patient_db_name: str, table: str) -> bytes:
        return f"shield.patient-vault.v1:{patient_db_name}:{table}".encode("utf-8")

    def _encrypt_payload(self, patient_db_name: str, table: str, payload: Dict[str, Any]) -> str:
        nonce = os.urandom(_NONCE_BYTES)
        plaintext = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ciphertext = self._aesgcm.encrypt(nonce, plaintext, self._aad(patient_db_name, table))
        return _CIPHERTEXT_PREFIX + base64.b64encode(nonce + ciphertext).decode("ascii")

    def _decrypt_payload(self, patient_db_name: str, table: str, stored: str) -> Dict[str, Any]:
        try:
            raw = base64.b64decode(stored[len(_CIPHERTEXT_PREFIX):], validate=True)
            nonce, ciphertext = raw[:_NONCE_BYTES], raw[_NONCE_BYTES:]
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, self._aad(patient_db_name, table))
        except (ValueError, InvalidTag) as exc:
            raise VaultDecryptionError(
                "stored vault payload failed authentication/decryption "
                "(wrong vault key or tampered ciphertext); refusing to return it"
            ) from exc
        return json.loads(plaintext.decode("utf-8"))

    @staticmethod
    def _is_encrypted(stored: str) -> bool:
        return stored.startswith(_CIPHERTEXT_PREFIX)

    # -- storage ------------------------------------------------------------

    def _get_db_path(self, patient_id: str) -> Path:
        """Isolated database path per patient. Zero cross-tenant storage."""
        h = hashlib.sha256(patient_id.encode("utf-8")).hexdigest()[:16]
        return self.storage_root / f"patient_{h}.db"

    def _connect(self, db_path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(db_path)
        try:
            db_path.chmod(0o600)
        except OSError:
            pass
        self._init_db(conn)
        return conn

    def _init_db(self, conn: sqlite3.Connection):
        with conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS vitals_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    recorded_at TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS adl_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    observed_at TEXT NOT NULL,
                    category TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS escalations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    dispatched_at TEXT NOT NULL,
                    urgency TEXT NOT NULL,
                    payload TEXT NOT NULL
                )
                """
            )

    def record_vitals(self, patient_id: str, vitals_payload: Dict[str, Any]):
        db_path = self._get_db_path(patient_id)
        conn = self._connect(db_path)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO vitals_log (recorded_at, payload) VALUES (?, ?)",
                    (
                        vitals_payload.get("recorded_at", ""),
                        self._encrypt_payload(db_path.name, "vitals_log", vitals_payload),
                    ),
                )
        finally:
            conn.close()

    def record_adl(self, patient_id: str, adl_payload: Dict[str, Any]):
        db_path = self._get_db_path(patient_id)
        conn = self._connect(db_path)
        try:
            with conn:
                # category stays inside the encrypted payload only; the
                # plaintext column is left empty (see module docstring).
                conn.execute(
                    "INSERT INTO adl_log (observed_at, category, payload) VALUES (?, ?, ?)",
                    (
                        adl_payload.get("observed_at", ""),
                        "",
                        self._encrypt_payload(db_path.name, "adl_log", adl_payload),
                    ),
                )
        finally:
            conn.close()

    def record_escalation(self, patient_id: str, escalation_payload: Dict[str, Any]):
        db_path = self._get_db_path(patient_id)
        conn = self._connect(db_path)
        try:
            with conn:
                conn.execute(
                    "INSERT INTO escalations (dispatched_at, urgency, payload) VALUES (?, ?, ?)",
                    (
                        escalation_payload.get("recorded_at", ""),
                        "",
                        self._encrypt_payload(db_path.name, "escalations", escalation_payload),
                    ),
                )
        finally:
            conn.close()

    def _read_table(
        self, conn: sqlite3.Connection, db_path: Path, table: str
    ) -> List[Dict[str, Any]]:
        rows = conn.execute(
            f"SELECT id, payload FROM {table} ORDER BY id DESC"  # table is a fixed literal
        ).fetchall()
        records: List[Dict[str, Any]] = []
        for row_id, stored in rows:
            if self._is_encrypted(stored):
                records.append(self._decrypt_payload(db_path.name, table, stored))
            else:
                # Legacy plaintext row: parse, return, and re-encrypt in
                # place so plaintext does not survive the read.
                payload = json.loads(stored)
                self._rewrite_row(conn, db_path, table, row_id, payload)
                records.append(payload)
        return records

    def _rewrite_row(
        self,
        conn: sqlite3.Connection,
        db_path: Path,
        table: str,
        row_id: int,
        payload: Dict[str, Any],
    ) -> None:
        encrypted = self._encrypt_payload(db_path.name, table, payload)
        with conn:
            if table == "adl_log":
                conn.execute(
                    "UPDATE adl_log SET payload=?, category='' WHERE id=?",
                    (encrypted, row_id),
                )
            elif table == "escalations":
                conn.execute(
                    "UPDATE escalations SET payload=?, urgency='' WHERE id=?",
                    (encrypted, row_id),
                )
            else:
                conn.execute(
                    f"UPDATE {table} SET payload=? WHERE id=?", (encrypted, row_id)
                )

    def get_patient_history(self, patient_id: str) -> Dict[str, List[Dict[str, Any]]]:
        db_path = self._get_db_path(patient_id)
        if not db_path.exists():
            return {"vitals": [], "adls": [], "escalations": []}

        conn = self._connect(db_path)
        try:
            return {
                "vitals": self._read_table(conn, db_path, "vitals_log"),
                "adls": self._read_table(conn, db_path, "adl_log"),
                "escalations": self._read_table(conn, db_path, "escalations"),
            }
        finally:
            conn.close()

    def migrate_plaintext(self, patient_id: Optional[str] = None) -> int:
        """Encrypt every legacy plaintext payload in place; return rows migrated.

        With ``patient_id`` only that patient's database is migrated;
        otherwise every ``patient_*.db`` under the storage root is.  Already
        encrypted rows are left untouched, so this is idempotent.  Run it
        once after deploying the encrypted vault (reads also migrate lazily).
        """
        if patient_id is not None:
            db_paths = [self._get_db_path(patient_id)]
        else:
            db_paths = sorted(self.storage_root.glob("patient_*.db"))
        migrated = 0
        for db_path in db_paths:
            if not db_path.exists():
                continue
            conn = self._connect(db_path)
            try:
                for table in _TABLES:
                    rows = conn.execute(
                        f"SELECT id, payload FROM {table}"  # table is a fixed literal
                    ).fetchall()
                    for row_id, stored in rows:
                        if not self._is_encrypted(stored):
                            self._rewrite_row(
                                conn, db_path, table, row_id, json.loads(stored)
                            )
                            migrated += 1
            finally:
                conn.close()
        return migrated
