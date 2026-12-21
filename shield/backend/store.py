"""SQLite persistence for the Shield platform MVP backend."""

from __future__ import annotations

import os
import hashlib
import hmac
import json
import re
import secrets
import sqlite3
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config.loader import ConfigError, PolicyBundle, load_policy_bundle
from .entitlement_issuer import enrollment_gate_zone
from .pairing_security import (
    PairingRedemptionError,
    capped_ttl_seconds,
    claim_redemption,
    ensure_pairing_security_schema,
    public_pairing_status,
    release_redemption,
    validate_callback_url,
)
from .free_tier import FreeTierPressure
from .mesh import MeshControlPlane
from .mesh_store import create_mesh_store, mesh_postgres_dsn
from .plans_store import PlanStore
from .response_store import ResponseLedgerStore
from .usage_ledger import UsageLedgerStore
from .shield_billing import ShieldBilling, supabase_durability
from ..remediation_store import RemediationPlanStore
from ..sentry.store import SentryDefenseStore


def _binding_bytes(*, tenant_id: str, device_id: str, agent_id: str) -> bytes:
    return json.dumps(
        {"schema": "xibalba.shield.device-agent-binding.v1", "tenant_id": tenant_id, "device_id": device_id, "agent_id": agent_id},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


class TenantExistsError(ValueError):
    """Signup named a tenant that already exists."""


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _password_hash(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if len(password) < 10:
        raise ValueError("password must be at least 10 characters")
    salt = salt or secrets.token_bytes(16)
    return salt.hex(), hashlib.scrypt(password.encode(), salt=salt, n=16384, r=8, p=1).hex()

def _password_matches(password: str, salt_hex: str, digest_hex: str) -> bool:
    try:
        _, candidate = _password_hash(password, bytes.fromhex(salt_hex))
        return secrets.compare_digest(candidate, digest_hex)
    except (ValueError, TypeError):
        return False


@dataclass(frozen=True)
class Enrollment:
    tenant_id: str
    device_id: str
    device_role: str
    device_token: str
    device_config: dict[str, Any]


class _BufferedCursor:
    """A query result read completely while the connection lock was held.

    Callers use `execute(...).fetchone()` and friends. A live sqlite3 cursor steps its statement
    on every fetch, so returning one let that stepping run outside the lock while other request
    threads used the same connection. Valid sessions then came back as None (random 401s) or
    raised IndexError. Buffering moves every step under the lock.
    """

    __slots__ = ("_rows", "_pos", "rowcount", "lastrowid", "description")

    def __init__(self, cursor: sqlite3.Cursor) -> None:
        self.description = cursor.description
        self._rows = cursor.fetchall() if cursor.description is not None else []
        self._pos = 0
        self.rowcount = cursor.rowcount
        self.lastrowid = cursor.lastrowid

    def fetchone(self) -> Any:
        if self._pos >= len(self._rows):
            return None
        row = self._rows[self._pos]
        self._pos += 1
        return row

    def fetchmany(self, size: int = 1) -> list[Any]:
        rows = self._rows[self._pos : self._pos + size]
        self._pos += len(rows)
        return rows

    def fetchall(self) -> list[Any]:
        rows = self._rows[self._pos :]
        self._pos = len(self._rows)
        return rows

    def __iter__(self) -> Any:
        while (row := self.fetchone()) is not None:
            yield row

    def close(self) -> None:
        self._pos = len(self._rows)


class _ThreadSafeConnection:
    """Thread-safe proxy for sqlite3.Connection under concurrent HTTP requests."""

    def __init__(self, conn: sqlite3.Connection) -> None:
        self._raw_conn = conn
        self._lock = threading.RLock()

    def execute(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return _BufferedCursor(self._raw_conn.execute(*args, **kwargs))

    def executemany(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return _BufferedCursor(self._raw_conn.executemany(*args, **kwargs))

    def executescript(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return self._raw_conn.executescript(*args, **kwargs)

    def commit(self) -> None:
        with self._lock:
            self._raw_conn.commit()

    def close(self) -> None:
        with self._lock:
            self._raw_conn.close()

    def cursor(self, *args: Any, **kwargs: Any) -> Any:
        with self._lock:
            return self._raw_conn.cursor(*args, **kwargs)

    def __enter__(self) -> _ThreadSafeConnection:
        self._lock.acquire()
        self._raw_conn.__enter__()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        try:
            return self._raw_conn.__exit__(exc_type, exc_val, exc_tb)
        finally:
            self._lock.release()

    def __getattr__(self, name: str) -> Any:
        return getattr(self._raw_conn, name)


class ShieldStore:
    def __init__(self, db_path: Path | str):
        self.db_path = Path(db_path)
        if self.db_path != Path(":memory:"):
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
        raw = sqlite3.connect(self.db_path, check_same_thread=False, timeout=10.0)
        raw.row_factory = sqlite3.Row
        self._conn = _ThreadSafeConnection(raw)
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self.init_schema()
        self.plans = PlanStore(self._conn)
        self.plans.init_schema()
        self.response = ResponseLedgerStore(self._conn)
        self.response.init_schema()
        self.usage = UsageLedgerStore(self._conn, enrolled_agent_id=self.enrolled_agent_id)
        self.usage.init_schema()
        self.billing = ShieldBilling(self._conn, self.plans, durable=supabase_durability(self.db_path))
        self.billing.init_schema()
        self.free_tier = FreeTierPressure(self._conn, self.plans, self.billing)
        self.free_tier.init_schema()
        self.remediation = RemediationPlanStore(self._conn)
        self.remediation.init_schema()
        self.sentry = SentryDefenseStore(self._conn)
        self.sentry.init_schema()
        self.mesh = create_mesh_store(postgres_dsn=mesh_postgres_dsn(), sqlite_conn=self._conn)
        self.mesh.init_schema()
        self.mesh_control = MeshControlPlane(self.mesh)
        self.bootstrap_admin_from_environment()

    def close(self) -> None:
        self.mesh.close()
        self._conn.close()

    def init_schema(self) -> None:
        self._conn.executescript(
            """
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS tenants (
                tenant_id TEXT PRIMARY KEY,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS accounts (
                account_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                password_salt TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT "active",
                role TEXT NOT NULL DEFAULT "tenant_admin",
                email_verified INTEGER NOT NULL DEFAULT 1,
                approval_status TEXT NOT NULL DEFAULT "approved",
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS account_tenant_memberships (
                account_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'tenant_admin',
                created_at TEXT NOT NULL,
                PRIMARY KEY (account_id, tenant_id),
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT,
                email TEXT,
                event_type TEXT NOT NULL,
                detail TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS password_reset_tokens (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                expires_at TEXT NOT NULL,
                used_at TEXT,
                created_at TEXT NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );

            -- One row per operator sign-in, bound to the account and the tenant it was issued for.
            -- Mirrors Cortex's per-account sessions so concurrent operators never revoke each other.
            CREATE TABLE IF NOT EXISTS account_sessions (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                expires_at TEXT NOT NULL,
                revoked_at TEXT,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS oauth_identities (
                id TEXT PRIMARY KEY,
                account_id TEXT NOT NULL,
                provider TEXT NOT NULL,
                provider_user_id TEXT NOT NULL,
                email TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (account_id) REFERENCES accounts(account_id) ON DELETE CASCADE,
                UNIQUE(provider, provider_user_id)
            );
            CREATE INDEX IF NOT EXISTS idx_oauth_identities_account ON oauth_identities(account_id);
            CREATE INDEX IF NOT EXISTS idx_oauth_identities_email ON oauth_identities(email);

            CREATE TABLE IF NOT EXISTS tenant_admin_tokens (
                tenant_id TEXT PRIMARY KEY,
                token_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_used_at TEXT,
                expires_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS devices (
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                device_role TEXT NOT NULL DEFAULT '',
                device_token_hash TEXT NOT NULL,
                agent_label TEXT NOT NULL DEFAULT 'xibalba-shield',
                integrity_agent_id TEXT,
                registration_status TEXT NOT NULL DEFAULT 'unregistered',
                memory_scope TEXT NOT NULL DEFAULT 'device',
                synthetic INTEGER NOT NULL DEFAULT 0,
                last_seen_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, device_id),
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS device_agent_bindings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                agent_id TEXT NOT NULL,
                registration_status TEXT NOT NULL,
                bound_at TEXT NOT NULL,
                unbound_at TEXT,
                binding_proof TEXT,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_device_agent_bindings_active
                ON device_agent_bindings(tenant_id, device_id, unbound_at);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_device_agent_bindings_active_pair
                ON device_agent_bindings(tenant_id, device_id, agent_id) WHERE unbound_at IS NULL;

            CREATE TABLE IF NOT EXISTS device_pairing_requests (
                id TEXT PRIMARY KEY,
                user_code TEXT NOT NULL UNIQUE,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                device_type TEXT NOT NULL DEFAULT 'virtual',
                agent_did TEXT NOT NULL,
                agent_name TEXT NOT NULL DEFAULT 'shield-agent',
                agent_public_key TEXT,
                callback_url TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                approved_account_id TEXT,
                approved_tenant_id TEXT,
                issued_device_token TEXT,
                redemption_secret_hash TEXT,
                redeemed_at TEXT
            );
            CREATE INDEX IF NOT EXISTS idx_device_pairing_user_code
                ON device_pairing_requests(user_code);
            CREATE INDEX IF NOT EXISTS idx_device_pairing_status
                ON device_pairing_requests(status);

            CREATE TABLE IF NOT EXISTS policies (
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, device_id),
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS policy_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                policy_version TEXT NOT NULL,
                policy_hash TEXT NOT NULL,
                policy_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS policy_push_replays (
                jti TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                decision_json TEXT NOT NULL,
                action TEXT NOT NULL,
                event_class TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                export_ok INTEGER NOT NULL,
                synthetic INTEGER NOT NULL DEFAULT 0,
                received_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );
            -- Routine unmatched observations are counters plus one bounded sample per minute,
            -- rather than one full decision JSON row per observed process event.
            CREATE TABLE IF NOT EXISTS decision_observation_rollups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                action TEXT NOT NULL,
                event_class TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                severity TEXT NOT NULL,
                bucket_start TEXT NOT NULL,
                observation_count INTEGER NOT NULL DEFAULT 1,
                first_received_at TEXT NOT NULL,
                last_received_at TEXT NOT NULL,
                sample_json TEXT NOT NULL,
                UNIQUE (tenant_id, device_id, action, event_class, rule_id, severity, bucket_start),
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_decision_rollups_tenant_bucket
                ON decision_observation_rollups(tenant_id, bucket_start DESC);
            CREATE INDEX IF NOT EXISTS idx_decision_rollups_bucket
                ON decision_observation_rollups(bucket_start, id);
            -- Without these, dashboard_summary()'s `GROUP BY action WHERE tenant_id=?` and
            -- `ORDER BY id DESC WHERE tenant_id=?` both fall back to a full table scan once
            -- `decisions` grows large -- confirmed at 2.87M+ rows taking ~19s per dashboard
            -- load (2026-09-15 telemetry-validation session), which is what the operator UI's
            -- "Connecting..." stall on every login was actually waiting on.
            CREATE INDEX IF NOT EXISTS idx_decisions_tenant_action
                ON decisions(tenant_id, action);
            CREATE INDEX IF NOT EXISTS idx_decisions_tenant_id_desc
                ON decisions(tenant_id, id DESC);

            CREATE TABLE IF NOT EXISTS metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                metrics_json TEXT NOT NULL,
                received_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS detection_quality (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                quality_json TEXT NOT NULL,
                shield_adr REAL,
                precision REAL,
                blocking_false_positive_rate REAL,
                mean_time_to_contain_sec REAL,
                synthetic INTEGER NOT NULL DEFAULT 0,
                received_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS exporter_status (
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                status_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, device_id),
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS exporter_remediation_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT,
                status TEXT NOT NULL DEFAULT 'queued',
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS enforcement_outcomes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                event_id TEXT NOT NULL,
                agent_id TEXT,
                outcome_json TEXT NOT NULL,
                action TEXT NOT NULL,
                completed INTEGER NOT NULL,
                escalated INTEGER NOT NULL DEFAULT 0,
                received_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            -- Generic cross-system test-run log (~/.claude/plans/velvet-giggling-quill.md),
            -- deliberately NOT tied to devices(tenant_id, device_id) like enforcement_outcomes
            -- is -- this records "the dashboard ran a test against this system", not "an
            -- enrolled device did something", so no device enrollment should be required
            -- just to log a test result. Same role here as integrity-oracle's audit_log or
            -- xibalba-cortex's otel_events: a loosely-coupled, agent_id-tagged event log.
            CREATE TABLE IF NOT EXISTS test_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL DEFAULT 'dashboard',
                agent_id TEXT,
                test_name TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT,
                metadata_json TEXT NOT NULL DEFAULT '{}',
                recorded_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS integrations (
                tenant_id TEXT NOT NULL,
                integration_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                config_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                PRIMARY KEY (tenant_id, integration_id),
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tenant_settings (
                tenant_id TEXT PRIMARY KEY,
                settings_json TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tenant_settings_audit (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                tenant_id TEXT NOT NULL,
                actor_id TEXT NOT NULL,
                source TEXT NOT NULL,
                settings_json TEXT NOT NULL,
                settings_version TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS settings_change_requests (
                request_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                category TEXT NOT NULL,
                proposed_settings_json TEXT NOT NULL,
                previous_settings_json TEXT NOT NULL,
                proposed_version TEXT NOT NULL,
                status TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                approved_by TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                rolled_back_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS tenant_network_config (
                tenant_id TEXT PRIMARY KEY,
                config_json TEXT NOT NULL,
                config_version TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS network_config_change_requests (
                request_id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                proposed_config_json TEXT NOT NULL,
                previous_config_json TEXT NOT NULL,
                proposed_version TEXT NOT NULL,
                status TEXT NOT NULL,
                requested_by TEXT NOT NULL,
                approved_by TEXT,
                created_at TEXT NOT NULL,
                decided_at TEXT,
                rolled_back_at TEXT,
                FOREIGN KEY (tenant_id) REFERENCES tenants(tenant_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS transaction_intents (
                intent_hash TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                request_id TEXT NOT NULL,
                intent_json TEXT NOT NULL,
                decision_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (tenant_id, device_id) REFERENCES devices(tenant_id, device_id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS transaction_approvals (
                approval_id TEXT PRIMARY KEY,
                intent_hash TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                device_id TEXT NOT NULL,
                approver_id TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                consumed_at TEXT,
                FOREIGN KEY (intent_hash) REFERENCES transaction_intents(intent_hash) ON DELETE CASCADE
            );
            """
        )
        columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(tenant_admin_tokens)")}
        if "last_used_at" not in columns:
            self._conn.execute("ALTER TABLE tenant_admin_tokens ADD COLUMN last_used_at TEXT")
        if "expires_at" not in columns:
            self._conn.execute("ALTER TABLE tenant_admin_tokens ADD COLUMN expires_at TEXT")
        account_columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(accounts)")}
        device_columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(devices)")}
        if "synthetic" not in device_columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN synthetic INTEGER NOT NULL DEFAULT 0")
            self._conn.execute("UPDATE devices SET synthetic=1 WHERE EXISTS (SELECT 1 FROM decisions WHERE decisions.tenant_id=devices.tenant_id AND decisions.device_id=devices.device_id AND decisions.synthetic=1)")
        if "integrity_agent_id" not in device_columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN integrity_agent_id TEXT")
        if "registration_status" not in device_columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN registration_status TEXT NOT NULL DEFAULT 'unregistered'")
        if "memory_scope" not in device_columns:
            self._conn.execute("ALTER TABLE devices ADD COLUMN memory_scope TEXT NOT NULL DEFAULT 'device'")
        binding_columns = {row["name"] for row in self._conn.execute("PRAGMA table_info(device_agent_bindings)")}
        if "binding_proof" not in binding_columns:
            self._conn.execute("ALTER TABLE device_agent_bindings ADD COLUMN binding_proof TEXT")
        self._conn.execute("DROP INDEX IF EXISTS idx_device_agent_bindings_one_active")
        self._conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_device_agent_bindings_active_pair ON device_agent_bindings(tenant_id, device_id, agent_id) WHERE unbound_at IS NULL")
        if "role" not in account_columns:
            self._conn.execute("ALTER TABLE accounts ADD COLUMN role TEXT NOT NULL DEFAULT 'tenant_admin'")
        if "failed_attempts" not in account_columns:
            self._conn.execute("ALTER TABLE accounts ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0")
        if "locked_until" not in account_columns:
            self._conn.execute("ALTER TABLE accounts ADD COLUMN locked_until TEXT")
        if "email_verified" not in account_columns:
            self._conn.execute("ALTER TABLE accounts ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1")
        if "approval_status" not in account_columns:
            self._conn.execute("ALTER TABLE accounts ADD COLUMN approval_status TEXT NOT NULL DEFAULT 'approved'")
        # Time indexes make the hourly, bounded telemetry retention pass independent
        # of the decision-history table size. They are cheap on a fresh dev reset.
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_decisions_received_at ON decisions(received_at, id)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_metrics_received_at ON metrics(received_at, id)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_detection_quality_received_at ON detection_quality(received_at, id)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_enforcement_outcomes_received_at ON enforcement_outcomes(received_at, id)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_test_events_recorded_at ON test_events(recorded_at, id)")
        self._conn.commit()
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS device_pairing_requests (
                id TEXT PRIMARY KEY,
                user_code TEXT NOT NULL UNIQUE,
                device_id TEXT NOT NULL,
                device_name TEXT NOT NULL,
                device_type TEXT NOT NULL DEFAULT 'virtual',
                agent_did TEXT NOT NULL,
                agent_name TEXT NOT NULL DEFAULT 'shield-agent',
                agent_public_key TEXT,
                callback_url TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                approved_account_id TEXT,
                approved_tenant_id TEXT,
                issued_device_token TEXT,
                redemption_secret_hash TEXT,
                redeemed_at TEXT
            )
            """
        )
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_device_pairing_user_code ON device_pairing_requests(user_code)")
        self._conn.execute("CREATE INDEX IF NOT EXISTS idx_device_pairing_status ON device_pairing_requests(status)")
        # Adds redemption_secret_hash on legacy DBs and scrubs any plaintext
        # issued_device_token left by the old pairing flow (mint-at-redemption
        # means the pairing row never holds a token again).
        ensure_pairing_security_schema(self._conn)
        # Backfill membership rows for accounts created before the membership table existed.
        self._conn.execute("INSERT OR IGNORE INTO account_tenant_memberships(account_id,tenant_id,role,created_at) SELECT account_id,tenant_id,role,created_at FROM accounts")
        self._conn.commit()

    def bootstrap_admin_from_environment(self, environ: Any = None) -> bool:
        """Create the first admin account from environment variables, once.

        There are no built-in/default accounts. On first run (no accounts at
        all) ``SHIELD_ADMIN_EMAIL`` + ``SHIELD_ADMIN_PASSWORD`` provision one
        tenant-admin account, hashed with the normal password hashing.
        Optional: ``SHIELD_ADMIN_TENANT_ID`` (default ``tenant-a``) and
        ``SHIELD_ADMIN_DISPLAY_NAME``. Once any account exists this is a
        no-op forever: it never reseeds, resets, or updates an account, so
        changing the variables later cannot resurrect or take over an
        account. Returns True iff an account was created.
        """
        env = os.environ if environ is None else environ
        email = str(env.get("SHIELD_ADMIN_EMAIL") or "").strip()
        password = str(env.get("SHIELD_ADMIN_PASSWORD") or "")
        if not email and not password:
            return False
        if self._conn.execute("SELECT 1 FROM accounts LIMIT 1").fetchone():
            return False
        if not email or not password:
            raise ValueError(
                "SHIELD_ADMIN_EMAIL and SHIELD_ADMIN_PASSWORD must both be set to bootstrap the first admin account"
            )
        tenant_id = str(env.get("SHIELD_ADMIN_TENANT_ID") or "tenant-a").strip()
        display_name = str(env.get("SHIELD_ADMIN_DISPLAY_NAME") or "Shield Admin").strip()
        self.create_account(tenant_id=tenant_id, email=email, password=password, display_name=display_name)
        self.record_auth_event(event_type="admin_bootstrapped", email=email, tenant_id=tenant_id)
        return True

    def prune_telemetry(self, *, max_age_days: int = 1, limit: int = 1000) -> dict[str, int]:
        """Delete an indexed, bounded slice of expired diagnostic history.

        Local signed commitments and control-plane configuration live in separate stores
        and are deliberately outside this retention policy.
        """
        if max_age_days < 1 or limit < 1:
            raise ValueError("max_age_days and limit must be positive")
        cutoff = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - max_age_days * 86400))
        tables = {
            "decisions": "received_at",
            "metrics": "received_at",
            "detection_quality": "received_at",
            "enforcement_outcomes": "received_at",
            "test_events": "recorded_at",
        }
        removed: dict[str, int] = {}
        with self._conn:
            for table, time_column in tables.items():
                cursor = self._conn.execute(
                    f"DELETE FROM {table} WHERE id IN (SELECT id FROM {table} "
                    f"WHERE {time_column} < ? ORDER BY {time_column}, id LIMIT ?)",
                    (cutoff, min(int(limit), 5000)),
                )
                removed[table] = max(0, int(cursor.rowcount))
            cursor = self._conn.execute(
                "DELETE FROM decision_observation_rollups WHERE id IN ("
                "SELECT id FROM decision_observation_rollups WHERE bucket_start < ? "
                "ORDER BY bucket_start, id LIMIT ?)" ,
                (cutoff, min(int(limit), 5000)),
            )
            removed["decision_observation_rollups"] = max(0, int(cursor.rowcount))
        return removed

    def enroll_device(
        self,
        *,
        tenant_id: str,
        device_id: str,
        device_role: str = "",
        base_url: str,
        agent_label: str = "xibalba-shield",
    ) -> Enrollment:
        self._validate_id("tenant_id", tenant_id)
        self._validate_id("device_id", device_id)
        # Free-tier pressure (§4.3) refuses only *new* devices: re-enrolling an existing one always works.
        # Checked here so every enrollment path (API, pairing, demo seed) goes through it.
        if not self._conn.execute("SELECT 1 FROM devices WHERE tenant_id=? AND device_id=?",
                                  (tenant_id, device_id)).fetchone():
            self.free_tier.check_new_device(tenant_id)
        token = secrets.token_urlsafe(32)
        now = _now()
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, now),
            )
            self._conn.execute(
                """
                INSERT INTO devices
                    (tenant_id, device_id, device_role, device_token_hash, agent_label, synthetic, last_seen_at, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                    device_role=excluded.device_role,
                    device_token_hash=excluded.device_token_hash,
                    agent_label=excluded.agent_label,
                    last_seen_at=excluded.last_seen_at
                """,
                (tenant_id, device_id, device_role, _hash_token(token), agent_label, now, now),
            )
        policy_url = f"{base_url.rstrip('/')}/api/shield/policies/{tenant_id}/{device_id}"
        return Enrollment(
            tenant_id=tenant_id,
            device_id=device_id,
            device_role=device_role,
            device_token=token,
            device_config={
                "device_id": device_id,
                "tenant_id": tenant_id,
                "device_role": device_role,
                "tenant_policy_url": policy_url,
                "backend_url": base_url,
                "device_token": token,
                "feature_flags": {},
                "sensitive_paths": [],
                "trusted_policy_hashes": [],
                # Pins the entitlement signer keys when issuing is configured (plans design §6).
                **({"gate_zone": gate_zone} if (gate_zone := enrollment_gate_zone()) else {}),
            },
        )

    def authenticate_device(self, *, tenant_id: str, device_id: str, token: str) -> bool:
        row = self._conn.execute(
            "SELECT device_token_hash FROM devices WHERE tenant_id=? AND device_id=?",
            (tenant_id, device_id),
        ).fetchone()
        return bool(row and secrets.compare_digest(row["device_token_hash"], _hash_token(token)))

    def enrolled_agent_id(self, tenant_id: str, device_id: str) -> str | None:
        """The agent identity bound to this device at registration, if any.

        Signed device assertions verify against this: it is `did:integrity:sha256(pubkey)`, so the
        verifier can re-derive it from the key an assertion carries and reject a substituted one.
        Returns None for a device that was never registered, which fails assertion auth closed.
        """
        row = self._conn.execute(
            "SELECT integrity_agent_id FROM devices WHERE tenant_id=? AND device_id=?",
            (tenant_id, device_id),
        ).fetchone()
        return row["integrity_agent_id"] if row and row["integrity_agent_id"] else None

    def create_account(self, *, tenant_id: str, email: str, password: str, display_name: str) -> dict[str, Any]:
        tenant_id = tenant_id.strip()
        email = email.strip().lower()
        display_name = display_name.strip()
        if not tenant_id or "@" not in email or not display_name:
            raise ValueError("valid email and display name are required")
        salt, digest = _password_hash(password)
        account_id = secrets.token_hex(16)
        now = _now()
        with self._conn:
            # Self-service signup may only create a new tenant. Joining an existing tenant must go
            # through a tenant admin; otherwise anyone who can reach this endpoint could name any
            # tenant and become its tenant_admin.
            if self._conn.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (tenant_id,)).fetchone():
                raise TenantExistsError("that tenant already exists; ask a tenant administrator to add you")
            self._conn.execute("INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?)", (tenant_id, now))
            try:
                self._conn.execute("INSERT INTO accounts(account_id,tenant_id,email,display_name,password_hash,password_salt,created_at) VALUES(?,?,?,?,?,?,?)", (account_id, tenant_id, email, display_name, digest, salt, now))
            except sqlite3.IntegrityError as exc:
                raise ValueError("an account with that email already exists") from exc
            self._conn.execute("INSERT INTO account_tenant_memberships(account_id,tenant_id,role,created_at) VALUES(?,?,?,?)", (account_id, tenant_id, "tenant_admin", now))
        return {"id": account_id, "tenant_id": tenant_id, "email": email, "display_name": display_name, "role": "tenant_admin", "status": "active", "email_verified": True, "approval_status": "approved", "created_at": now, "tenants": [{"tenant_id": tenant_id, "role": "tenant_admin", "created_at": now}]}

    def record_auth_event(self, *, event_type: str, email: str | None = None, tenant_id: str | None = None, detail: str | None = None) -> None:
        with self._conn:
            self._conn.execute("INSERT INTO auth_events(tenant_id,email,event_type,detail,created_at) VALUES(?,?,?,?,?)", (tenant_id, email.strip().lower() if email else None, event_type, detail, _now()))

    def list_auth_events(self, *, tenant_id: str, email: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        query = "SELECT event_type,email,detail,created_at FROM auth_events WHERE tenant_id=?"
        params: list[Any] = [tenant_id]
        if email:
            query += " AND email=?"
            params.append(email.strip().lower())
        query += " ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(limit, 500)))
        return [dict(row) for row in self._conn.execute(query, tuple(params)).fetchall()]

    def authenticate_account(self, *, email: str, password: str) -> tuple[dict[str, Any], str] | None:
        normalized = email.strip().lower()
        row = self._conn.execute('SELECT * FROM accounts WHERE email=? AND status="active"', (normalized,)).fetchone()
        now = datetime.now(timezone.utc)
        if row is None:
            self.record_auth_event(event_type="login_failed", email=normalized, detail="unknown account")
            return None
        if not row["email_verified"] or row["approval_status"] != "approved":
            self.record_auth_event(event_type="login_blocked", email=normalized, tenant_id=row["tenant_id"], detail="verification or administrator approval required")
            return None
        locked_until = row["locked_until"]
        if locked_until:
            try:
                if datetime.fromisoformat(locked_until.replace("Z", "+00:00")) > now:
                    self.record_auth_event(event_type="login_blocked", email=normalized, tenant_id=row["tenant_id"], detail="account lockout")
                    return None
            except ValueError:
                pass
        if not _password_matches(password, row["password_salt"], row["password_hash"]):
            attempts = int(row["failed_attempts"] or 0) + 1
            lock = (now + timedelta(minutes=15)).isoformat() if attempts >= 5 else None
            with self._conn:
                self._conn.execute("UPDATE accounts SET failed_attempts=?, locked_until=? WHERE account_id=?", (attempts, lock, row["account_id"]))
            self.record_auth_event(event_type="login_failed", email=normalized, tenant_id=row["tenant_id"], detail="locked" if lock else "invalid password")
            return None
        with self._conn:
            self._conn.execute("UPDATE accounts SET failed_attempts=0, locked_until=NULL WHERE account_id=?", (row["account_id"],))
        self.record_auth_event(event_type="login_succeeded", email=normalized, tenant_id=row["tenant_id"])
        account = {"id": row["account_id"], "tenant_id": row["tenant_id"], "email": row["email"], "display_name": row["display_name"], "role": row["role"], "status": row["status"], "email_verified": bool(row["email_verified"]), "approval_status": row["approval_status"], "created_at": row["created_at"], "tenants": self.list_account_tenants(account_id=row["account_id"])}
        return account, self.issue_account_session(account_id=row["account_id"], tenant_id=row["tenant_id"])

    def authenticate_or_create_oauth_account(
        self,
        *,
        email: str,
        provider: str = "google",
        provider_user_id: str = "",
        display_name: str = "",
        tenant_id: str | None = None,
    ) -> tuple[dict[str, Any], str]:
        normalized = email.strip().lower()
        if not normalized or "@" not in normalized:
            raise ValueError("valid email address required")
        now = _now()

        with self._conn:
            account_row = None
            if provider_user_id:
                identity_row = self._conn.execute(
                    "SELECT account_id FROM oauth_identities WHERE provider=? AND provider_user_id=?",
                    (provider, provider_user_id),
                ).fetchone()
                if identity_row:
                    account_row = self._conn.execute(
                        "SELECT * FROM accounts WHERE account_id=?",
                        (identity_row["account_id"],),
                    ).fetchone()

            if account_row is None:
                account_row = self._conn.execute(
                    "SELECT * FROM accounts WHERE email=?",
                    (normalized,),
                ).fetchone()
                if account_row is not None and provider_user_id:
                    self._conn.execute(
                        "INSERT OR IGNORE INTO oauth_identities (id, account_id, provider, provider_user_id, email, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                        (secrets.token_hex(16), account_row["account_id"], provider, provider_user_id, normalized, now),
                    )

            if account_row is not None:
                if account_row["status"] != "active":
                    self.record_auth_event(event_type="oauth_login_blocked", email=normalized, tenant_id=account_row["tenant_id"], detail=f"provider:{provider} account_inactive")
                    raise ValueError("account is inactive")
                if account_row["approval_status"] != "approved":
                    self.record_auth_event(event_type="oauth_login_blocked", email=normalized, tenant_id=account_row["tenant_id"], detail=f"provider:{provider} approval_required")
                    raise ValueError("account requires administrator approval")

                if not account_row["email_verified"]:
                    self._conn.execute("UPDATE accounts SET email_verified=1 WHERE account_id=?", (account_row["account_id"],))

                self._conn.execute("UPDATE accounts SET failed_attempts=0, locked_until=NULL WHERE account_id=?", (account_row["account_id"],))
                self.record_auth_event(event_type="oauth_login_succeeded", email=normalized, tenant_id=account_row["tenant_id"], detail=f"provider:{provider}")

                account = {
                    "id": account_row["account_id"],
                    "tenant_id": account_row["tenant_id"],
                    "email": account_row["email"],
                    "display_name": account_row["display_name"],
                    "role": account_row["role"],
                    "status": account_row["status"],
                    "email_verified": True,
                    "approval_status": account_row["approval_status"],
                    "created_at": account_row["created_at"],
                    "tenants": self.list_account_tenants(account_id=account_row["account_id"]),
                }
                token = self.issue_account_session(account_id=account_row["account_id"], tenant_id=account_row["tenant_id"])
                return account, token

            requested_tenant = (tenant_id or "").strip()
            if requested_tenant:
                self._validate_id("tenant_id", requested_tenant)
                if self._conn.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (requested_tenant,)).fetchone():
                    base_tenant = requested_tenant
                    suffix = 1
                    while self._conn.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (f"{base_tenant}-{suffix}",)).fetchone():
                        suffix += 1
                    target_tenant_id = f"{base_tenant}-{suffix}"
                else:
                    target_tenant_id = requested_tenant
            else:
                slug = re.sub(r"[^a-z0-9-]", "-", normalized.split("@")[0].lower())[:28].strip("-") or "operator"
                base_tenant = f"{slug}-org"
                target_tenant_id = base_tenant
                suffix = 1
                while self._conn.execute("SELECT 1 FROM tenants WHERE tenant_id=?", (target_tenant_id,)).fetchone():
                    target_tenant_id = f"{base_tenant}-{suffix}"
                    suffix += 1

            self._validate_id("tenant_id", target_tenant_id)
            self._conn.execute("INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?)", (target_tenant_id, now))

            account_id = secrets.token_hex(16)
            salt, digest = _password_hash(secrets.token_urlsafe(32))
            clean_name = (display_name or normalized.split("@")[0]).strip()
            self._conn.execute(
                "INSERT INTO accounts (account_id, tenant_id, email, display_name, password_hash, password_salt, status, role, email_verified, approval_status, created_at) VALUES (?, ?, ?, ?, ?, ?, 'active', 'tenant_admin', 1, 'approved', ?)",
                (account_id, target_tenant_id, normalized, clean_name, digest, salt, now),
            )
            self._conn.execute(
                "INSERT INTO account_tenant_memberships (account_id, tenant_id, role, created_at) VALUES (?, ?, 'tenant_admin', ?)",
                (account_id, target_tenant_id, now),
            )
            if provider_user_id:
                self._conn.execute(
                    "INSERT INTO oauth_identities (id, account_id, provider, provider_user_id, email, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (secrets.token_hex(16), account_id, provider, provider_user_id, normalized, now),
                )

            self.record_auth_event(event_type="oauth_account_created", email=normalized, tenant_id=target_tenant_id, detail=f"provider:{provider}")

            account = {
                "id": account_id,
                "tenant_id": target_tenant_id,
                "email": normalized,
                "display_name": clean_name,
                "role": "tenant_admin",
                "status": "active",
                "email_verified": True,
                "approval_status": "approved",
                "created_at": now,
                "tenants": [{"tenant_id": target_tenant_id, "role": "tenant_admin", "created_at": now}],
            }
            token = self.issue_account_session(account_id=account_id, tenant_id=target_tenant_id)
            return account, token

    def get_account_for_tenant(self, *, tenant_id: str, email: str) -> dict[str, Any] | None:
        row = self._conn.execute("SELECT account_id,tenant_id,email,display_name,status,role,created_at FROM accounts WHERE tenant_id=? AND email=?", (tenant_id, email.strip().lower())).fetchone()
        return dict(row) if row else None

    def list_account_tenants(self, *, account_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT tenant_id,role,created_at FROM account_tenant_memberships WHERE account_id=? ORDER BY tenant_id", (account_id,)).fetchall()
        return [dict(row) for row in rows]

    def approve_account(self, *, tenant_id: str, email: str, verified: bool = True) -> bool:
        row = self._conn.execute("SELECT account_id FROM accounts WHERE tenant_id=? AND email=?", (tenant_id, email.strip().lower())).fetchone()
        if row is None:
            return False
        with self._conn:
            self._conn.execute("UPDATE accounts SET email_verified=?,approval_status='approved' WHERE account_id=?", (1 if verified else 0, row["account_id"]))
        self.record_auth_event(event_type="account_approved", email=email, tenant_id=tenant_id)
        return True

    def switch_account_tenant(self, *, current_tenant_id: str, email: str, target_tenant_id: str) -> tuple[dict[str, Any], str] | None:
        account = self.get_account_for_tenant(tenant_id=current_tenant_id, email=email)
        if account is None:
            return None
        membership = self._conn.execute("SELECT role FROM account_tenant_memberships WHERE account_id=? AND tenant_id=?", (account["account_id"], target_tenant_id)).fetchone()
        if membership is None:
            return None
        account["tenant_id"] = target_tenant_id
        account["role"] = membership["role"]
        self.record_auth_event(event_type="tenant_switched", email=account["email"], tenant_id=target_tenant_id, detail=f"from={current_tenant_id}")
        return account, self.issue_account_session(account_id=account["account_id"], tenant_id=target_tenant_id)

    def change_account_password(self, *, tenant_id: str, email: str, current_password: str, new_password: str) -> bool:
        normalized = email.strip().lower()
        row = self._conn.execute('SELECT * FROM accounts WHERE tenant_id=? AND email=? AND status="active"', (tenant_id, normalized)).fetchone()
        if row is None or not _password_matches(current_password, row["password_salt"], row["password_hash"]):
            self.record_auth_event(event_type="password_change_failed", email=normalized, tenant_id=tenant_id, detail="invalid current password")
            return False
        salt, digest = _password_hash(new_password)
        with self._conn:
            self._conn.execute("UPDATE accounts SET password_hash=?, password_salt=?, failed_attempts=0, locked_until=NULL WHERE account_id=?", (digest, salt, row["account_id"]))
        self.record_auth_event(event_type="password_changed", email=normalized, tenant_id=tenant_id)
        return True

    def request_password_reset(self, *, email: str, ttl_minutes: int = 30) -> str | None:
        normalized = email.strip().lower()
        row = self._conn.execute("SELECT account_id,tenant_id,email FROM accounts WHERE email=? AND status=\"active\"", (normalized,)).fetchone()
        if row is None:
            self.record_auth_event(event_type="password_reset_requested", email=normalized, detail="unknown account")
            return None
        raw = secrets.token_urlsafe(32)
        token_id = secrets.token_hex(16)
        now = datetime.now(timezone.utc)
        with self._conn:
            self._conn.execute("INSERT INTO password_reset_tokens(id,account_id,token_hash,expires_at,created_at) VALUES(?,?,?,?,?)", (token_id, row["account_id"], _hash_token(raw), (now + timedelta(minutes=ttl_minutes)).isoformat(), _now()))
        from .email_delivery import send_email
        reset_url = os.environ.get("SHIELD_PASSWORD_RESET_URL", "").strip()
        if reset_url:
            from ..transport_security import validate_outbound_url
            try:
                validate_outbound_url(reset_url, purpose="password reset URL")
            except ValueError as exc:
                raise RuntimeError(str(exc)) from exc
        if not reset_url:
            with self._conn:
                self._conn.execute("DELETE FROM password_reset_tokens WHERE id=?", (token_id,))
            raise RuntimeError("SHIELD_PASSWORD_RESET_URL is required for password reset delivery")
        separator = "&" if "?" in reset_url else "?"
        try:
            send_email(row["email"], "Reset your Xibalba Shield password", f"Use this time-limited link to reset your password:\n\n{reset_url}{separator}token={raw}\n")
        except Exception as exc:
            with self._conn:
                self._conn.execute("DELETE FROM password_reset_tokens WHERE id=?", (token_id,))
            raise RuntimeError("password reset email delivery failed") from exc
        self.record_auth_event(event_type="password_reset_requested", email=normalized, tenant_id=row["tenant_id"], detail="email delivered")
        return raw

    def reset_password(self, *, reset_token: str, new_password: str) -> bool:
        row = self._conn.execute("SELECT id,account_id,expires_at FROM password_reset_tokens WHERE token_hash=? AND used_at IS NULL", (_hash_token(reset_token),)).fetchone()
        if row is None or datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc):
            return False
        salt, digest = _password_hash(new_password)
        with self._conn:
            self._conn.execute("UPDATE accounts SET password_hash=?,password_salt=?,failed_attempts=0,locked_until=NULL WHERE account_id=?", (digest, salt, row["account_id"]))
            self._conn.execute("UPDATE password_reset_tokens SET used_at=? WHERE id=?", (_now(), row["id"]))
            account = self._conn.execute("SELECT email,tenant_id FROM accounts WHERE account_id=?", (row["account_id"],)).fetchone()
        self.record_auth_event(event_type="password_reset_completed", email=account["email"] if account else None, tenant_id=account["tenant_id"] if account else None)
        return True

    def issue_account_session(self, *, account_id: str, tenant_id: str, ttl_hours: int = 24) -> str:
        """Issue an operator session for one account in one tenant.

        Each sign-in gets its own row, so a second operator (or a second browser) never revokes
        an existing session -- the same model as Cortex's `issue_account_session`.
        """
        self._validate_id("tenant_id", tenant_id)
        token = secrets.token_urlsafe(32)
        expires_at = (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
        with self._conn:
            self._conn.execute(
                "INSERT INTO account_sessions(id,account_id,tenant_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?,?)",
                (secrets.token_hex(16), account_id, tenant_id, _hash_token(token), _now(), expires_at),
            )
        return token

    def session_for_token(self, token: str) -> dict[str, Any] | None:
        """Resolve a live account session, or None if unknown, revoked, or expired."""
        if not token:
            return None
        row = self._conn.execute(
            """
            SELECT s.id AS session_id, s.account_id, s.tenant_id, s.created_at, s.expires_at,
                   a.email, a.display_name, a.status, a.email_verified, a.approval_status
            FROM account_sessions s JOIN accounts a ON a.account_id = s.account_id
            WHERE s.token_hash=? AND s.revoked_at IS NULL AND s.expires_at > ? AND a.status='active'
            """,
            (_hash_token(token), datetime.now(timezone.utc).isoformat()),
        ).fetchone()
        if row is None:
            return None
        membership = self._conn.execute(
            "SELECT role FROM account_tenant_memberships WHERE account_id=? AND tenant_id=?", (row["account_id"], row["tenant_id"])
        ).fetchone()
        if membership is None:
            return None
        with self._conn:
            self._conn.execute("UPDATE account_sessions SET last_used_at=? WHERE id=?", (_now(), row["session_id"]))
        return {**dict(row), "role": membership["role"]}

    def account_for_session(self, session: dict[str, Any]) -> dict[str, Any]:
        """The account payload returned by signup/login/me, shaped for the session's tenant."""
        return {
            "id": session["account_id"],
            "tenant_id": session["tenant_id"],
            "email": session["email"],
            "display_name": session["display_name"],
            "role": session["role"],
            "status": session["status"],
            "email_verified": bool(session["email_verified"]),
            "approval_status": session["approval_status"],
            "tenants": self.list_account_tenants(account_id=session["account_id"]),
        }

    def list_account_sessions(self, *, account_id: str, current_session_id: str | None = None) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id,tenant_id,created_at,last_used_at,expires_at FROM account_sessions WHERE account_id=? AND revoked_at IS NULL AND expires_at > ? ORDER BY created_at DESC",
            (account_id, datetime.now(timezone.utc).isoformat()),
        ).fetchall()
        return [{**dict(row), "current": row["id"] == current_session_id} for row in rows]

    def revoke_account_session(self, token: str) -> dict[str, Any] | None:
        """Revoke the session a token names. Returns the revoked session's account/tenant, if any."""
        row = self._conn.execute(
            "SELECT s.id, s.tenant_id, a.email FROM account_sessions s JOIN accounts a ON a.account_id=s.account_id WHERE s.token_hash=? AND s.revoked_at IS NULL",
            (_hash_token(token),),
        ).fetchone()
        if row is None:
            return None
        with self._conn:
            self._conn.execute("UPDATE account_sessions SET revoked_at=? WHERE id=?", (_now(), row["id"]))
        return dict(row)

    def revoke_account_session_by_id(self, *, account_id: str, session_id: str) -> bool:
        """Revoke one of the caller's own sessions; never another account's."""
        with self._conn:
            cur = self._conn.execute(
                "UPDATE account_sessions SET revoked_at=? WHERE id=? AND account_id=? AND revoked_at IS NULL", (_now(), session_id, account_id)
            )
        return cur.rowcount > 0

    def mint_tenant_admin_token(self, *, tenant_id: str, ttl_hours: int | None = 24) -> str:
        """Issue a fresh admin token scoped to one tenant, replacing any prior token."""
        self._validate_id("tenant_id", tenant_id)
        token = secrets.token_urlsafe(32)
        now = _now()
        expires_at = None if ttl_hours is None else (datetime.now(timezone.utc) + timedelta(hours=ttl_hours)).isoformat()
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, now),
            )
            self._conn.execute(
                """
                INSERT INTO tenant_admin_tokens (tenant_id, token_hash, created_at, last_used_at, expires_at)
                VALUES (?, ?, ?, NULL, ?)
                ON CONFLICT(tenant_id) DO UPDATE SET
                    token_hash=excluded.token_hash,
                    created_at=excluded.created_at,
                    last_used_at=NULL,
                    expires_at=excluded.expires_at
                """,
                (tenant_id, _hash_token(token), now, expires_at),
            )
        return token

    def authenticate_tenant_admin(self, *, tenant_id: str, token: str) -> bool:
        """Check a tenant-scoped admin token. Never grants access to a different tenant_id."""
        row = self._conn.execute(
            "SELECT token_hash FROM tenant_admin_tokens WHERE tenant_id=? AND (expires_at IS NULL OR expires_at > ?)",
            (tenant_id, _now()),
        ).fetchone()
        valid = bool(row and secrets.compare_digest(row["token_hash"], _hash_token(token)))
        if valid:
            with self._conn:
                self._conn.execute("UPDATE tenant_admin_tokens SET last_used_at=? WHERE tenant_id=?", (_now(), tenant_id))
        return valid

    def tenant_for_admin_token(self, token: str) -> str | None:
        """Resolve tenant_id from a tenant-scoped admin token, or None if unknown/expired."""
        if not token:
            return None
        token_hash = _hash_token(token)
        row = self._conn.execute(
            "SELECT tenant_id FROM tenant_admin_tokens WHERE token_hash=? AND (expires_at IS NULL OR expires_at > ?)",
            (token_hash, _now()),
        ).fetchone()
        if row:
            with self._conn:
                self._conn.execute("UPDATE tenant_admin_tokens SET last_used_at=? WHERE tenant_id=?", (_now(), row["tenant_id"]))
            return str(row["tenant_id"])
        return None

    def list_tenant_admin_sessions(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT tenant_id,created_at,last_used_at,expires_at FROM tenant_admin_tokens WHERE tenant_id=?", (tenant_id,)).fetchall()
        return [dict(row) for row in rows]

    def tenant_admin_token_expiry(self, *, tenant_id: str) -> str | None:
        row = self._conn.execute("SELECT expires_at FROM tenant_admin_tokens WHERE tenant_id=?", (tenant_id,)).fetchone()
        return row["expires_at"] if row else None

    def revoke_tenant_admin_token(self, *, tenant_id: str, token: str) -> bool:
        with self._conn:
            cur = self._conn.execute("DELETE FROM tenant_admin_tokens WHERE tenant_id=? AND token_hash=?", (tenant_id, _hash_token(token)))
        return cur.rowcount > 0

    def put_policy(self, *, tenant_id: str, device_id: str, policy_doc: dict[str, Any]) -> PolicyBundle:
        self._validate_id("tenant_id", tenant_id)
        self._validate_id("device_id", device_id)
        raw = json.dumps(policy_doc, sort_keys=True).encode("utf-8")
        with tempfile.NamedTemporaryFile("wb", delete=False) as tmp:
            tmp.write(raw)
            tmp_path = Path(tmp.name)
        try:
            bundle = load_policy_bundle(tmp_path)
        finally:
            tmp_path.unlink(missing_ok=True)
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, _now()),
            )
            previous = self._conn.execute("SELECT policy_version,policy_hash,policy_json,created_at FROM policies WHERE tenant_id=? AND device_id=?", (tenant_id, device_id)).fetchone()
            if previous:
                self._conn.execute("INSERT INTO policy_history(tenant_id,device_id,policy_version,policy_hash,policy_json,created_at) VALUES(?,?,?,?,?,?)", (tenant_id, device_id, previous["policy_version"], previous["policy_hash"], previous["policy_json"], previous["created_at"]))
            self._conn.execute(
                """
                INSERT INTO policies (tenant_id, device_id, policy_version, policy_hash, policy_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                    policy_version=excluded.policy_version,
                    policy_hash=excluded.policy_hash,
                    policy_json=excluded.policy_json,
                    created_at=excluded.created_at
                """,
                (tenant_id, device_id, bundle.version, bundle.hash, raw.decode("utf-8"), _now()),
            )
        return bundle

    def consume_policy_push_jti(self, *, jti: str, tenant_id: str, device_id: str, expires_at: str) -> bool:
        """Atomically consume a signed policy-push ID; expired/replayed IDs are rejected."""
        if not jti or not expires_at:
            return False
        with self._conn:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO policy_push_replays(jti,tenant_id,device_id,expires_at,consumed_at) VALUES(?,?,?,?,?)",
                (jti, tenant_id, device_id, expires_at, _now()),
            )
        return cur.rowcount == 1

    def list_policy_history(self, *, tenant_id: str, device_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT id,device_id,policy_version,policy_hash,created_at FROM policy_history WHERE tenant_id=? AND device_id=? ORDER BY id DESC", (tenant_id, device_id)).fetchall()
        return [dict(row) for row in rows]

    def rollback_policy(self, *, tenant_id: str, device_id: str, history_id: int) -> PolicyBundle:
        row = self._conn.execute("SELECT policy_version,policy_hash,policy_json FROM policy_history WHERE id=? AND tenant_id=? AND device_id=?", (history_id, tenant_id, device_id)).fetchone()
        if row is None:
            raise ValueError("policy history record not found")
        bundle = self.put_policy(tenant_id=tenant_id, device_id=device_id, policy_doc=json.loads(row["policy_json"]))
        return bundle

    def get_policy_doc(self, *, tenant_id: str, device_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            """
            SELECT policy_json FROM policies
            WHERE tenant_id=? AND device_id IN (?, '*')
            ORDER BY CASE WHEN device_id=? THEN 0 ELSE 1 END
            LIMIT 1
            """,
            (tenant_id, device_id, device_id),
        ).fetchone()
        return json.loads(row["policy_json"]) if row else None

    def list_tenant_ids(self) -> list[str]:
        """Every tenant this store knows about, for unambiguous defaulting.

        A deployment with one tenant can resolve a tenant-less admin request
        instead of returning an empty fleet; with two or more, guessing would
        leak one account's roster into another's console, so the caller must
        be explicit.
        """
        rows = self._conn.execute(
            "SELECT tenant_id FROM devices "
            "UNION SELECT tenant_id FROM tenant_settings "
            "ORDER BY tenant_id"
        ).fetchall()
        return [str(row[0]) for row in rows]

    def list_devices(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT d.tenant_id, d.device_id, d.device_role, d.agent_label, d.integrity_agent_id,
                   d.registration_status, d.memory_scope, d.last_seen_at, d.synthetic,
                   p.policy_version, p.policy_hash,
                   (SELECT b.binding_proof FROM device_agent_bindings b
                    WHERE b.tenant_id=d.tenant_id AND b.device_id=d.device_id AND b.unbound_at IS NULL
                    ORDER BY b.id DESC LIMIT 1) AS binding_proof
            FROM devices d
            LEFT JOIN policies p ON p.tenant_id=d.tenant_id AND p.device_id IN (d.device_id, '*')
            WHERE d.tenant_id=?
            GROUP BY d.tenant_id, d.device_id
            ORDER BY d.device_id
            """,
            (tenant_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    def get_device(self, *, tenant_id: str, device_id: str) -> dict[str, Any] | None:
        rows = [row for row in self.list_devices(tenant_id=tenant_id) if row["device_id"] == device_id]
        return rows[0] if rows else None

    def bind_integrity_agent(self, *, tenant_id: str, device_id: str, agent_id: str, registration_status: str, expected_agent_id: str | None = None, binding_proof: str | None = None) -> dict[str, Any]:
        self._validate_id("tenant_id", tenant_id)
        self._validate_id("device_id", device_id)
        agent_id = str(agent_id).strip()
        if not agent_id:
            raise ValueError("agent_id is required")
        with self._conn:
            current = self._conn.execute(
                "SELECT integrity_agent_id FROM devices WHERE tenant_id=? AND device_id=?",
                (tenant_id, device_id),
            ).fetchone()
            if current is None:
                raise KeyError(device_id)
            previous_agent_id = current["integrity_agent_id"]
            if expected_agent_id is not None and previous_agent_id != expected_agent_id and not self._conn.execute("SELECT 1 FROM device_agent_bindings WHERE tenant_id=? AND device_id=? AND agent_id=? AND unbound_at IS NULL", (tenant_id, device_id, expected_agent_id)).fetchone():
                raise ValueError("device-agent binding changed concurrently; refresh and retry")
            now = _now()
            active = self._conn.execute(
                "SELECT id FROM device_agent_bindings WHERE tenant_id=? AND device_id=? AND agent_id=? AND unbound_at IS NULL ORDER BY id DESC LIMIT 1",
                (tenant_id, device_id, agent_id),
            ).fetchone()
            if active is None:
                self._conn.execute(
                    "INSERT INTO device_agent_bindings(tenant_id,device_id,agent_id,registration_status,bound_at,binding_proof) VALUES(?,?,?,?,?,?)",
                    (tenant_id, device_id, agent_id, registration_status, now, binding_proof),
                )
            else:
                self._conn.execute("UPDATE device_agent_bindings SET registration_status=?, binding_proof=COALESCE(?, binding_proof) WHERE id=?", (registration_status, binding_proof, active["id"]))
            self._conn.execute(
                "UPDATE devices SET integrity_agent_id=?, registration_status=? WHERE tenant_id=? AND device_id=? AND (? IS NULL OR integrity_agent_id=?)",
                (agent_id, registration_status, tenant_id, device_id, expected_agent_id, expected_agent_id),
            )
            if self._conn.execute("SELECT changes()").fetchone()[0] != 1:
                raise ValueError("device-agent binding changed concurrently; refresh and retry")
        return self.get_device(tenant_id=tenant_id, device_id=device_id) or {}

    def list_device_agent_bindings(self, *, tenant_id: str, device_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT id,tenant_id,device_id,agent_id,registration_status,bound_at,unbound_at,binding_proof FROM device_agent_bindings WHERE tenant_id=? AND device_id=? ORDER BY id DESC",
            (tenant_id, device_id),
        ).fetchall()
        return [dict(row) for row in rows]

    def set_device_agent_binding_status(self, *, tenant_id: str, device_id: str, agent_id: str, status: str) -> dict[str, Any]:
        if status not in {"detached", "revoked"}:
            raise ValueError("status must be detached or revoked")
        now = _now()
        with self._conn:
            updated = self._conn.execute(
                "UPDATE device_agent_bindings SET unbound_at=?, registration_status=? WHERE tenant_id=? AND device_id=? AND agent_id=? AND unbound_at IS NULL",
                (now, status, tenant_id, device_id, agent_id),
            ).rowcount
            if not updated:
                raise KeyError("active device-agent pair not found")
        return next(row for row in self.list_device_agent_bindings(tenant_id=tenant_id, device_id=device_id) if row["agent_id"] == agent_id and row["unbound_at"] == now)

    def create_device_pairing_request(
        self,
        *,
        device_id: str,
        device_name: str,
        device_type: str = "virtual",
        agent_did: str,
        agent_name: str = "shield-agent",
        agent_public_key: str | None = None,
        callback_url: str | None = None,
        ttl_seconds: int = 900,
        redemption_secret_hash: str | None = None,
    ) -> dict[str, Any]:
        """Open a pending pairing request (proof-of-possession protocol).

        The device sends only ``SHA-256(redemption_secret)``; the secret
        itself never leaves the device and is proven at redemption, which
        is when the device token is minted. Secret-less (legacy) pairing
        fails closed. TTL is capped server-side and the callback must be a
        bare loopback URL (token-free wake-up only).
        """
        device_id = str(device_id).strip()
        device_name = str(device_name).strip() or device_id
        device_type = str(device_type).strip() or "virtual"
        agent_did = str(agent_did).strip()
        agent_name = str(agent_name).strip() or "shield-agent"
        if not device_id:
            raise ValueError("device_id is required")
        if not agent_did:
            raise ValueError("agent_did is required")
        secret_hash = str(redemption_secret_hash or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", secret_hash):
            raise ValueError("redemption_secret_hash must be a 64-character hex SHA-256 digest")
        ttl_seconds = capped_ttl_seconds(ttl_seconds)
        callback_url = validate_callback_url(callback_url)

        device_code = secrets.token_urlsafe(32)
        part = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(4))
        user_code = f"SHLD-{part}"

        now_utc = datetime.now(timezone.utc)
        expires_utc = now_utc + timedelta(seconds=ttl_seconds)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        expires_iso = expires_utc.strftime("%Y-%m-%dT%H:%M:%SZ")

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO device_pairing_requests (
                    id, user_code, device_id, device_name, device_type, agent_did,
                    agent_name, agent_public_key, callback_url, created_at, expires_at, status,
                    redemption_secret_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    device_code,
                    user_code,
                    device_id,
                    device_name,
                    device_type,
                    agent_did,
                    agent_name,
                    agent_public_key,
                    callback_url,
                    now_iso,
                    expires_iso,
                    secret_hash,
                ),
            )
        return {
            "device_code": device_code,
            "user_code": user_code,
            "code": user_code,
            "status": "pending",
            "expires_in": ttl_seconds,
            "interval": 2,
        }

    def get_device_pairing_request(self, code: str, *, device_code_only: bool = False) -> dict[str, Any] | None:
        """Internal/operator lookup. Never returns token or secret-hash fields."""
        code_clean = str(code).strip()
        if device_code_only:
            row = self._conn.execute(
                "SELECT * FROM device_pairing_requests WHERE id=?",
                (code_clean,),
            ).fetchone()
        else:
            row = self._conn.execute(
                "SELECT * FROM device_pairing_requests WHERE id=? OR user_code=?",
                (code_clean, code_clean.upper()),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data.pop("issued_device_token", None)
        data.pop("redemption_secret_hash", None)
        now_utc = datetime.now(timezone.utc)
        expires_str = data["expires_at"]
        expires_dt = datetime.fromisoformat(expires_str.replace("Z", "+00:00"))
        if now_utc > expires_dt and data["status"] in ("pending", "approved"):
            with self._conn:
                self._conn.execute(
                    "UPDATE device_pairing_requests SET status='expired' WHERE id=? AND status IN ('pending', 'approved')",
                    (data["id"],),
                )
            data["status"] = "expired"
        expires_in = max(0, int((expires_dt - now_utc).total_seconds()))
        data["expires_in"] = expires_in
        return data

    def approve_device_pairing_request(
        self,
        code: str,
        *,
        account_id: str,
        tenant_id: str,
        base_url: str = "",
    ) -> dict[str, Any]:
        """Mark a pairing request approved. Mints and returns NO token.

        Enrollment, agent binding, and token minting happen at redemption,
        after the device proves possession of its redemption secret; the
        token therefore never sits in the pairing row or in the operator's
        browser. ``base_url`` is accepted for call-site compatibility and
        used at redemption instead.
        """
        data = self.get_device_pairing_request(code)
        if not data:
            raise ValueError("Pairing request not found")
        if data["status"] != "pending":
            raise ValueError(f"Pairing request is already {data['status']}")
        if data["expires_in"] <= 0:
            raise ValueError("Pairing request has expired")

        with self._conn:
            updated = self._conn.execute(
                """
                UPDATE device_pairing_requests
                SET status='approved', approved_account_id=?, approved_tenant_id=?,
                    issued_device_token=NULL
                WHERE id=? AND status='pending'
                """,
                (account_id, tenant_id, data["id"]),
            ).rowcount
        if updated != 1:
            raise ValueError("Pairing request is no longer pending")

        self.record_auth_event(
            event_type="device_pairing_approved",
            tenant_id=tenant_id,
            detail=f"{data['agent_name']} on {data['device_name']} ({data['device_type']}:{data['device_id']}) approved for {data['agent_did']}",
        )

        return {
            "ok": True,
            "status": "approved",
            "device_id": data["device_id"],
            "device_name": data["device_name"],
            "device_type": data["device_type"],
            "agent_did": data["agent_did"],
            "tenant_id": tenant_id,
            "callback_url": data.get("callback_url"),
        }

    def poll_device_pairing_status(self, code: str) -> dict[str, Any]:
        """Status-only poll, by user code or device code. Never a token.

        The short user code is a human lookup key, not a credential; the
        response carries no token, tenant, callback, or secret hash, so
        polling with either code leaks nothing beyond approval state.
        """
        data = self.get_device_pairing_request(code)
        return public_pairing_status(data)

    def redeem_device_pairing(
        self,
        *,
        device_code: str,
        redemption_secret: str,
        base_url: str = "",
    ) -> dict[str, Any]:
        """Redeem an approved pairing exactly once, on proof of possession.

        Atomically claims the single redemption (secret verified against
        the hash stored at initiation), then enrolls the device, binds the
        agent (binding HMAC needs the freshly minted token), and returns
        the token once. The token is never stored in the pairing table;
        ``devices`` holds only its hash. On enrollment/binding failure the
        claim is released so the device can retry before expiry.
        """
        row = claim_redemption(
            self._conn, device_code=device_code, redemption_secret=redemption_secret
        )
        tenant_id = str(row.get("approved_tenant_id") or "")
        device_id = str(row["device_id"])
        agent_did = str(row["agent_did"])
        device_name = str(row["device_name"])
        device_type = str(row["device_type"])
        agent_name = str(row["agent_name"])
        try:
            if not tenant_id:
                raise PairingRedemptionError("pairing redemption refused")
            enrollment = self.enroll_device(
                tenant_id=tenant_id,
                device_id=device_id,
                device_role=f"hybrid_{device_type}",
                base_url=base_url or "https://xibalba-shield.onrender.com",
                agent_label=agent_name,
            )
            binding_payload = _binding_bytes(tenant_id=tenant_id, device_id=device_id, agent_id=agent_did)
            proof_fields = {
                "version": "xibalba.shield.device-agent-binding.v1",
                "payload_sha256": hashlib.sha256(binding_payload).hexdigest(),
                "device_hmac": hmac.new(enrollment.device_token.encode("utf-8"), binding_payload, hashlib.sha256).hexdigest(),
                "device_type": device_type,
                "device_confinement": "confined_to_endpoint",
            }
            if row.get("agent_public_key"):
                proof_fields["agent_public_key"] = row["agent_public_key"]
            binding_proof = json.dumps(proof_fields, sort_keys=True, separators=(",", ":"))
            self.bind_integrity_agent(
                tenant_id=tenant_id,
                device_id=device_id,
                agent_id=agent_did,
                registration_status="registered",
                binding_proof=binding_proof,
            )
        except Exception:
            release_redemption(self._conn, device_code=device_code)
            raise

        self.record_auth_event(
            event_type="device_paired",
            tenant_id=tenant_id,
            detail=f"{agent_name} on {device_name} ({device_type}:{device_id}) bound to {agent_did}",
        )
        return {
            "ok": True,
            "status": "redeemed",
            "tenant_id": tenant_id,
            "device_id": device_id,
            "device_name": device_name,
            "device_type": device_type,
            "agent_did": agent_did,
            "device_token": enrollment.device_token,
            # The paired device builds its own config; this is how it pins the entitlement keys.
            **({"gate_zone": gate_zone} if (gate_zone := enrollment_gate_zone()) else {}),
        }

    def discover_agent_ids(self, *, tenant_id: str, device_id: str) -> list[dict[str, Any]]:
        """Discover agent identities observed by this real device; never creates a fixture."""
        found: dict[str, dict[str, Any]] = {}
        rows = self._conn.execute(
            "SELECT decision_json FROM decisions WHERE tenant_id=? AND device_id=? ORDER BY id DESC LIMIT 500",
            (tenant_id, device_id),
        ).fetchall()
        for row in rows:
            try:
                payload = json.loads(row["decision_json"])
            except (TypeError, json.JSONDecodeError):
                continue
            agent = payload.get("event", {}).get("agent", {}) if isinstance(payload, dict) else {}
            if not isinstance(agent, dict) or not agent.get("agent_id"):
                continue
            agent_id = str(agent["agent_id"])
            found.setdefault(agent_id, {"agent_id": agent_id, "name": agent.get("name") or agent_id, "source": "real_device_decision"})
        rows = self._conn.execute(
            "SELECT agent_id FROM enforcement_outcomes WHERE tenant_id=? AND device_id=? AND agent_id IS NOT NULL ORDER BY id DESC LIMIT 500",
            (tenant_id, device_id),
        ).fetchall()
        for row in rows:
            agent_id = str(row["agent_id"])
            found.setdefault(agent_id, {"agent_id": agent_id, "name": agent_id, "source": "real_device_outcome"})
        return list(found.values())

    def mark_device_synthetic(self, *, tenant_id: str, device_id: str, synthetic: bool = True) -> None:
        with self._conn:
            self._conn.execute("UPDATE devices SET synthetic=? WHERE tenant_id=? AND device_id=?", (int(synthetic), tenant_id, device_id))

    def record_decision(self, *, tenant_id: str, device_id: str, decision: dict[str, Any]) -> int:
        self._require_device(tenant_id, device_id)
        action = str(decision.get("decision", {}).get("action", ""))
        event_class = str(decision.get("event_ref", {}).get("class", decision.get("class", "")))
        rule_id = str(decision.get("rule", {}).get("rule_id", ""))
        severity = str(decision.get("decision", {}).get("severity", "low"))
        export = decision.get("export", {})
        export_ok = bool(export.get("decision_exported") or export.get("authorized"))
        synthetic = bool(decision.get("synthetic") or decision.get("_demo"))
        received_at = _now()
        if action in {"allow", "log_only"} and rule_id == "_no_match":
            bucket_start = datetime.now(timezone.utc).replace(second=0, microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")
            with self._conn:
                cursor = self._conn.execute(
                    """
                    INSERT INTO decision_observation_rollups
                        (tenant_id, device_id, action, event_class, rule_id, severity, bucket_start,
                         observation_count, first_received_at, last_received_at, sample_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
                    ON CONFLICT(tenant_id, device_id, action, event_class, rule_id, severity, bucket_start)
                    DO UPDATE SET observation_count=observation_count+1, last_received_at=excluded.last_received_at
                    RETURNING id, observation_count
                    """,
                    (tenant_id, device_id, action, event_class, rule_id, severity, bucket_start,
                     received_at, received_at, json.dumps(decision, sort_keys=True)),
                )
                row = cursor.fetchone()
                if int(row["observation_count"]) == 1:
                    self._touch_device(tenant_id, device_id)
            return int(row["id"])
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO decisions
                    (tenant_id, device_id, decision_json, action, event_class, rule_id, severity, export_ok, synthetic, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, device_id, json.dumps(decision, sort_keys=True), action, event_class, rule_id, severity, int(export_ok), int(synthetic), received_at),
            )
            self._touch_device(tenant_id, device_id)
        return int(cursor.lastrowid)

    def record_enforcement_outcome(self, *, tenant_id: str, device_id: str, outcome: dict[str, Any]) -> int:
        """Forward-link counterpart to record_decision: what happened when a decision's
        chosen action was actually carried out, keyed by the same event_id PolicyDecision
        already carries backward to its triggering event. See
        shield/schemas/events.py's EnforcementOutcome and agent_core/router.py's
        _report_enforcement_outcome for where this data comes from."""
        self._require_device(tenant_id, device_id)
        event_id = str(outcome.get("event_id", ""))
        if not event_id:
            raise ValueError("outcome.event_id is required")
        agent_id = outcome.get("agent_id")
        action = str(outcome.get("action", ""))
        completed = bool(outcome.get("completed"))
        escalated = bool(outcome.get("escalated"))
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO enforcement_outcomes
                    (tenant_id, device_id, event_id, agent_id, outcome_json, action, completed, escalated, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, device_id, event_id, agent_id, json.dumps(outcome, sort_keys=True), action, int(completed), int(escalated), _now()),
            )
            self._touch_device(tenant_id, device_id)
        return int(cursor.lastrowid)

    def list_enforcement_outcomes(self, *, tenant_id: str, device_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if device_id is not None:
            rows = self._conn.execute(
                "SELECT outcome_json, received_at FROM enforcement_outcomes WHERE tenant_id=? AND device_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, device_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT outcome_json, received_at FROM enforcement_outcomes WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [{"received_at": row["received_at"], "outcome": json.loads(row["outcome_json"])} for row in rows]

    # Outcome rows read per metrics call. A bounded window keeps the endpoint O(1) in table
    # size; the response states the window so a reader never mistakes it for all-time totals.
    _METRICS_WINDOW_ROWS = 5000

    @staticmethod
    def _percentile(sorted_values: list[float], pct: float) -> float | None:
        """Nearest-rank percentile (https://en.wikipedia.org/wiki/Percentile#The_nearest-rank_method).
        Chosen over interpolation because a latency percentile should be a value that was
        actually observed. Returns None for an empty sample -- never 0."""
        if not sorted_values:
            return None
        import math
        rank = max(1, math.ceil(pct / 100.0 * len(sorted_values)))
        return sorted_values[rank - 1]

    def commissioning_metrics(self, *, tenant_id: str, device_id: str | None = None) -> dict[str, Any]:
        """Evidence behind the commissioning ladder, computed only from stored rows.

        Every figure is None (not 0) when its inputs do not exist, and `not_instrumented`
        lists what the data model cannot yet support. Fail posture: this is a read-only
        aggregation; an empty store returns an all-None document, never an error.
        """
        scope_sql = "tenant_id=?" + (" AND device_id=?" if device_id else "")
        scope_args: tuple[Any, ...] = (tenant_id, device_id) if device_id else (tenant_id,)
        rows = self._conn.execute(
            f"SELECT outcome_json FROM enforcement_outcomes WHERE {scope_sql} ORDER BY id DESC LIMIT ?",
            (*scope_args, self._METRICS_WINDOW_ROWS),
        ).fetchall()
        outcomes = [json.loads(row["outcome_json"]) for row in rows]

        # "resume" is the operator reversing a freeze; everything else is a containment attempt.
        contains = [o for o in outcomes if o.get("action") != "resume"]
        resumes = [o for o in outcomes if o.get("action") == "resume" and o.get("completed")]
        completed = [o for o in contains if o.get("completed")]
        failed = [o for o in contains if not o.get("completed")]

        latencies = sorted(
            float(o["handle_to_contain_ms"]) for o in completed if o.get("handle_to_contain_ms") is not None
        )

        # A resume only counts toward the false-freeze rate when it names the freeze it reverses
        # AND that freeze is in the window; an unlinked resume cannot be attributed, so it is
        # reported separately instead of silently inflating or deflating the rate.
        completed_ids = {o.get("event_id") for o in completed}
        linked = {o.get("resumes_event_id") for o in resumes if o.get("resumes_event_id") in completed_ids}
        unlinked = sum(1 for o in resumes if o.get("resumes_event_id") not in completed_ids)

        would = self._conn.execute(
            f"""
            SELECT
              SUM(CASE WHEN decision_json LIKE '%observation-only would-action: contain%' THEN 1 ELSE 0 END) AS contain_n,
              SUM(CASE WHEN decision_json LIKE '%observation-only would-action: deny%' THEN 1 ELSE 0 END) AS deny_n,
              SUM(CASE WHEN decision_json LIKE '%observation-only would-action: escalate%' THEN 1 ELSE 0 END) AS escalate_n
            FROM decisions WHERE {scope_sql}
            """,
            scope_args,
        ).fetchone()
        by_action = {
            "contain": int(would["contain_n"] or 0),
            "deny": int(would["deny_n"] or 0),
            "escalate": int(would["escalate_n"] or 0),
        }

        return {
            "scope": {"tenant_id": tenant_id, "device_id": device_id},
            "window": {"outcome_rows_read": len(outcomes), "max_rows": self._METRICS_WINDOW_ROWS},
            "containment": {
                "attempts": len(contains),
                "completed": len(completed),
                "failed": len(failed),
                "escalated": sum(1 for o in contains if o.get("escalated")),
            },
            "handle_to_contain_ms": {
                "n": len(latencies),
                "p50": self._percentile(latencies, 50),
                "p95": self._percentile(latencies, 95),
                "p99": self._percentile(latencies, 99),
                "max": latencies[-1] if latencies else None,
            },
            "false_freeze": {
                "completed_contains": len(completed),
                "linked_resumes": len(linked),
                "unlinked_resumes": unlinked,
                "rate": (len(linked) / len(completed)) if completed else None,
            },
            "observe": {
                "would_actions_total": sum(by_action.values()),
                "by_action": by_action,
            },
            "not_instrumented": [
                "event_to_contain_ms: sensor event timestamps are whole-second, so a millisecond "
                "figure from the kernel event would be fabricated ([PLANNED]: sub-second timestamps)",
                "high_risk_coverage: the high-risk event-class list is agreed per design partner and "
                "is not stored in the backend ([PLANNED])",
            ],
        }

    def record_test_event(
        self, *, tenant_id: str = "dashboard", agent_id: str | None = None,
        test_name: str, status: str, detail: str | None = None, metadata: dict[str, Any] | None = None,
    ) -> int:
        """Generic cross-system test-run log -- no device enrollment required, see the
        test_events table's own comment in init_schema. Called directly by the dashboard's
        fan-out helper (testResults.ts), not by anything inside Shield itself."""
        if not test_name:
            raise ValueError("test_name is required")
        if not status:
            raise ValueError("status is required")
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO test_events (tenant_id, agent_id, test_name, status, detail, metadata_json, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (tenant_id, agent_id, test_name, status, detail, json.dumps(metadata or {}, sort_keys=True), _now()),
            )
        return int(cursor.lastrowid)

    def get_tenant_settings(self, *, tenant_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT settings_json FROM tenant_settings WHERE tenant_id=?",
            (tenant_id,),
        ).fetchone()
        if not row:
            return {}
        try:
            value = json.loads(row["settings_json"])
        except (TypeError, json.JSONDecodeError):
            return {}
        return value if isinstance(value, dict) else {}

    def get_network_config_record(self, *, tenant_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT config_json, config_version, updated_at FROM tenant_network_config WHERE tenant_id=?", (tenant_id,)
        ).fetchone()
        if not row:
            return {"config": {}, "config_version": None, "updated_at": None}
        return {"config": json.loads(row["config_json"]), "config_version": row["config_version"], "updated_at": row["updated_at"]}

    def put_network_config(self, *, tenant_id: str, config: dict[str, Any], actor_id: str = "control-plane") -> dict[str, Any]:
        from ..network_config import NetworkConfig

        if not tenant_id:
            raise ValueError("tenant_id is required")
        NetworkConfig.from_mapping(config)
        canonical = json.dumps(config, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        version = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        now = _now()
        with self._conn:
            self._conn.execute("INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?) ON CONFLICT(tenant_id) DO NOTHING", (tenant_id, now))
            self._conn.execute(
                """INSERT INTO tenant_network_config (tenant_id, config_json, config_version, updated_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(tenant_id) DO UPDATE SET config_json=excluded.config_json, config_version=excluded.config_version, updated_at=excluded.updated_at""",
                (tenant_id, canonical, version, now),
            )
        return {"config": config, "config_version": version, "updated_at": now, "updated_by": actor_id}

    def create_network_config_change_request(self, *, tenant_id: str, proposed_config: dict[str, Any], requested_by: str = "tenant-admin") -> dict[str, Any]:
        from ..network_config import NetworkConfig

        NetworkConfig.from_mapping(proposed_config)
        previous = self.get_network_config_record(tenant_id=tenant_id)["config"]
        canonical = json.dumps(proposed_config, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        version = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        request_id = "network-change-" + secrets.token_hex(8)
        now = _now()
        with self._conn:
            self._conn.execute("INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?) ON CONFLICT(tenant_id) DO NOTHING", (tenant_id, now))
            self._conn.execute("INSERT INTO network_config_change_requests VALUES(?,?,?,?,?,?,?,?,?,?,?)", (request_id, tenant_id, canonical, json.dumps(previous, sort_keys=True), version, "pending", requested_by, None, now, None, None))
        return {"request_id": request_id, "tenant_id": tenant_id, "proposed_config": proposed_config, "proposed_version": version, "status": "pending", "requested_by": requested_by, "created_at": now}

    def list_network_config_change_requests(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM network_config_change_requests WHERE tenant_id=? ORDER BY created_at DESC", (tenant_id,)).fetchall()
        return [{"request_id": row["request_id"], "tenant_id": row["tenant_id"], "proposed_config": json.loads(row["proposed_config_json"]), "proposed_version": row["proposed_version"], "status": row["status"], "requested_by": row["requested_by"], "approved_by": row["approved_by"], "created_at": row["created_at"], "decided_at": row["decided_at"], "rolled_back_at": row["rolled_back_at"]} for row in rows]

    def decide_network_config_change_request(self, *, tenant_id: str, request_id: str, approver_id: str, approve: bool) -> dict[str, Any]:
        row = self._conn.execute("SELECT * FROM network_config_change_requests WHERE tenant_id=? AND request_id=?", (tenant_id, request_id)).fetchone()
        if row is None:
            raise KeyError("network configuration change request not found")
        if row["status"] != "pending":
            raise ValueError("network configuration change request is not pending")
        status = "approved" if approve else "rejected"
        now = _now()
        with self._conn:
            if approve:
                self._conn.execute("INSERT INTO tenant_network_config (tenant_id,config_json,config_version,updated_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET config_json=excluded.config_json,config_version=excluded.config_version,updated_at=excluded.updated_at", (tenant_id, row["proposed_config_json"], row["proposed_version"], now))
            self._conn.execute("UPDATE network_config_change_requests SET status=?,approved_by=?,decided_at=? WHERE tenant_id=? AND request_id=?", (status, approver_id if approve else None, now, tenant_id, request_id))
        return {"request_id": request_id, "status": status, "approved_by": approver_id if approve else None, "decided_at": now}

    def rollback_network_config_change_request(self, *, tenant_id: str, request_id: str, actor_id: str) -> dict[str, Any]:
        row = self._conn.execute("SELECT * FROM network_config_change_requests WHERE tenant_id=? AND request_id=?", (tenant_id, request_id)).fetchone()
        if row is None:
            raise KeyError("network configuration change request not found")
        if row["status"] != "approved":
            raise ValueError("only an approved network configuration change can be rolled back")
        previous = json.loads(row["previous_config_json"])
        from ..network_config import NetworkConfig
        NetworkConfig.from_mapping(previous) if previous else None
        canonical = json.dumps(previous, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        version = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        now = _now()
        with self._conn:
            self._conn.execute("INSERT INTO tenant_network_config (tenant_id,config_json,config_version,updated_at) VALUES(?,?,?,?) ON CONFLICT(tenant_id) DO UPDATE SET config_json=excluded.config_json,config_version=excluded.config_version,updated_at=excluded.updated_at", (tenant_id, canonical, version, now))
            self._conn.execute("UPDATE network_config_change_requests SET status='rolled_back',rolled_back_at=? WHERE tenant_id=? AND request_id=?", (now, tenant_id, request_id))
        return {"request_id": request_id, "status": "rolled_back", "rolled_back_at": now, "rolled_back_by": actor_id}

    def get_tenant_settings_record(self, *, tenant_id: str) -> dict[str, Any]:
        settings = self.get_tenant_settings(tenant_id=tenant_id)
        from .settings import settings_version
        row = self._conn.execute(
            "SELECT updated_at FROM tenant_settings WHERE tenant_id=?", (tenant_id,)
        ).fetchone()
        updated_at = row["updated_at"] if row else None
        return {"settings": settings, "settings_version": settings_version(settings), "updated_at": updated_at}

    def put_tenant_settings(
        self, *, tenant_id: str, settings: dict[str, Any], actor_id: str = "control-plane", source: str = "ui"
    ) -> dict[str, Any]:
        if not tenant_id:
            raise ValueError("tenant_id is required")
        from .settings import settings_version, validate_settings
        settings = validate_settings(settings)
        now = _now()
        version = settings_version(settings)
        with self._conn:
            self._conn.execute(
                "INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?) ON CONFLICT(tenant_id) DO NOTHING",
                (tenant_id, now),
            )
            self._conn.execute(
                """INSERT INTO tenant_settings (tenant_id, settings_json, updated_at)
                   VALUES (?, ?, ?)
                   ON CONFLICT(tenant_id) DO UPDATE SET settings_json=excluded.settings_json, updated_at=excluded.updated_at""",
                (tenant_id, json.dumps(settings, sort_keys=True), now),
            )
            self._conn.execute(
                """INSERT INTO tenant_settings_audit
                   (tenant_id, actor_id, source, settings_json, settings_version, created_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (tenant_id, actor_id, source, json.dumps(settings, sort_keys=True), version, now),
            )
        return {**settings, "settings_version": version, "updated_at": now}

    def list_tenant_settings_audit(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """SELECT id, tenant_id, actor_id, source, settings_json, settings_version, created_at
               FROM tenant_settings_audit WHERE tenant_id=? ORDER BY id DESC LIMIT ?""",
            (tenant_id, limit),
        ).fetchall()
        return [
            {
                "id": row["id"], "tenant_id": row["tenant_id"], "actor_id": row["actor_id"],
                "source": row["source"], "settings": json.loads(row["settings_json"]),
                "settings_version": row["settings_version"], "created_at": row["created_at"],
            }
            for row in rows
        ]

    def create_settings_change_request(
        self, *, tenant_id: str, category: str, proposed_settings: dict[str, Any], requested_by: str
    ) -> dict[str, Any]:
        if category not in {"containment", "guardrails"}:
            raise ValueError("category must be containment or guardrails")
        if not requested_by:
            raise ValueError("requested_by is required")
        from .settings import settings_version, validate_settings
        proposed = validate_settings(proposed_settings)
        previous = self.get_tenant_settings(tenant_id=tenant_id)
        request_id = "settings-" + secrets.token_hex(12)
        now = _now()
        record = {
            "request_id": request_id, "tenant_id": tenant_id, "category": category,
            "proposed_settings": proposed, "previous_settings": previous,
            "proposed_version": settings_version(proposed), "status": "pending",
            "requested_by": requested_by, "approved_by": None, "created_at": now,
            "decided_at": None, "rolled_back_at": None,
        }
        with self._conn:
            self._conn.execute(
                "INSERT INTO tenants (tenant_id, created_at) VALUES (?, ?) ON CONFLICT(tenant_id) DO NOTHING",
                (tenant_id, now),
            )
            self._conn.execute(
                """INSERT INTO settings_change_requests
                   (request_id, tenant_id, category, proposed_settings_json, previous_settings_json,
                    proposed_version, status, requested_by, created_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (request_id, tenant_id, category, json.dumps(proposed, sort_keys=True),
                 json.dumps(previous, sort_keys=True), record["proposed_version"], "pending", requested_by, now),
            )
        return record

    def list_settings_change_requests(self, *, tenant_id: str, limit: int = 50) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """SELECT request_id, tenant_id, category, proposed_settings_json, previous_settings_json,
                      proposed_version, status, requested_by, approved_by, created_at, decided_at, rolled_back_at
               FROM settings_change_requests WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?""",
            (tenant_id, limit),
        ).fetchall()
        return [self._settings_change_request_row(row) for row in rows]

    @staticmethod
    def _settings_change_request_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "request_id": row["request_id"], "tenant_id": row["tenant_id"], "category": row["category"],
            "proposed_settings": json.loads(row["proposed_settings_json"]),
            "previous_settings": json.loads(row["previous_settings_json"]),
            "proposed_version": row["proposed_version"], "status": row["status"],
            "requested_by": row["requested_by"], "approved_by": row["approved_by"],
            "created_at": row["created_at"], "decided_at": row["decided_at"],
            "rolled_back_at": row["rolled_back_at"],
        }

    def decide_settings_change_request(self, *, tenant_id: str, request_id: str, approver_id: str, approve: bool) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT * FROM settings_change_requests WHERE request_id=? AND tenant_id=?", (request_id, tenant_id)
        ).fetchone()
        if row is None:
            raise KeyError("settings change request not found")
        if row["status"] != "pending":
            raise ValueError("settings change request is no longer pending")
        now = _now()
        status = "approved" if approve else "rejected"
        with self._conn:
            if approve:
                proposed = json.loads(row["proposed_settings_json"])
                self.put_tenant_settings(tenant_id=tenant_id, settings=proposed, actor_id=approver_id, source="approval")
            self._conn.execute(
                "UPDATE settings_change_requests SET status=?, approved_by=?, decided_at=? WHERE request_id=?",
                (status, approver_id, now, request_id),
            )
        updated = self._conn.execute("SELECT * FROM settings_change_requests WHERE request_id=?", (request_id,)).fetchone()
        return self._settings_change_request_row(updated)

    def rollback_settings_change_request(self, *, tenant_id: str, request_id: str, actor_id: str) -> dict[str, Any]:
        row = self._conn.execute(
            "SELECT * FROM settings_change_requests WHERE request_id=? AND tenant_id=?", (request_id, tenant_id)
        ).fetchone()
        if row is None:
            raise KeyError("settings change request not found")
        if row["status"] != "approved":
            raise ValueError("only an approved settings change can be rolled back")
        previous = json.loads(row["previous_settings_json"])
        now = _now()
        with self._conn:
            self.put_tenant_settings(tenant_id=tenant_id, settings=previous, actor_id=actor_id, source="rollback")
            self._conn.execute(
                "UPDATE settings_change_requests SET status='rolled_back', rolled_back_at=? WHERE request_id=?",
                (now, request_id),
            )
        updated = self._conn.execute("SELECT * FROM settings_change_requests WHERE request_id=?", (request_id,)).fetchone()
        return self._settings_change_request_row(updated)

    def list_test_events(self, *, tenant_id: str = "dashboard", agent_id: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        if agent_id is not None:
            rows = self._conn.execute(
                "SELECT id, tenant_id, agent_id, test_name, status, detail, metadata_json, recorded_at FROM test_events WHERE tenant_id=? AND agent_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, agent_id, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT id, tenant_id, agent_id, test_name, status, detail, metadata_json, recorded_at FROM test_events WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [
            {
                "id": row["id"], "tenant_id": row["tenant_id"], "agent_id": row["agent_id"],
                "test_name": row["test_name"], "status": row["status"], "detail": row["detail"],
                "metadata": json.loads(row["metadata_json"]), "recorded_at": row["recorded_at"],
            }
            for row in rows
        ]

    def record_metrics(self, *, tenant_id: str, device_id: str, metrics: dict[str, Any]) -> int:
        self._require_device(tenant_id, device_id)
        with self._conn:
            cursor = self._conn.execute(
                "INSERT INTO metrics (tenant_id, device_id, metrics_json, received_at) VALUES (?, ?, ?, ?)",
                (tenant_id, device_id, json.dumps(metrics, sort_keys=True), _now()),
            )
            self._touch_device(tenant_id, device_id)
        return int(cursor.lastrowid)

    def record_detection_quality(self, *, tenant_id: str, device_id: str, quality: dict[str, Any]) -> int:
        self._require_device(tenant_id, device_id)
        normalized = _normalize_detection_quality(quality)
        aggregate = normalized["aggregate"]
        with self._conn:
            cursor = self._conn.execute(
                """
                INSERT INTO detection_quality
                    (tenant_id, device_id, quality_json, shield_adr, precision, blocking_false_positive_rate,
                     mean_time_to_contain_sec, synthetic, received_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tenant_id,
                    device_id,
                    json.dumps(normalized, sort_keys=True),
                    aggregate["shield_adr"],
                    aggregate["precision"],
                    aggregate["blocking_false_positive_rate"],
                    aggregate["mean_time_to_contain_sec"],
                    int(bool(normalized.get("synthetic"))),
                    _now(),
                ),
            )
            self._touch_device(tenant_id, device_id)
        return int(cursor.lastrowid)

    def list_detection_quality(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT device_id, quality_json, received_at
            FROM detection_quality
            WHERE tenant_id=?
            ORDER BY id DESC
            LIMIT 25
            """,
            (tenant_id,),
        ).fetchall()
        return [
            {"device_id": row["device_id"], "quality": json.loads(row["quality_json"]), "received_at": row["received_at"]}
            for row in rows
        ]

    def upsert_exporter_status(self, *, tenant_id: str, device_id: str, status: dict[str, Any]) -> None:
        """Shallow-merges `status` onto whatever was previously stored for this device,
        rather than replacing it wholesale. A real device's watchdog publishes only
        `{"policy": ..., "opa": ..., "sensors": ..., "exporter": ...}` on each tick; the
        demo-seed path writes sibling keys into the same document (`did_registered`,
        `bcc_middleware`, `oracle_readback`, `synthetic`, `endpoint_posture`). A wholesale
        replace would let either writer silently erase the other's fields -- merging keeps
        both live without requiring every caller to know the other's full key set."""
        self._require_device(tenant_id, device_id)
        with self._conn:
            existing_row = self._conn.execute(
                "SELECT status_json FROM exporter_status WHERE tenant_id=? AND device_id=?",
                (tenant_id, device_id),
            ).fetchone()
            merged = dict(json.loads(existing_row["status_json"])) if existing_row else {}
            merged.update(status)
            self._conn.execute(
                """
                INSERT INTO exporter_status (tenant_id, device_id, status_json, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(tenant_id, device_id) DO UPDATE SET
                    status_json=excluded.status_json,
                    updated_at=excluded.updated_at
                """,
                (tenant_id, device_id, json.dumps(merged, sort_keys=True), _now()),
            )

    def list_exporter_status(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT device_id, status_json, updated_at FROM exporter_status WHERE tenant_id=? ORDER BY device_id",
            (tenant_id,),
        ).fetchall()
        return [
            {"device_id": row["device_id"], "status": json.loads(row["status_json"]), "updated_at": row["updated_at"]}
            for row in rows
        ]

    def request_exporter_remediation(self, *, tenant_id: str, device_id: str, action: str, reason: str = "") -> dict[str, Any]:
        if action not in {"retry", "reconnect", "flush"}:
            raise ValueError("unsupported exporter remediation action")
        self._validate_id("tenant_id", tenant_id)
        self._validate_id("device_id", device_id)
        now = _now()
        with self._conn:
            cur = self._conn.execute("INSERT INTO exporter_remediation_requests(tenant_id,device_id,action,reason,status,created_at) VALUES(?,?,?,?,?,?)", (tenant_id, device_id, action, reason.strip(), "queued", now))
        return {"id": cur.lastrowid, "tenant_id": tenant_id, "device_id": device_id, "action": action, "reason": reason.strip(), "status": "queued", "created_at": now, "execution": "queued_for_exporter_worker"}

    def list_exporter_remediation_requests(self, *, tenant_id: str, device_id: str | None = None) -> list[dict[str, Any]]:
        query = "SELECT id,tenant_id,device_id,action,reason,status,created_at FROM exporter_remediation_requests WHERE tenant_id=?"
        params: tuple[Any, ...] = (tenant_id,)
        if device_id:
            query += " AND device_id=?"
            params += (device_id,)
        query += " ORDER BY id DESC"
        return [dict(row) for row in self._conn.execute(query, params).fetchall()]

    def put_integration(
        self,
        *,
        tenant_id: str,
        kind: str,
        config: dict[str, Any],
        integration_id: str | None = None,
    ) -> str:
        self._validate_id("tenant_id", tenant_id)
        integration_id = integration_id or f"{kind}-{secrets.token_hex(6)}"
        self._validate_id("integration_id", integration_id)
        now = _now()
        with self._conn:
            self._conn.execute(
                "INSERT OR IGNORE INTO tenants (tenant_id, created_at) VALUES (?, ?)",
                (tenant_id, now),
            )
            self._conn.execute(
                """
                INSERT INTO integrations (tenant_id, integration_id, kind, config_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(tenant_id, integration_id) DO UPDATE SET
                    kind=excluded.kind,
                    config_json=excluded.config_json
                """,
                (tenant_id, integration_id, kind, json.dumps(config, sort_keys=True), now),
            )
        return integration_id

    def list_integrations(self, *, tenant_id: str) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT integration_id, kind, config_json, created_at FROM integrations WHERE tenant_id=? ORDER BY integration_id",
            (tenant_id,),
        ).fetchall()
        return [
            {
                "integration_id": row["integration_id"],
                "kind": row["kind"],
                "config": json.loads(row["config_json"]),
                "created_at": row["created_at"],
            }
            for row in rows
        ]

    def get_integration(self, *, tenant_id: str, integration_id: str) -> dict[str, Any] | None:
        row = self._conn.execute(
            "SELECT integration_id, kind, config_json, created_at FROM integrations WHERE tenant_id=? AND integration_id=?",
            (tenant_id, integration_id),
        ).fetchone()
        if not row:
            return None
        return {
            "integration_id": row["integration_id"],
            "kind": row["kind"],
            "config": json.loads(row["config_json"]),
            "created_at": row["created_at"],
        }

    def record_transaction_intent(
        self, *, tenant_id: str, device_id: str, intent: dict[str, Any], decision: dict[str, Any]
    ) -> None:
        self._require_device(tenant_id, device_id)
        intent_hash = str(decision.get("intent_hash", ""))
        request_id = str(intent.get("request_id", ""))
        if not intent_hash or not request_id:
            raise ValueError("transaction intent hash and request_id are required")
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO transaction_intents
                    (intent_hash, tenant_id, device_id, request_id, intent_json, decision_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(intent_hash) DO UPDATE SET
                    decision_json=excluded.decision_json
                """,
                (intent_hash, tenant_id, device_id, request_id, json.dumps(intent, sort_keys=True), json.dumps(decision, sort_keys=True), _now()),
            )

    def create_transaction_approval(
        self, *, tenant_id: str, device_id: str, intent_hash: str, approver_id: str, expires_at: str
    ) -> dict[str, Any]:
        self._validate_id("approver_id", approver_id)
        self._require_device(tenant_id, device_id)
        try:
            datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        except ValueError as exc:
            raise ValueError("expires_at must be an ISO-8601 timestamp") from exc
        row = self._conn.execute(
            "SELECT decision_json, device_id FROM transaction_intents WHERE intent_hash=? AND tenant_id=?",
            (intent_hash, tenant_id),
        ).fetchone()
        if not row or row["device_id"] != device_id:
            raise KeyError("transaction intent not found")
        decision = json.loads(row["decision_json"])
        if decision.get("action") != "escalate":
            raise ValueError("only escalated transaction intents may receive approval")
        approval = {
            "approval_id": "approval-" + secrets.token_hex(12),
            "intent_hash": intent_hash,
            "tenant_id": tenant_id,
            "device_id": device_id,
            "approver_id": approver_id,
            "expires_at": expires_at,
            "created_at": _now(),
            "consumed_at": None,
        }
        with self._conn:
            self._conn.execute(
                "INSERT INTO transaction_approvals (approval_id, intent_hash, tenant_id, device_id, approver_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                tuple(approval[key] for key in ("approval_id", "intent_hash", "tenant_id", "device_id", "approver_id", "expires_at", "created_at")),
            )
        return approval

    def verify_transaction_approval(self, *, tenant_id: str, device_id: str, intent_hash: str) -> dict[str, Any]:
        self._require_device(tenant_id, device_id)
        row = self._conn.execute(
            "SELECT approval_id, intent_hash, approver_id, expires_at, created_at, consumed_at FROM transaction_approvals WHERE tenant_id=? AND device_id=? AND intent_hash=? ORDER BY created_at DESC LIMIT 1",
            (tenant_id, device_id, intent_hash),
        ).fetchone()
        if not row:
            return {"authorized": False, "reason": "approval not found", "intent_hash": intent_hash}
        approval = dict(row)
        try:
            expired = datetime.fromisoformat(approval["expires_at"].replace("Z", "+00:00")) <= datetime.now(timezone.utc)
        except ValueError:
            expired = True
        if expired:
            return {"authorized": False, "reason": "approval expired", **approval}
        if approval["consumed_at"]:
            return {"authorized": False, "reason": "approval already consumed", **approval}
        return {"authorized": True, **approval}

    def consume_transaction_approval(
        self, *, tenant_id: str, device_id: str, approval_id: str, intent_hash: str
    ) -> dict[str, Any]:
        """Atomically consume an approval and return the exact approved intent.

        Consumption happens before signing so an approval cannot be replayed if a signer or
        transport is retried. A failed signing attempt requires a new approval.
        """
        self._require_device(tenant_id, device_id)
        now = datetime.now(timezone.utc)
        with self._conn:
            row = self._conn.execute(
                """
                SELECT a.approval_id, a.intent_hash, a.tenant_id, a.device_id, a.approver_id,
                       a.expires_at, a.created_at, a.consumed_at, i.intent_json, i.decision_json
                FROM transaction_approvals a
                JOIN transaction_intents i ON i.intent_hash=a.intent_hash
                WHERE a.approval_id=? AND a.intent_hash=? AND a.tenant_id=? AND a.device_id=?
                """,
                (approval_id, intent_hash, tenant_id, device_id),
            ).fetchone()
            if not row:
                raise KeyError("transaction approval not found")
            if row["consumed_at"]:
                raise ValueError("transaction approval already consumed")
            try:
                expires_at = datetime.fromisoformat(row["expires_at"].replace("Z", "+00:00"))
                if expires_at.tzinfo is None:
                    expires_at = expires_at.replace(tzinfo=timezone.utc)
            except ValueError as exc:
                raise ValueError("transaction approval has invalid expiry") from exc
            if expires_at <= now:
                raise ValueError("transaction approval expired")
            consumed_at = now.isoformat().replace("+00:00", "Z")
            updated = self._conn.execute(
                "UPDATE transaction_approvals SET consumed_at=? WHERE approval_id=? AND consumed_at IS NULL",
                (consumed_at, approval_id),
            )
            if updated.rowcount != 1:
                raise ValueError("transaction approval already consumed")
        return {
            "approval_id": row["approval_id"],
            "intent_hash": row["intent_hash"],
            "tenant_id": row["tenant_id"],
            "device_id": row["device_id"],
            "approver_id": row["approver_id"],
            "consumed_at": consumed_at,
            "intent": json.loads(row["intent_json"]),
            "decision": json.loads(row["decision_json"]),
        }

    def dashboard_summary(self, *, tenant_id: str) -> dict[str, Any]:
        devices = self.list_devices(tenant_id=tenant_id)
        decision_rows = self._conn.execute(
            """
            SELECT action, COUNT(*) AS count
            FROM decisions
            WHERE tenant_id=?
            GROUP BY action
            """,
            (tenant_id,),
        ).fetchall()
        observation_rows = self._conn.execute(
            """
            SELECT action, SUM(observation_count) AS count
            FROM decision_observation_rollups
            WHERE tenant_id=?
            GROUP BY action
            """,
            (tenant_id,),
        ).fetchall()
        decisions_by_action = {row["action"]: int(row["count"]) for row in decision_rows}
        for row in observation_rows:
            decisions_by_action[row["action"]] = decisions_by_action.get(row["action"], 0) + int(row["count"])
        observation_samples = self._conn.execute(
            """
            SELECT device_id, action, event_class, rule_id, severity, observation_count,
                   bucket_start, first_received_at, last_received_at, sample_json
            FROM decision_observation_rollups
            WHERE tenant_id=?
            ORDER BY bucket_start DESC, id DESC
            LIMIT 25
            """,
            (tenant_id,),
        ).fetchall()
        latest_rows = self._conn.execute(
            """
            SELECT decision_json, received_at
            FROM decisions
            WHERE tenant_id=?
            ORDER BY id DESC
            LIMIT 25
            """,
            (tenant_id,),
        ).fetchall()
        metrics_row = self._conn.execute(
            """
            SELECT metrics_json, received_at
            FROM metrics
            WHERE tenant_id=?
            ORDER BY id DESC
            LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        quality_row = self._conn.execute(
            """
            SELECT quality_json, received_at
            FROM detection_quality
            WHERE tenant_id=?
            ORDER BY id DESC
            LIMIT 1
            """,
            (tenant_id,),
        ).fetchone()
        event_class_rows = self._conn.execute(
            """
            SELECT event_class, SUM(count) AS count FROM (
                SELECT event_class, COUNT(*) AS count
                FROM decisions WHERE tenant_id=? GROUP BY event_class
                UNION ALL
                SELECT event_class, SUM(observation_count) AS count
                FROM decision_observation_rollups WHERE tenant_id=? GROUP BY event_class
            ) GROUP BY event_class
            """,
            (tenant_id, tenant_id),
        ).fetchall()
        return {
            "tenant_id": tenant_id,
            "device_count": len(devices),
            "devices": devices,
            "decisions_by_action": decisions_by_action,
            "event_class_counts": {row["event_class"]: int(row["count"]) for row in event_class_rows},
            "decision_observation_rollups": [
                {
                    "device_id": row["device_id"],
                    "action": row["action"],
                    "event_class": row["event_class"],
                    "rule_id": row["rule_id"],
                    "severity": row["severity"],
                    "count": int(row["observation_count"]),
                    "bucket_start": row["bucket_start"],
                    "first_received_at": row["first_received_at"],
                    "last_received_at": row["last_received_at"],
                    "sample_decision": json.loads(row["sample_json"]),
                }
                for row in observation_samples
            ],
            "latest_decisions": [
                {"received_at": row["received_at"], "decision": json.loads(row["decision_json"])}
                for row in latest_rows
            ],
            "latest_metrics": json.loads(metrics_row["metrics_json"]) if metrics_row else None,
            "latest_detection_quality": json.loads(quality_row["quality_json"]) if quality_row else None,
            "exporter_status": self.list_exporter_status(tenant_id=tenant_id),
            "integrations": self.list_integrations(tenant_id=tenant_id),
        }

    def _touch_device(self, tenant_id: str, device_id: str) -> None:
        self._conn.execute(
            "UPDATE devices SET last_seen_at=? WHERE tenant_id=? AND device_id=?",
            (_now(), tenant_id, device_id),
        )

    def _require_device(self, tenant_id: str, device_id: str) -> None:
        if self.get_device(tenant_id=tenant_id, device_id=device_id) is None:
            raise KeyError(f"unknown device {tenant_id}/{device_id}")

    @staticmethod
    def _validate_id(label: str, value: str) -> None:
        if not value or any(ch in value for ch in "/?#"):
            raise ConfigError(f"{label} must be non-empty and must not contain '/', '?', or '#'")


_DETECTION_LABELS = {"malicious", "benign", "ambiguous", "synthetic"}
_SECURITY_ACTIONS = {"deny", "contain", "escalate"}
_BLOCKING_ACTIONS = {"deny", "contain"}


def _normalize_detection_quality(doc: dict[str, Any]) -> dict[str, Any]:
    samples = doc.get("samples")
    if not isinstance(samples, list) or not samples:
        raise ValueError("detection quality requires a non-empty samples list")

    normalized_samples = [_normalize_detection_quality_sample(sample) for sample in samples]
    aggregate = _detection_quality_aggregate(normalized_samples)
    synthetic = bool(doc.get("synthetic")) or any(sample["label"] == "synthetic" for sample in normalized_samples)
    return {
        "schema": "shield.detection_quality.v1",
        "synthetic": synthetic,
        "aggregate": aggregate,
        "samples": normalized_samples,
    }


def _normalize_detection_quality_sample(sample: Any) -> dict[str, Any]:
    if not isinstance(sample, dict):
        raise ValueError("each detection quality sample must be an object")
    event_id = str(sample.get("event_id", "")).strip()
    label = str(sample.get("label", "")).strip().lower()
    label_source = str(sample.get("label_source", "")).strip()
    action = str(sample.get("decision_action", sample.get("action", ""))).strip().lower()
    if not event_id:
        raise ValueError("detection quality sample missing event_id")
    if label not in _DETECTION_LABELS:
        raise ValueError(f"detection quality sample {event_id} has invalid label {label!r}")
    if not label_source:
        raise ValueError(f"detection quality sample {event_id} missing label_source")
    if not action:
        raise ValueError(f"detection quality sample {event_id} missing decision_action")

    receipt = sample.get("integrity_receipt") if isinstance(sample.get("integrity_receipt"), dict) else {}
    normalized = {
        "event_id": event_id,
        "label": label,
        "label_source": label_source,
        "decision_action": action,
        "policy_hash": sample.get("policy_hash"),
        "rule_id": sample.get("rule_id"),
        "export_attempted": bool(sample.get("export_attempted", sample.get("exported", False))),
        "export_success": bool(sample.get("export_success", sample.get("decision_exported", False))),
        "integrity_receipt": sample.get("integrity_receipt"),
        "verification_token": sample.get("verification_token", receipt.get("verification_token")),
        "batch_index": sample.get("batch_index", receipt.get("batch_index")),
        "agent_id": sample.get("agent_id", receipt.get("agent_id")),
        "nonce": sample.get("nonce", receipt.get("nonce")),
        "intended_state_hash": sample.get("intended_state_hash", receipt.get("intended_state_hash")),
        "first_observed_timestamp": sample.get("first_observed_timestamp"),
        "containment_timestamp": sample.get("containment_timestamp"),
    }
    return normalized


def _detection_quality_aggregate(samples: list[dict[str, Any]]) -> dict[str, Any]:
    malicious = [sample for sample in samples if sample["label"] == "malicious"]
    benign = [sample for sample in samples if sample["label"] == "benign"]
    true_positive = [sample for sample in malicious if sample["decision_action"] in _SECURITY_ACTIONS]
    security_decisions = [sample for sample in samples if sample["decision_action"] in _SECURITY_ACTIONS]
    blocking_false_positive = [sample for sample in benign if sample["decision_action"] in _BLOCKING_ACTIONS]
    export_attempted = [sample for sample in samples if sample["export_attempted"]]
    export_success = [sample for sample in export_attempted if sample["export_success"]]
    contain_latencies = [
        latency
        for sample in true_positive
        if sample["decision_action"] == "contain"
        for latency in [_seconds_between(sample.get("first_observed_timestamp"), sample.get("containment_timestamp"))]
        if latency is not None
    ]
    return {
        "sample_count": len(samples),
        "labeled_malicious_events": len(malicious),
        "true_positive_security_decisions": len(true_positive),
        "shield_adr": _rate(len(true_positive), len(malicious)),
        "labeled_benign_events": len(benign),
        "benign_events_blocked_or_contained": len(blocking_false_positive),
        "blocking_false_positive_rate": _rate(len(blocking_false_positive), len(benign)),
        "all_deny_contain_escalate_decisions": len(security_decisions),
        "precision": _rate(len(true_positive), len(security_decisions)),
        "mean_time_to_contain_sec": round(sum(contain_latencies) / len(contain_latencies), 6) if contain_latencies else None,
        "export_attempted_decisions": len(export_attempted),
        "successful_exports": len(export_success),
        "evidence_export_success": _rate(len(export_success), len(export_attempted)),
    }


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _seconds_between(start: Any, end: Any) -> float | None:
    if not start or not end:
        return None
    try:
        start_dt = _parse_timestamp(str(start))
        end_dt = _parse_timestamp(str(end))
    except ValueError:
        return None
    return max(0.0, (end_dt - start_dt).total_seconds())


def _parse_timestamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed
