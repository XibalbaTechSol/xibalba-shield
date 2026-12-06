"""Durable SQLite nonce replay store for integrity.a2a/v1.

Failure posture:
    Fail-closed. Any duplicate (sender_did, nonce) pair or storage error
    rejects the envelope rather than allowing a potential replay through.
    Callers MUST invoke ``check_and_record`` only *after* cryptographic
    signature verification succeeds, so unauthenticated requests cannot
    poison the replay table.
"""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path


class NonceReplayStore:
    """Thread-safe durable seen-nonce cache with automatic expiry pruning."""

    def __init__(self, db_path: str | Path = ":memory:", *, max_entries: int = 100_000) -> None:
        self._db_path = str(db_path)
        self._max_entries = max(1, int(max_entries))
        self._lock = threading.Lock()
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, timeout=10.0)
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS a2a_seen_nonces (
                sender_did TEXT NOT NULL,
                nonce TEXT NOT NULL,
                expires_at_epoch REAL NOT NULL,
                recorded_at_epoch REAL NOT NULL,
                PRIMARY KEY (sender_did, nonce)
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_a2a_seen_nonces_expiry ON a2a_seen_nonces (expires_at_epoch)"
        )
        self._conn.commit()

    def check_and_record(
        self,
        sender_did: str,
        nonce: str,
        expires_at: datetime,
        *,
        now: datetime | None = None,
    ) -> bool:
        """Atomically record ``(sender_did, nonce)``.

        Returns ``True`` if the nonce is fresh and was recorded, or ``False``
        if it has already been seen (replay) or cannot be persisted.
        """
        current = now or datetime.now(timezone.utc)
        now_epoch = current.timestamp()
        exp_epoch = expires_at.timestamp()

        with self._lock:
            try:
                self._conn.execute(
                    "DELETE FROM a2a_seen_nonces WHERE expires_at_epoch <= ?",
                    (now_epoch,),
                )
                self._conn.execute(
                    """
                    INSERT INTO a2a_seen_nonces (sender_did, nonce, expires_at_epoch, recorded_at_epoch)
                    VALUES (?, ?, ?, ?)
                    """,
                    (sender_did, nonce, exp_epoch, now_epoch),
                )
                count_row = self._conn.execute("SELECT COUNT(*) FROM a2a_seen_nonces").fetchone()
                if count_row and int(count_row[0]) > self._max_entries:
                    overflow = int(count_row[0]) - self._max_entries
                    self._conn.execute(
                        """
                        DELETE FROM a2a_seen_nonces
                        WHERE rowid IN (
                            SELECT rowid FROM a2a_seen_nonces
                            ORDER BY recorded_at_epoch ASC
                            LIMIT ?
                        )
                        """,
                        (overflow,),
                    )
                self._conn.commit()
                return True
            except sqlite3.IntegrityError:
                return False
            except sqlite3.Error:
                return False

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM a2a_seen_nonces").fetchone()
            return int(row[0]) if row else 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
