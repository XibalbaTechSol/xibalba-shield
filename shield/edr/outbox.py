"""Bounded, durable JSONL outbox for EDR connector deliveries.

Posture matches :class:`shield.immunity.client.MeshOutbox`: every rewrite is
atomic (temporary file in the same directory, ``fsync``, ``os.replace``), a full
outbox drops the oldest entries and counts them in ``dropped_total``, and a
malformed line is discarded with a warning instead of aborting the outbox.

Additions for EDR fan-out: an entry names the target connector and tenant, and
a failed delivery keeps an attempt count plus a ``next_attempt_at`` deadline so
:meth:`EdrOutbox.flush` backs off exponentially instead of hammering a down
vendor.

The outbox stores already-redacted payloads. It never logs payload contents,
credentials, or vendor responses -- only connector names, counts and exception
types.
"""

from __future__ import annotations

import json
import logging
import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

logger = logging.getLogger("shield.edr.outbox")

_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_MAX_PAYLOAD_BYTES = 16_384


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_timestamp(value: str) -> datetime:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timestamp must carry a timezone")
    return parsed


def _token(value: Any, where: str) -> str:
    text = str(value or "")
    if not _TOKEN.fullmatch(text):
        raise ValueError(f"{where} must be a bounded opaque token")
    return text


@dataclass(frozen=True)
class OutboxEntry:
    """One undelivered, already-redacted payload for a named connector."""

    connector: str
    tenant_id: str
    payload: Mapping[str, Any]
    attempts: int = 0
    next_attempt_at: str | None = None

    def __post_init__(self) -> None:
        _token(self.connector, "connector")
        _token(self.tenant_id, "tenant_id")
        if not isinstance(self.payload, Mapping):
            raise ValueError("payload must be a mapping")
        if isinstance(self.attempts, bool) or not isinstance(self.attempts, int) or self.attempts < 0:
            raise ValueError("attempts must be a non-negative integer")
        if self.next_attempt_at is not None:
            _parse_timestamp(self.next_attempt_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "connector": self.connector,
            "tenant_id": self.tenant_id,
            "payload": dict(self.payload),
            "attempts": self.attempts,
            "next_attempt_at": self.next_attempt_at,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "OutboxEntry":
        if not isinstance(raw, Mapping):
            raise ValueError("outbox entry must be an object")
        return cls(
            connector=str(raw.get("connector") or ""),
            tenant_id=str(raw.get("tenant_id") or ""),
            payload=dict(raw.get("payload") or {}),
            attempts=int(raw.get("attempts", 0)),
            next_attempt_at=(str(raw["next_attempt_at"]) if raw.get("next_attempt_at") else None),
        )


class EdrOutbox:
    """Bounded, durable JSONL outbox with retry metadata."""

    def __init__(
        self,
        path: Path | str,
        *,
        max_entries: int = 500,
        max_payload_bytes: int = _MAX_PAYLOAD_BYTES,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.path = Path(path)
        self.max_entries = max(1, int(max_entries))
        self.max_payload_bytes = max(1, int(max_payload_bytes))
        self.dropped_total = 0
        self._clock = clock or _utcnow

    # -- storage -------------------------------------------------------------------

    def _read(self) -> list[OutboxEntry]:
        if not self.path.is_file():
            return []
        entries: list[OutboxEntry] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(OutboxEntry.from_dict(json.loads(line)))
            except (json.JSONDecodeError, TypeError, ValueError):
                logger.warning("discarding one malformed edr outbox line")
        return entries

    def _write(self, entries: Iterable[OutboxEntry]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                for entry in entries:
                    handle.write(json.dumps(entry.to_dict(), sort_keys=True, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def _validate_payload(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        if not isinstance(payload, Mapping):
            raise ValueError("payload must be a mapping")
        encoded = json.dumps(dict(payload), sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) > self.max_payload_bytes:
            raise ValueError(f"payload exceeds {self.max_payload_bytes} bytes")
        return dict(payload)

    # -- public API ----------------------------------------------------------------

    def append(self, *, connector: str, tenant_id: str, payload: Mapping[str, Any]) -> None:
        """Append one entry, dropping the oldest entries when the outbox is full."""
        safe_payload = self._validate_payload(payload)
        entry = OutboxEntry(connector=connector, tenant_id=tenant_id, payload=safe_payload)
        entries = self._read()
        if len(entries) >= self.max_entries:
            overflow = len(entries) - self.max_entries + 1
            entries = entries[overflow:]
            self.dropped_total += overflow
            logger.warning("edr outbox full; dropped %d oldest entries", overflow)
        entries.append(entry)
        self._write(entries)

    def pending(self) -> tuple[OutboxEntry, ...]:
        return tuple(self._read())

    def pending_count(self) -> int:
        return len(self._read())

    def flush(
        self,
        send: Callable[[OutboxEntry], Any],
        *,
        now: datetime | None = None,
        base_backoff_seconds: float = 30.0,
        max_backoff_seconds: float = 3600.0,
        max_attempts: int | None = None,
    ) -> dict[str, int]:
        """Attempt delivery of every due entry; keep failures with backoff.

        ``send`` receives the whole entry so the caller can enforce its own
        connector/tenant routing. Any ``Exception`` counts as a failed attempt;
        entries whose ``next_attempt_at`` is still in the future are deferred.
        """
        moment = now or self._clock()
        base = max(0.0, float(base_backoff_seconds))
        ceiling = max(base, float(max_backoff_seconds))
        entries = self._read()
        remaining: list[OutboxEntry] = []
        sent = failed = deferred = dropped = 0
        for entry in entries:
            if entry.next_attempt_at is not None:
                due = _parse_timestamp(entry.next_attempt_at)
                if due > moment:
                    remaining.append(entry)
                    deferred += 1
                    continue
            try:
                send(entry)
                sent += 1
            except Exception as exc:  # noqa: BLE001 - a delivery failure must never escape
                failed += 1
                attempts = entry.attempts + 1
                logger.warning("edr outbox delivery failed (%s), attempt %d", type(exc).__name__, attempts)
                if max_attempts is not None and attempts >= max(1, int(max_attempts)):
                    dropped += 1
                    continue
                delay = min(ceiling, base * (2 ** (attempts - 1))) if base else 0.0
                remaining.append(
                    OutboxEntry(
                        connector=entry.connector,
                        tenant_id=entry.tenant_id,
                        payload=entry.payload,
                        attempts=attempts,
                        next_attempt_at=_iso(moment + timedelta(seconds=delay)),
                    )
                )
        self._write(remaining)
        if dropped:
            self.dropped_total += dropped
            logger.warning("edr outbox dropped %d entries after max attempts", dropped)
        return {
            "sent": sent,
            "failed": failed,
            "deferred": deferred,
            "dropped": dropped,
            "remaining": len(remaining),
        }


__all__ = ["EdrOutbox", "OutboxEntry"]
