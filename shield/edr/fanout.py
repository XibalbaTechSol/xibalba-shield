"""Vendor-neutral EDR connector fan-out.

A connector receives an already-redacted, tenant-scoped
:class:`EnforcementRecord` and returns class-only :class:`VendorVerdict`
objects. :class:`ConnectorRegistry` fans one record out to every enabled
connector configured for that tenant, in deterministic name order.

Failure posture (stated explicitly, matching this repo's convention):

- A connector error is isolated. It is logged by connector name and exception
  type only, spooled to the outbox when one is configured, and never raised to
  the caller -- local enforcement never depends on a vendor being reachable.
- Registering a connector is the opt-in. Nothing in this module imports a
  vendor SDK; live connectors are constructed by the operator.
- Credentials are never part of a record, a payload, an outbox entry, or a log
  line. Connectors own their own credential loading from config/env.
- Cross-tenant delivery is refused in both the direct fan-out path and outbox
  replay.
"""

from __future__ import annotations

import logging
import math
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from ..schemas.antibody import BEHAVIOR_CLASSES, DECISION_ACTIONS, SEVERITIES, find_forbidden_content
from .evidence import VendorVerdict
from .outbox import EdrOutbox, OutboxEntry

logger = logging.getLogger("shield.edr.fanout")

_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_MAX_VALUE_LEN = 128
_MAX_COLLECTION = 16
_MAX_DEPTH = 2
REDACTED = "[redacted]"

_RECORD_FIELDS = ("tenant_id", "decision", "rule_id", "severity", "behavior_class", "occurred_at", "agent_ref", "host_ref")


class ConnectorError(RuntimeError):
    """A connector could not deliver or fetch. The registry isolates it."""


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _token(value: Any, where: str) -> str:
    text = str(value or "")
    if not _TOKEN.fullmatch(text):
        raise ValueError(f"{where} must be a bounded opaque token")
    return text


def _member(value: Any, allowed: Iterable[str], where: str) -> str:
    text = str(value or "")
    if text not in set(allowed):
        raise ValueError(f"{where} must be one of {sorted(allowed)}")
    return text


def _timestamp(value: Any, where: str) -> str:
    text = str(value or "")
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError(f"{where} must carry a timezone")
    return text


# -- redaction ---------------------------------------------------------------------


def _redact_value(
    value: Any,
    *,
    allowed: set[str],
    depth: int,
    max_value_length: int,
    max_items: int,
) -> Any:
    if isinstance(value, str):
        cleaned = "".join(ch if ch.isprintable() else " " for ch in value).strip()
        if len(cleaned) > max_value_length:
            return cleaned[:max_value_length] + "..."
        return cleaned
    if isinstance(value, bool) or value is None:
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            return REDACTED
        return value
    if depth <= 0:
        return REDACTED
    if isinstance(value, Mapping):
        return _redact_mapping(
            value,
            allowed=allowed,
            depth=depth - 1,
            max_value_length=max_value_length,
            max_items=max_items,
        )
    if isinstance(value, (list, tuple)):
        return [
            _redact_value(
                item,
                allowed=allowed,
                depth=depth - 1,
                max_value_length=max_value_length,
                max_items=max_items,
            )
            for item in list(value)[:max_items]
        ]
    return REDACTED


def _redact_mapping(
    raw: Mapping[str, Any],
    *,
    allowed: set[str],
    depth: int,
    max_value_length: int,
    max_items: int,
) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in list(raw.items())[:max_items]:
        name = str(key)
        if name not in allowed:
            continue
        out[name] = _redact_value(
            value,
            allowed=allowed,
            depth=depth,
            max_value_length=max_value_length,
            max_items=max_items,
        )
    return out


def redact_payload(
    raw: Mapping[str, Any],
    *,
    allowed: Iterable[str],
    max_value_length: int = _MAX_VALUE_LEN,
    max_items: int = _MAX_COLLECTION,
    max_depth: int = _MAX_DEPTH,
) -> dict[str, Any]:
    """Return only allowlisted keys with bounded, printable scalar values.

    Unknown keys are dropped at every level, strings are truncated, collections
    are capped, and anything deeper than ``max_depth`` or of an unsupported type
    becomes ``"[redacted]"``. Use this before handing vendor-shaped data to a
    connector or the outbox.
    """
    if not isinstance(raw, Mapping):
        raise ValueError("raw payload must be a mapping")
    return _redact_mapping(
        raw,
        allowed=set(allowed),
        depth=max_depth,
        max_value_length=max(1, int(max_value_length)),
        max_items=max(1, int(max_items)),
    )


# -- records -----------------------------------------------------------------------


@dataclass(frozen=True)
class EnforcementRecord:
    """A bounded, class-only enforcement/decision record sent to connectors.

    This is the only payload shape the fan-out accepts. It carries no raw
    telemetry, no free text, no hostname, no username and no credential.
    """

    tenant_id: str
    decision: str
    rule_id: str
    severity: str
    behavior_class: str
    occurred_at: str
    agent_ref: str = ""
    host_ref: str = ""

    def __post_init__(self) -> None:
        _token(self.tenant_id, "tenant_id")
        _member(self.decision, DECISION_ACTIONS, "decision")
        _token(self.rule_id, "rule_id")
        _member(self.severity, SEVERITIES, "severity")
        _member(self.behavior_class, BEHAVIOR_CLASSES, "behavior_class")
        _timestamp(self.occurred_at, "occurred_at")
        if self.agent_ref:
            _token(self.agent_ref, "agent_ref")
        if self.host_ref:
            _token(self.host_ref, "host_ref")
        violations = find_forbidden_content(self.to_payload())
        if violations:
            raise ValueError(f"enforcement record carries raw content: {'; '.join(violations[:5])}")

    def to_payload(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "decision": self.decision,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "behavior_class": self.behavior_class,
            "occurred_at": self.occurred_at,
            "agent_ref": self.agent_ref,
            "host_ref": self.host_ref,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "EnforcementRecord":
        if not isinstance(raw, Mapping):
            raise ValueError("enforcement record must be an object")
        extra = sorted(set(raw) - set(_RECORD_FIELDS))
        if extra:
            raise ValueError(f"unknown enforcement record field(s): {', '.join(extra)}")
        return cls(
            tenant_id=str(raw.get("tenant_id") or ""),
            decision=str(raw.get("decision") or ""),
            rule_id=str(raw.get("rule_id") or ""),
            severity=str(raw.get("severity") or ""),
            behavior_class=str(raw.get("behavior_class") or ""),
            occurred_at=str(raw.get("occurred_at") or ""),
            agent_ref=str(raw.get("agent_ref") or ""),
            host_ref=str(raw.get("host_ref") or ""),
        )


# -- connector contract ------------------------------------------------------------


class Connector(Protocol):
    """Structural contract for an EDR connector.

    ``tenant_id`` scopes every delivery: the registry refuses to hand a
    connector a record from another tenant. Implementations own their
    credentials and must never log them or echo them in an exception message.
    """

    name: str
    tenant_id: str

    def send(self, record: EnforcementRecord) -> None: ...

    def fetch_verdicts(self, *, limit: int = 100) -> list[VendorVerdict]: ...


@dataclass(frozen=True)
class FanoutResult:
    sent: tuple[str, ...] = ()
    spooled: tuple[str, ...] = ()
    failed: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()

    @property
    def undelivered(self) -> tuple[str, ...]:
        return tuple(name for name in self.failed if name not in self.spooled)


class ConnectorRegistry:
    """Fans enforcement records out to tenant-scoped connectors."""

    def __init__(self, *, outbox: EdrOutbox | None = None, clock: Callable[[], datetime] | None = None) -> None:
        self._connectors: dict[str, tuple[Connector, bool]] = {}
        self._outbox = outbox
        self._clock = clock or _utcnow

    def register(self, connector: Connector, *, enabled: bool = True) -> None:
        name = _token(getattr(connector, "name", ""), "connector.name")
        _token(getattr(connector, "tenant_id", ""), "connector.tenant_id")
        if name in self._connectors:
            raise ValueError(f"connector {name!r} is already registered")
        self._connectors[name] = (connector, bool(enabled))

    def unregister(self, name: str) -> bool:
        return self._connectors.pop(str(name), None) is not None

    def names(self) -> tuple[str, ...]:
        return tuple(sorted(self._connectors))

    def connectors(self, *, tenant_id: str | None = None) -> tuple[Connector, ...]:
        out: list[Connector] = []
        for name in sorted(self._connectors):
            connector, enabled = self._connectors[name]
            if enabled and (tenant_id is None or connector.tenant_id == tenant_id):
                out.append(connector)
        return tuple(out)

    def fanout(self, record: EnforcementRecord, *, names: Iterable[str] | None = None) -> FanoutResult:
        """Deliver one record to every eligible connector; never raises.

        Order is the sorted connector name, independent of registration order.
        A failing connector is spooled when an outbox is configured; a spooling
        failure is reported in ``failed`` but still never escapes.
        """
        if not isinstance(record, EnforcementRecord):
            raise TypeError("record must be an EnforcementRecord")
        selected = None if names is None else {str(name) for name in names}
        sent: list[str] = []
        spooled: list[str] = []
        failed: list[str] = []
        skipped: list[str] = []
        for name in sorted(self._connectors):
            connector, enabled = self._connectors[name]
            if not enabled or connector.tenant_id != record.tenant_id or (selected is not None and name not in selected):
                skipped.append(name)
                continue
            try:
                connector.send(record)
            except Exception as exc:  # noqa: BLE001 - vendor failure must not block enforcement
                failed.append(name)
                logger.warning("edr connector %s failed (%s)", name, type(exc).__name__)
                if self._outbox is None:
                    continue
                try:
                    self._outbox.append(connector=name, tenant_id=record.tenant_id, payload=record.to_payload())
                    spooled.append(name)
                except Exception as outbox_exc:  # noqa: BLE001 - disk failure must not block enforcement
                    logger.warning("edr outbox append failed for %s (%s)", name, type(outbox_exc).__name__)
            else:
                sent.append(name)
        return FanoutResult(tuple(sent), tuple(spooled), tuple(failed), tuple(skipped))

    def collect_verdicts(self, *, tenant_id: str, limit: int = 100) -> tuple[VendorVerdict, ...]:
        """Fetch verdicts from every connector of one tenant, isolating failures."""
        _token(tenant_id, "tenant_id")
        verdicts: list[VendorVerdict] = []
        for connector in self.connectors(tenant_id=tenant_id):
            try:
                fetched = connector.fetch_verdicts(limit=limit)
            except Exception as exc:  # noqa: BLE001 - one vendor must not hide the others
                logger.warning("edr connector %s fetch failed (%s)", connector.name, type(exc).__name__)
                continue
            for verdict in fetched or ():
                if isinstance(verdict, VendorVerdict) and verdict.tenant_id == tenant_id:
                    verdicts.append(verdict)
        return tuple(verdicts)

    def flush_outbox(
        self,
        *,
        now: datetime | None = None,
        base_backoff_seconds: float = 30.0,
        max_backoff_seconds: float = 3600.0,
        max_attempts: int | None = None,
    ) -> dict[str, int]:
        """Retry spooled deliveries, enforcing connector and tenant identity."""
        if self._outbox is None:
            return {"sent": 0, "failed": 0, "deferred": 0, "dropped": 0, "remaining": 0}

        def deliver(entry: OutboxEntry) -> None:
            connector, enabled = self._connectors.get(entry.connector, (None, False))
            if connector is None or not enabled:
                raise ConnectorError("connector is not registered or not enabled")
            if connector.tenant_id != entry.tenant_id:
                raise ConnectorError("outbox entry tenant does not match the connector")
            connector.send(EnforcementRecord.from_dict(entry.payload))

        return self._outbox.flush(
            deliver,
            now=now,
            base_backoff_seconds=base_backoff_seconds,
            max_backoff_seconds=max_backoff_seconds,
            max_attempts=max_attempts,
        )


__all__ = [
    "Connector",
    "ConnectorError",
    "ConnectorRegistry",
    "EnforcementRecord",
    "FanoutResult",
    "REDACTED",
    "redact_payload",
]
