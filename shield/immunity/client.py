"""Best-effort Shield Mesh HTTP client and bounded contribution outbox.

Failure posture (stated explicitly, matching this repo's convention):

- ``fetch_latest`` raises :class:`MeshClientError` on transport or non-404 HTTP
  errors. Callers keep the cached bundle; nothing is silently downgraded.
- ``contribute`` raises the same error class.
- ``contribute_or_spool`` never raises for transport failures: it appends the
  antibody to a bounded, durable JSONL outbox instead. When the outbox is full the
  oldest entry is dropped and counted -- never silently.
- Mesh availability never affects local enforcement.
"""

from __future__ import annotations

import json
import logging
import os
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterable

from ..schemas.antibody import Antibody, ImmunityBundle

logger = logging.getLogger("shield.immunity.client")

Opener = Callable[[urllib.request.Request, float], Any]


class MeshClientError(RuntimeError):
    """A mesh request failed. Callers decide whether to keep cache/spool."""


@dataclass(frozen=True)
class MeshClientConfig:
    backend_url: str
    tenant_id: str
    device_id: str
    device_token: str = ""
    timeout_seconds: float = 10.0

    def __post_init__(self) -> None:
        if not str(self.backend_url).startswith(("http://", "https://")):
            raise ValueError("backend_url must be http(s)")
        if not self.tenant_id or not self.device_id:
            raise ValueError("tenant_id and device_id are required")
        if float(self.timeout_seconds) <= 0:
            raise ValueError("timeout_seconds must be positive")

    def base(self) -> str:
        return self.backend_url.rstrip("/")


def _default_opener(request: urllib.request.Request, timeout: float) -> Any:
    return urllib.request.urlopen(request, timeout=timeout)  # noqa: S310 - operator-supplied URL


class MeshClient:
    def __init__(self, config: MeshClientConfig, *, opener: Opener | None = None) -> None:
        self.config = config
        self._opener = opener or _default_opener

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, bytes]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if self.config.device_token:
            headers["Authorization"] = f"Bearer {self.config.device_token}"
        request = urllib.request.Request(f"{self.config.base()}{path}", data=data, method=method, headers=headers)
        try:
            response = self._opener(request, float(self.config.timeout_seconds))
        except urllib.error.HTTPError as exc:
            return int(exc.code), exc.read()
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            raise MeshClientError(f"transport error: {type(exc).__name__}") from exc
        try:
            return int(getattr(response, "status", 200)), response.read()
        finally:
            close = getattr(response, "close", None)
            if callable(close):
                close()

    def fetch_latest(self) -> ImmunityBundle | None:
        """Return the tenant's latest bundle, or None when the server has none (404)."""
        path = (
            f"/api/shield/mesh/bundles/latest?tenant_id={self.config.tenant_id}"
            f"&device_id={self.config.device_id}"
        )
        status, raw = self._request("GET", path)
        if status == 404:
            return None
        if status != 200:
            raise MeshClientError(f"bundle fetch failed with HTTP {status}")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise MeshClientError("malformed bundle response") from exc
        document = payload.get("bundle") if isinstance(payload, dict) else None
        if not isinstance(document, dict):
            raise MeshClientError("bundle response is missing the bundle document")
        try:
            return ImmunityBundle.from_dict(document)
        except (TypeError, ValueError) as exc:
            raise MeshClientError(f"malformed bundle ({type(exc).__name__})") from exc

    def contribute(self, antibody: Antibody) -> dict[str, Any]:
        status, raw = self._request(
            "POST",
            "/api/shield/mesh/antibodies",
            {
                "tenant_id": self.config.tenant_id,
                "device_id": self.config.device_id,
                "antibody": antibody.to_dict(),
            },
        )
        if status not in (200, 201):
            raise MeshClientError(f"contribution failed with HTTP {status}")
        try:
            return json.loads(raw.decode("utf-8") or "{}")
        except (UnicodeDecodeError, json.JSONDecodeError):
            return {}

    def contribute_or_spool(self, antibody: Antibody, outbox: "MeshOutbox") -> str:
        try:
            self.contribute(antibody)
        except MeshClientError as exc:
            logger.warning("mesh contribution failed (%s); spooling", exc)
            outbox.append(antibody)
            return "spooled"
        return "sent"


class MeshOutbox:
    """Bounded, durable JSONL outbox for antibodies that could not be delivered."""

    def __init__(self, path: Path | str, *, max_entries: int = 1000) -> None:
        self.path = Path(path)
        self.max_entries = max(1, int(max_entries))
        self.dropped_total = 0

    def _read(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        entries: list[dict[str, Any]] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError:
                logger.warning("discarding one malformed outbox line")
        return entries

    def _write(self, entries: Iterable[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=f".{self.path.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                for entry in entries:
                    handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, self.path)
        finally:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)

    def append(self, antibody: Antibody) -> None:
        entries = self._read()
        if len(entries) >= self.max_entries:
            overflow = len(entries) - self.max_entries + 1
            entries = entries[overflow:]
            self.dropped_total += overflow
            logger.warning("mesh outbox full; dropped %d oldest entries", overflow)
        entries.append(antibody.to_dict())
        self._write(entries)

    def pending_count(self) -> int:
        return len(self._read())

    def flush(self, send: Callable[[Antibody], Any]) -> dict[str, int]:
        entries = self._read()
        remaining: list[dict[str, Any]] = []
        sent = failed = 0
        for entry in entries:
            try:
                send(Antibody.from_dict(entry))
                sent += 1
            except (MeshClientError, KeyError, TypeError, ValueError):
                remaining.append(entry)
                failed += 1
        self._write(remaining)
        return {"sent": sent, "failed": failed, "remaining": len(remaining)}


__all__ = ["MeshClient", "MeshClientConfig", "MeshClientError", "MeshOutbox"]
