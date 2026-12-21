"""In-memory connector for tests and local development.

Deliberately explicit: it is a fake, it talks to no vendor, and its failures
are opt-in (``fail_times``) so isolation and retry behavior can be tested
without a network or an SDK.
"""

from __future__ import annotations

from .evidence import VendorVerdict
from .fanout import ConnectorError, EnforcementRecord


class FakeConnector:
    """Records deliveries, optionally fails the first N sends, serves fixed verdicts."""

    def __init__(
        self,
        *,
        name: str = "fake",
        tenant_id: str = "tenant-1",
        fail_times: int = 0,
        verdicts: tuple[VendorVerdict, ...] = (),
    ) -> None:
        self.name = name
        self.tenant_id = tenant_id
        self.sent: list[EnforcementRecord] = []
        self.send_calls = 0
        self.fetch_calls = 0
        self._fail_times = max(0, int(fail_times))
        self._verdicts = tuple(verdicts)

    def send(self, record: EnforcementRecord) -> None:
        self.send_calls += 1
        if self.send_calls <= self._fail_times:
            raise ConnectorError("simulated connector failure")
        self.sent.append(record)

    def fetch_verdicts(self, *, limit: int = 100) -> list[VendorVerdict]:
        self.fetch_calls += 1
        return list(self._verdicts[: max(0, int(limit))])


__all__ = ["FakeConnector"]
