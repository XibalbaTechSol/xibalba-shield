"""Differential privacy for Shield Mesh aggregate counts.

The mesh publishes aggregates -- bundle ``provenance`` counts and the operator
status/queue summaries. Those aggregates are useful, but an exact count of the
contributors behind a cluster can identify one of them. This module adds a
documented mechanism for publishing them privately, and a budget that bounds how
much any one tenant can learn from repeated publication.

Mechanism
---------
**Laplace for integer counts.** A count ``c`` has sensitivity 1: adding or
removing one contributor changes it by at most one. The mechanism publishes
``round(c + Lap(1 / epsilon))`` -- Laplace noise with scale ``1 / epsilon`` --
so each publication is ``epsilon``-differentially private (pure epsilon-DP, no
delta). Multiple publications compose by adding their epsilons, which is what
the per-tenant budget ledger tracks.

Suppression (fail closed)
-------------------------
A count is never published raw. Instead the accountant returns a
:class:`PrivateCount`, and the publication is suppressed -- ``value`` is
``None``, the documented marker -- when:

* the true count is below ``k_min`` (the k-anonymity floor,
  :data:`~shield.schemas.antibody.MIN_K_ANONYMITY` by default);
* the tenant's epsilon budget for the current window is exhausted; or
* the noised value falls below ``k_min`` (post-processing).

The first case does not spend budget; the second does not publish; the third
has already spent its epsilon (privacy is still paid even when utility is not).
A suppression marker reveals only that the count was small or the budget was
spent: a bounded, documented leak, never the raw count.

What is *not* noised
-------------------
The corroboration and promotion gate. Quorum decisions (independent reporters,
weighted evidence, clustering eligibility) always read the true counts; a noised
number can never make a rule eligible or ineligible. Only the published
aggregates pass through this module.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from ..schemas.antibody import MIN_K_ANONYMITY, PRIVACY_MECHANISMS

#: Mechanism tag for an aggregate that was not noised (no accountant configured).
MECHANISM_NONE = "none"
#: Laplace noise was applied and a value was published.
MECHANISM_LAPLACE = "laplace"
#: No value is published; the marker is ``value=None``.
MECHANISM_SUPPRESSED = "suppressed"

#: Epsilon spent by one publication.
DEFAULT_EPSILON_PER_QUERY = 0.5
#: Epsilon a tenant may spend per time window.
DEFAULT_EPSILON_BUDGET = 1.0
#: Length of a budget window, in seconds.
DEFAULT_WINDOW_SECONDS = 3600


class UniformRandom(Protocol):
    """Minimal RNG surface, so tests can inject a deterministic sequence."""

    def random(self) -> float:  # pragma: no cover - protocol
        ...


class BudgetLedger(Protocol):
    """Persistence surface the accountant requires (implemented by ``MeshStore``)."""

    def try_spend_privacy_budget(
        self, *, tenant_id: str, window_start: str, epsilon: float, budget: float
    ) -> bool:  # pragma: no cover - protocol
        ...

    def privacy_budget_spent(self, *, tenant_id: str, window_start: str) -> float:  # pragma: no cover - protocol
        ...


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class PrivateCount:
    """One published (or suppressed) aggregate.

    ``value`` is the only count-bearing field. When ``suppressed`` is true it is
    always ``None``: no code path ever puts the raw count there.
    """

    value: int | None
    suppressed: bool
    mechanism: str
    epsilon: float | None
    reason: str

    def __post_init__(self) -> None:
        if self.mechanism not in PRIVACY_MECHANISMS:
            raise ValueError(f"unknown privacy mechanism {self.mechanism!r}")
        if self.suppressed and self.value is not None:
            raise ValueError("a suppressed count must not carry a value")
        if self.epsilon is not None and float(self.epsilon) < 0.0:
            raise ValueError("epsilon must be >= 0")

    def to_dict(self) -> dict[str, Any]:
        return {
            "mechanism": self.mechanism,
            "epsilon": None if self.epsilon is None else round(float(self.epsilon), 6),
            "suppressed": bool(self.suppressed),
            "value": self.value,
            "reason": self.reason,
        }


def laplace_noise(*, epsilon: float, rng: UniformRandom, sensitivity: float = 1.0) -> float:
    """Sample Laplace(0, sensitivity/epsilon) via inverse-CDF.

    ``rng`` is any object with ``random()``; the clamp keeps ``log`` finite even
    for a degenerate RNG that returns exactly 0 or 1.
    """
    eps = float(epsilon)
    if not eps > 0.0:
        raise ValueError("epsilon must be > 0")
    scale = float(sensitivity) / eps
    uniform = min(max(float(rng.random()), 1e-12), 1.0 - 1e-12)
    centered = uniform - 0.5
    if centered == 0.0:
        return 0.0
    return -scale * math.copysign(1.0, centered) * math.log(1.0 - 2.0 * abs(centered))


def noisy_count(
    true_count: int,
    *,
    epsilon: float,
    rng: UniformRandom,
    minimum: int = 0,
) -> int:
    """Laplace-noised integer count, rounded half-up and floored at ``minimum``."""
    count = int(true_count)
    if count < 0:
        raise ValueError("true_count must be >= 0")
    noised = count + laplace_noise(epsilon=epsilon, rng=rng)
    rounded = int(math.floor(noised + 0.5))
    return max(int(minimum), rounded)


class PrivacyAccountant:
    """Per-tenant, per-window epsilon budget plus the Laplace publication rule.

    ``ledger`` persists spend (``MeshStore`` in production); ``rng`` and
    ``clock`` are injectable so tests are deterministic.
    """

    def __init__(
        self,
        ledger: BudgetLedger,
        *,
        epsilon_per_query: float = DEFAULT_EPSILON_PER_QUERY,
        epsilon_budget: float = DEFAULT_EPSILON_BUDGET,
        window_seconds: int = DEFAULT_WINDOW_SECONDS,
        k_min: int = MIN_K_ANONYMITY,
        rng: UniformRandom | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self.ledger = ledger
        self.epsilon_per_query = float(epsilon_per_query)
        self.epsilon_budget = float(epsilon_budget)
        self.window_seconds = int(window_seconds)
        self.k_min = int(k_min)
        if not self.epsilon_per_query > 0.0:
            raise ValueError("epsilon_per_query must be > 0")
        if not self.epsilon_budget > 0.0:
            raise ValueError("epsilon_budget must be > 0")
        if self.window_seconds < 1:
            raise ValueError("window_seconds must be >= 1")
        if self.k_min < 0:
            raise ValueError("k_min must be >= 0")
        self._rng = rng if rng is not None else random.SystemRandom()
        self._clock = clock or _utcnow

    # --- windows ------------------------------------------------------------------

    def window_start(self, moment: datetime | None = None) -> str:
        """ISO timestamp of the start of the budget window containing ``moment``."""
        current = (moment or self._clock()).astimezone(timezone.utc)
        epoch = int(current.timestamp())
        start = epoch - (epoch % self.window_seconds)
        return datetime.fromtimestamp(start, tz=timezone.utc).isoformat().replace("+00:00", "Z")

    def budget_spent(self, *, tenant_id: str, moment: datetime | None = None) -> float:
        return float(
            self.ledger.privacy_budget_spent(tenant_id=tenant_id, window_start=self.window_start(moment))
        )

    # --- publication --------------------------------------------------------------

    def publish_count(self, true_count: int, *, tenant_id: str, k_min: int | None = None) -> PrivateCount:
        """Publish ``true_count`` with Laplace noise, or suppress it fail-closed."""
        count = int(true_count)
        if count < 0:
            raise ValueError("true_count must be >= 0")
        if not tenant_id:
            raise ValueError("tenant_id is required")
        floor = self.k_min if k_min is None else int(k_min)
        if count < floor:
            return PrivateCount(
                value=None,
                suppressed=True,
                mechanism=MECHANISM_SUPPRESSED,
                epsilon=None,
                reason=f"true count below k-min ({floor})",
            )
        window = self.window_start()
        spent = self.ledger.try_spend_privacy_budget(
            tenant_id=tenant_id,
            window_start=window,
            epsilon=self.epsilon_per_query,
            budget=self.epsilon_budget,
        )
        if not spent:
            return PrivateCount(
                value=None,
                suppressed=True,
                mechanism=MECHANISM_SUPPRESSED,
                epsilon=None,
                reason="epsilon budget exhausted for this window",
            )
        value = noisy_count(count, epsilon=self.epsilon_per_query, rng=self._rng)
        if value < floor:
            return PrivateCount(
                value=None,
                suppressed=True,
                mechanism=MECHANISM_SUPPRESSED,
                epsilon=self.epsilon_per_query,
                reason=f"noised count below k-min ({floor})",
            )
        return PrivateCount(
            value=value,
            suppressed=False,
            mechanism=MECHANISM_LAPLACE,
            epsilon=self.epsilon_per_query,
            reason="laplace(1/epsilon) applied to the true count",
        )

    def metadata(self, *, tenant_id: str, moment: datetime | None = None) -> dict[str, Any]:
        """Documented mechanism/budget description for published status metadata."""
        window = self.window_start(moment)
        return {
            "mechanism": MECHANISM_LAPLACE,
            "sensitivity": 1,
            "epsilon_per_query": self.epsilon_per_query,
            "epsilon_budget": self.epsilon_budget,
            "epsilon_spent": float(
                self.ledger.privacy_budget_spent(tenant_id=tenant_id, window_start=window)
            ),
            "window_start": window,
            "window_seconds": self.window_seconds,
            "k_min": self.k_min,
            "suppression_marker": "value=null",
        }


__all__ = [
    "BudgetLedger",
    "DEFAULT_EPSILON_BUDGET",
    "DEFAULT_EPSILON_PER_QUERY",
    "DEFAULT_WINDOW_SECONDS",
    "MECHANISM_LAPLACE",
    "MECHANISM_NONE",
    "MECHANISM_SUPPRESSED",
    "PrivacyAccountant",
    "PrivateCount",
    "UniformRandom",
    "laplace_noise",
    "noisy_count",
]
