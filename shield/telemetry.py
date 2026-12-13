"""Honest-telemetry helpers: demo data is opt-in and always labeled.

Production is the default. Simulated/demo payloads may only be produced when
``SHIELD_DEMO_MODE`` is explicitly truthy, and ``SHIELD_REAL_TELEMETRY_ONLY``
(the pre-existing backend flag) always overrides demo mode. Every demo or
simulated payload must carry ``source: "demo"``/``"simulated"`` (and, where
the shape allows, ``synthetic: True``) so no consumer can mistake it for
observed telemetry. Unavailable evidence is reported as empty/``None`` with
``source: "unavailable"`` — never filled in with plausible-looking values.
"""

from __future__ import annotations

import os
from typing import Any, Mapping

_TRUTHY = frozenset({"1", "true", "yes", "on"})


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in _TRUTHY


def demo_mode_enabled(env: Mapping[str, str] | None = None) -> bool:
    """True only on explicit opt-in; real-telemetry mode always wins."""
    source = os.environ if env is None else env
    if _truthy(source.get("SHIELD_REAL_TELEMETRY_ONLY")):
        return False
    return _truthy(source.get("SHIELD_DEMO_MODE"))


def labeled(payload: dict[str, Any], source: str, *, synthetic: bool | None = None) -> dict[str, Any]:
    """Return ``payload`` with an explicit provenance ``source`` field."""
    out = dict(payload)
    out["source"] = source
    if synthetic is not None:
        out["synthetic"] = synthetic
    elif source in {"demo", "simulated"}:
        out["synthetic"] = True
    return out


__all__ = ["demo_mode_enabled", "labeled"]
