"""Configuration for the Shield cloud adjudication agent.

Every knob is an environment variable with a `SHIELD_CLOUD_AGENT_` prefix. Two rules make
this module safe to import anywhere:

1. The agent is **off by default**. An unconfigured deployment must keep the existing
   fail-closed ``NullTier3Backend`` rather than silently begin spending model tokens or
   writing Behavioral Commitment Chain (BCC) commitments.
2. ``from_env()`` is *total* (never raises) and ``validate()`` is *strict*. A caller that wants
   the agent runs ``CloudAgentSettings.from_env()``, then ``validate()``, and on ``ValueError``
   records the problem and falls back. Nothing here guesses a default for a value that decides
   whether evidence leaves the device.

``enforce`` mode is deliberately rejected in this phase: the adjudicator has not passed the
eval gates, and a ``release`` verdict can resume a contained process.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

PREFIX = "SHIELD_CLOUD_AGENT_"

# Case-EXACT model id from `agy models` (live catalog, verified 2026-12-12).
DEFAULT_MODEL = "gemini-3.7-flash-medium"
DEFAULT_INTENT_TYPE = "shield.adjudication.emit"
DEFAULT_MAX_FIELD_LEN = 512
DEFAULT_MAX_TOOL_CALLS = 6
DEFAULT_DEADLINE_S = 60.0
DEFAULT_MODE = "shadow"


def _flag(raw: str, default: bool = False) -> bool:
    value = raw.strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}


def _positive_int(raw: str, default: int) -> int:
    try:
        value = int(raw.strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


def _positive_float(raw: str, default: float) -> float:
    try:
        value = float(raw.strip())
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


@dataclass(frozen=True)
class CloudAgentSettings:
    """Resolved configuration for one cloud adjudicator process."""

    enabled: bool = False
    mode: str = DEFAULT_MODE
    model: str = DEFAULT_MODEL
    max_tool_calls: int = DEFAULT_MAX_TOOL_CALLS
    deadline_s: float = DEFAULT_DEADLINE_S
    max_field_len: int = DEFAULT_MAX_FIELD_LEN
    intent_type: str = DEFAULT_INTENT_TYPE
    chain_id: int = 0
    verifying_contract: str = ""
    bcc_middleware_url: str = ""
    did_key_path: Path | None = None
    nonce_path: Path | None = None
    cortex_url: str = ""
    agent0_enabled: bool = False

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "CloudAgentSettings":
        source = os.environ if env is None else env
        key_path = source.get(PREFIX + "DID_KEY", "").strip()
        nonce_path = source.get(PREFIX + "NONCE_PATH", "").strip()
        return cls(
            enabled=_flag(source.get(PREFIX + "ENABLED", "")),
            mode=(source.get(PREFIX + "MODE", "").strip() or DEFAULT_MODE).lower(),
            model=source.get(PREFIX + "MODEL", "").strip() or DEFAULT_MODEL,
            max_tool_calls=_positive_int(source.get(PREFIX + "MAX_TOOL_CALLS", ""), DEFAULT_MAX_TOOL_CALLS),
            deadline_s=_positive_float(source.get(PREFIX + "DEADLINE_S", ""), DEFAULT_DEADLINE_S),
            max_field_len=_positive_int(source.get(PREFIX + "MAX_FIELD_LEN", ""), DEFAULT_MAX_FIELD_LEN),
            intent_type=source.get(PREFIX + "INTENT_TYPE", "").strip() or DEFAULT_INTENT_TYPE,
            chain_id=_positive_int(source.get(PREFIX + "CHAIN_ID", ""), 0),
            verifying_contract=source.get(PREFIX + "VERIFYING_CONTRACT", "").strip(),
            bcc_middleware_url=source.get(PREFIX + "BCC_URL", "").strip(),
            did_key_path=Path(key_path) if key_path else None,
            nonce_path=Path(nonce_path) if nonce_path else None,
            cortex_url=source.get(PREFIX + "CORTEX_URL", "").strip(),
            agent0_enabled=_flag(source.get(PREFIX + "AGENT0_ENABLED", "")),
        )

    def validate(self) -> None:
        """Raise ``ValueError`` describing every problem; never partially accept a config."""

        problems: list[str] = []

        if self.mode not in {"shadow", "enforce"}:
            problems.append(f"mode must be 'shadow' or 'enforce', got {self.mode!r}")
        if self.mode == "enforce":
            problems.append("enforce mode is refused in this phase: run shadow until the eval gates pass")

        if not self.enabled:
            if problems:
                raise ValueError("; ".join(problems))
            return

        if not self.verifying_contract.startswith("0x") or len(self.verifying_contract) != 42:
            problems.append("verifying_contract must be a 0x-prefixed 20-byte address")
        if self.chain_id <= 0:
            problems.append("chain_id must be a positive integer")
        if not self.bcc_middleware_url:
            problems.append("bcc_middleware_url is required: an adjudication with no gate is not evidence")
        if self.did_key_path is None:
            problems.append("did_key_path is required: the agent must sign as its own DID")
        if self.nonce_path is None:
            problems.append("nonce_path is required: BCC nonces must be monotonic across restarts")
        if self.max_field_len <= 0:
            problems.append("max_field_len must be positive")
        if self.max_tool_calls <= 0:
            problems.append("max_tool_calls must be positive")

        if problems:
            raise ValueError("; ".join(problems))
