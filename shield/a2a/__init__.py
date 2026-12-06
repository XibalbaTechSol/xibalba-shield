"""Cryptographically signed A2A (integrity.a2a/v1) protocol layer for Xibalba Shield."""

from .agent_card import (
    DEFAULT_CRYPTO_SUITE,
    DEFAULT_SUPPORTED_SUITES,
    PQ_HYBRID_SUITE,
    build_agent_card,
    negotiate_crypto_suite,
)
from .client import (
    A2ADispatchOutcome,
    A2AEdgeClient,
    A2AOutbox,
)
from .envelope import (
    A2A_CANONICALIZATION,
    A2A_PROTOCOL,
    A2A_VERSION,
    A2AVerificationResult,
    DEFAULT_A2A_TTL_SECONDS,
    MAX_A2A_TTL_SECONDS,
    MAX_CLOCK_SKEW_SECONDS,
    did_for_keypair,
    sign_a2a_envelope,
    verify_a2a_envelope,
)
from .replay import NonceReplayStore
from .schemas import (
    SUPPORTED_TASK_TYPES,
    TASK_ADJUDICATION,
    TASK_COMMAND,
    TASK_ESCALATION,
    TASK_HITL_DECISION,
    TASK_HITL_REQUEST,
    TASK_POLICY_SYNC,
    TASK_TALK,
    validate_task_payload,
)

__all__ = [
    "A2A_CANONICALIZATION",
    "A2A_PROTOCOL",
    "A2A_VERSION",
    "A2ADispatchOutcome",
    "A2AEdgeClient",
    "A2AOutbox",
    "A2AVerificationResult",
    "DEFAULT_A2A_TTL_SECONDS",
    "DEFAULT_CRYPTO_SUITE",
    "DEFAULT_SUPPORTED_SUITES",
    "MAX_A2A_TTL_SECONDS",
    "MAX_CLOCK_SKEW_SECONDS",
    "NonceReplayStore",
    "PQ_HYBRID_SUITE",
    "SUPPORTED_TASK_TYPES",
    "TASK_ADJUDICATION",
    "TASK_COMMAND",
    "TASK_ESCALATION",
    "TASK_HITL_DECISION",
    "TASK_HITL_REQUEST",
    "TASK_POLICY_SYNC",
    "TASK_TALK",
    "build_agent_card",
    "did_for_keypair",
    "negotiate_crypto_suite",
    "sign_a2a_envelope",
    "validate_task_payload",
    "verify_a2a_envelope",
]
