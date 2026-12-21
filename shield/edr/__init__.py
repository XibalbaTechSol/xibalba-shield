"""EDR response governance: vendor-neutral providers, hash-bound response gateway."""

from .evidence import EDR_EVIDENCE_SOURCE, EdrEvidence, VendorVerdict, evidence_from_verdict
from .fanout import (
    Connector,
    ConnectorError,
    ConnectorRegistry,
    EnforcementRecord,
    FanoutResult,
    redact_payload,
)
from .outbox import EdrOutbox, OutboxEntry
from .provider import (
    ActionResult,
    AuthorizationError,
    Detection,
    EndpointProvider,
    ExecutionAuthorization,
    Host,
    UnsupportedAction,
)
from .response_gateway import (
    ResponseDecision,
    ResponseIntent,
    ResponsePolicy,
    VerifiedDetection,
    evaluate_response_intent,
)

__all__ = [
    "ActionResult",
    "AuthorizationError",
    "Connector",
    "ConnectorError",
    "ConnectorRegistry",
    "Detection",
    "EDR_EVIDENCE_SOURCE",
    "EdrEvidence",
    "EdrOutbox",
    "EndpointProvider",
    "EnforcementRecord",
    "ExecutionAuthorization",
    "FanoutResult",
    "Host",
    "OutboxEntry",
    "ResponseDecision",
    "ResponseIntent",
    "ResponsePolicy",
    "UnsupportedAction",
    "VendorVerdict",
    "VerifiedDetection",
    "evaluate_response_intent",
    "evidence_from_verdict",
    "redact_payload",
]
