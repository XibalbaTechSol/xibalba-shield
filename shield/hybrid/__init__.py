"""Shield hybrid agents: shield.local (on-device SLM classifier) +
shield.cloud (verification harness) over signed HTTPS A2A, human in loop.

Advisory only — the signed policy-pack gate remains enforcement authority.
"""
from .cpu_classifier import CpuLyiaClassifier, select_classifier
from .cloud_agent import DeterministicVerifier, HttpCloudModel, ReceiptLog, ShieldCloudAgent, post_envelope
from .human_loop import HumanLoop, PendingApproval
from .local_agent import (EscalationPolicy, HeuristicSlmClassifier, HttpSlmClassifier,
                          LocalVerdict, PrefilteredClassifier, ShieldLocalAgent)
from .redaction import RedactionReport, redact_payload, redact_text
from .types import Classification, Escalation, HybridLabel, Observation, Recommendation

__all__ = [
    "Classification", "CpuLyiaClassifier", "DeterministicVerifier", "Escalation", "EscalationPolicy",
    "HeuristicSlmClassifier", "HttpCloudModel", "HttpSlmClassifier", "HumanLoop",
    "HybridLabel", "LocalVerdict", "Observation", "PendingApproval", "PrefilteredClassifier",
    "ReceiptLog",
    "Recommendation", "RedactionReport", "ShieldCloudAgent", "ShieldLocalAgent",
    "post_envelope", "redact_payload", "redact_text", "select_classifier",
]
