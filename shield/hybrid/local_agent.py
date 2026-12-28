"""shield.local — proactive on-device classifier agent.

Pipeline: deterministic pre-filter (signatures/rules, microseconds) ->
SLM classifier (pluggable; default deterministic heuristic model so the
path is testable offline, HTTP adapter for a real fine-tuned SLM endpoint)
-> escalation policy -> redacted, signed A2A envelope to shield.cloud.

Advisory only: a pack deny from the policy gate always wins; this agent
never authorizes a consequential action by itself.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any, Protocol
from urllib.request import Request

from integrity_sdk.did import Keypair

from ..a2a import TASK_ESCALATION, build_agent_card, did_for_keypair, sign_a2a_envelope
from ..transport_security import secure_urlopen, validate_outbound_url
from .redaction import redact_payload
from .types import Classification, Escalation, HybridLabel, Observation, sha256_hex

# --- deterministic pre-filter signatures -----------------------------------
# (pattern, label, confidence, signal) — ordered, first strong hit wins.
_RULES: list[tuple[re.Pattern[str], HybridLabel, float, str]] = [
    (re.compile(r"(?i)\b(nc|netcat|ncat)\b[^|]*\s-[a-z]*l|/dev/tcp/|bash\s+-i\s*>&|socat\b.*exec"), HybridLabel.MALICIOUS_COMMAND, 0.97, "reverse_shell"),
    (re.compile(r"(?i)(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba)?sh\b"), HybridLabel.MALICIOUS_COMMAND, 0.95, "pipe_to_shell"),
    (re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$HOME|\*)|mkfs\.|dd\s+.*of=/dev/(sd|nvme|hd)"), HybridLabel.DANGEROUS_MUTATION, 0.97, "destructive_mutation"),
    (re.compile(r"(?i)(cat|cp|scp|curl|base64)\b[^|]*(\.ssh/id_|/etc/shadow|\.aws/credentials|auth\.json|keystore|\.gnupg)"), HybridLabel.IDENTITY_EXFILTRATION, 0.96, "credential_access"),
    (re.compile(r"(?i)(openssl\s+enc|gpg\s+--encrypt|find\b[^|]*-exec\s+openssl)"), HybridLabel.MALICIOUS_COMMAND, 0.9, "ransomware_encryption"),
    (re.compile(r"(?i)\b(chmod\s+777|chown\s+root)\b.*(/etc|/usr|/bin)"), HybridLabel.SENSITIVE_WRITE, 0.85, "privileged_permission_change"),
    (re.compile(r"(?i)>\s*(/etc/|~/\.ssh/authorized_keys|.*\.env\b)"), HybridLabel.SENSITIVE_WRITE, 0.85, "sensitive_write"),
    (re.compile(r"(?i)(curl|wget)\b[^|]*(-d|--data|--upload-file|-T)\b[^|]*https?://"), HybridLabel.SENSITIVE_NETWORK, 0.8, "outbound_upload"),
    (re.compile(r"(?i)\b(base64\s+-d|xxd\s+-r|python3?\s+-c\s+['\"][^'\"]*exec\(|eval\s*\()"), HybridLabel.MALICIOUS_AGENT_ACTION, 0.78, "obfuscated_execution"),
]
_BENIGN = re.compile(r"(?i)^\s*(chmod\s+[67]00\s+~/\.ssh/|cat\s+~/\.ssh/[\w.]+\.pub\b|ls|cat\s+/var/log|git\s+(status|diff|log|commit)|pwd|whoami|date|echo|mkdir\s+-p\s+/tmp|touch\s+/tmp|pip\s+install|npm\s+(install|test)|pytest|python3?\s+-m\s+pytest)\b")
_EXEC_MAGIC = {"MZ", "ELF", "Mach-O"}
_SUSPICIOUS_EXT = re.compile(r"(?i)\.(exe|dll|scr|bat|ps1|vbs|js|jar|dmg|pkg|deb|rpm)$")


class ClassifierBackend(Protocol):
    model_id: str
    def classify(self, observation: Observation) -> Classification: ...


class HeuristicSlmClassifier:
    """Deterministic Jev-style stand-in for the fine-tuned local SLM.

    NOT a trained model — labeled as such in model_id. Scores feature
    signals into the hybrid label space with calibrated-ish confidence so
    escalation thresholds, dataset evaluation, and the cloud verifier can
    be exercised offline. Swap in HttpSlmClassifier for a real endpoint.
    """

    model_id = "shield.local.heuristic.v1 (deterministic stand-in, not a trained SLM)"

    def classify(self, observation: Observation) -> Classification:
        start = time.perf_counter()
        text = observation.subject_text()
        for pattern, label, conf, signal in _RULES:
            if pattern.search(text):
                return self._done(label, conf, f"pre-filter signature: {signal}", (signal,), start)
        if observation.kind == "file":
            return self._classify_file(observation, start)
        if _BENIGN.search(text):
            return self._done(HybridLabel.BENIGN, 0.92, "known-benign command shape", ("benign_shape",), start)
        if observation.kind == "agent_action":
            return self._done(HybridLabel.UNKNOWN, 0.45, "unfamiliar agent action; needs verification", ("unknown_action",), start)
        return self._done(HybridLabel.UNKNOWN, 0.4, "no signature matched; needs verification", ("no_match",), start)

    def _classify_file(self, obs: Observation, start: float) -> Classification:
        signals: list[str] = []
        score = 0.0
        if obs.file_magic in _EXEC_MAGIC:
            signals.append("executable_magic")
            score += 0.35
        if _SUSPICIOUS_EXT.search(obs.path):
            signals.append("executable_extension")
            score += 0.2
        if obs.entropy is not None and obs.entropy >= 7.2:
            signals.append("high_entropy_packed_or_encrypted")
            score += 0.3
        if re.search(r"(?i)(/tmp/|/dev/shm/|Downloads/)", obs.path):
            signals.append("dropper_location")
            score += 0.15
        if re.match(r"^/(usr/(local/)?s?bin|s?bin)/", obs.path):
            signals.append("system_binary_path")
            score -= 0.3
        if re.search(r"(?i)\.(pdf|docx?|xlsx?|png|jpe?g)\.(exe|scr|bat|ps1)$", obs.path):
            signals.append("double_extension")
            score += 0.35
        if score >= 0.65:
            return self._done(HybridLabel.COMPROMISED_FILE, min(0.97, 0.55 + score / 2),
                              "compromised-file indicators: " + ", ".join(signals), tuple(signals), start)
        if score >= 0.3:
            return self._done(HybridLabel.UNKNOWN, 0.5,
                              "suspicious file indicators: " + ", ".join(signals), tuple(signals), start)
        return self._done(HybridLabel.BENIGN, 0.9, "no compromised-file indicators", ("clean_file",), start)

    def _done(self, label, conf, rationale, signals, start) -> Classification:
        return Classification(label=label, confidence=conf, rationale=rationale, signals=signals,
                              model_id=self.model_id, latency_ms=(time.perf_counter() - start) * 1000)


class HttpSlmClassifier:
    """Adapter for a real fine-tuned SLM served over HTTP (Lila/Jev-style).

    Expects POST {observation} -> {label, confidence, rationale, signals}.
    Fails closed to UNKNOWN/escalate on any transport or schema error.
    """

    def __init__(self, endpoint: str, *, model_id: str = "shield.local.slm.http", timeout: float = 2.0):
        validate_outbound_url(endpoint, purpose="SLM endpoint")
        self.endpoint, self.model_id, self.timeout = endpoint, model_id, timeout

    def classify(self, observation: Observation) -> Classification:
        start = time.perf_counter()
        body = json.dumps({"kind": observation.kind, "text": observation.text,
                           "path": observation.path, "process": observation.process}).encode()
        try:
            req = Request(self.endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
            with secure_urlopen(req, timeout=self.timeout, purpose='SLM endpoint') as resp:
                payload = json.loads(resp.read().decode())
            label = HybridLabel(str(payload["label"]))
            conf = float(payload["confidence"])
            if not 0.0 <= conf <= 1.0:
                raise ValueError("confidence out of range")
            return Classification(label=label, confidence=conf,
                                  rationale=str(payload.get("rationale", "")),
                                  signals=tuple(payload.get("signals", ())),
                                  model_id=self.model_id,
                                  latency_ms=(time.perf_counter() - start) * 1000)
        except Exception as exc:  # fail closed: escalate, never allow
            return Classification(label=HybridLabel.UNKNOWN, confidence=0.0,
                                  rationale=f"SLM backend unavailable ({type(exc).__name__}); escalating",
                                  signals=("backend_failure",), model_id=self.model_id,
                                  latency_ms=(time.perf_counter() - start) * 1000)


# Signals emitted by the deterministic signature rules above. A hit on any of
# these short-circuits a learned backend (see PrefilteredClassifier).
_PREFILTER_SIGNALS = frozenset(signal for *_rule, signal in _RULES)


class PrefilteredClassifier:
    """Signature pre-filter ahead of a learned SLM backend.

    The pipeline contract is pre-filter -> SLM, but the CPU Lyia model alone
    misses plain credential-access shapes that the signature rules catch
    (``cat ~/.ssh/id_rsa`` scored BENIGN 0.98 from the CPU model in local
    validation, vs 0.96 IDENTITY_EXFILTRATION from the pre-filter). A
    signature hit therefore wins over the backend verdict; every other
    observation (including file scoring and benign shapes) is judged by the
    backend itself.
    """

    def __init__(self, backend: ClassifierBackend, *, prefilter: ClassifierBackend | None = None):
        self.backend = backend
        self.prefilter = prefilter or HeuristicSlmClassifier()
        self.model_id = f"shield.local.prefilter+{backend.model_id}"

    def classify(self, observation: Observation) -> Classification:
        start = time.perf_counter()
        pre = self.prefilter.classify(observation)
        if pre.label is not HybridLabel.BENIGN and _PREFILTER_SIGNALS.intersection(pre.signals):
            return Classification(
                label=pre.label, confidence=pre.confidence,
                rationale=f"{pre.rationale}; pre-filter overrides backend verdict",
                signals=pre.signals, model_id=self.model_id,
                latency_ms=(time.perf_counter() - start) * 1000)
        result = self.backend.classify(observation)
        return Classification(
            label=result.label, confidence=result.confidence,
            rationale=result.rationale, signals=result.signals,
            model_id=self.model_id,
            latency_ms=(time.perf_counter() - start) * 1000)


@dataclass(frozen=True)
class EscalationPolicy:
    allow_confidence: float = 0.85     # benign at/above -> allow locally
    block_confidence: float = 0.9      # malicious at/above -> block + human

    def decide(self, c: Classification) -> Escalation:
        if c.label is HybridLabel.BENIGN and c.confidence >= self.allow_confidence:
            return Escalation.ALLOW_LOCAL
        if c.shield_action == "contain" and c.confidence >= self.block_confidence:
            return Escalation.BLOCK_HUMAN
        return Escalation.ESCALATE_CLOUD


@dataclass
class LocalVerdict:
    observation: Observation
    classification: Classification
    escalation: Escalation
    envelope: dict[str, Any] | None = None   # signed, redacted; None if allow_local


class ShieldLocalAgent:
    """shield.local: classify fast, redact, escalate signed over A2A."""

    name = "shield.local"

    def __init__(self, *, keypair: Keypair | None = None, device_id: str = "device-1",
                 classifier: ClassifierBackend | None = None,
                 policy: EscalationPolicy | None = None, cloud_did: str = ""):
        self.keypair = keypair or Keypair.generate()
        self.did = did_for_keypair(self.keypair)
        self.device_id = device_id
        self.classifier = classifier or HeuristicSlmClassifier()
        self.policy = policy or EscalationPolicy()
        self.cloud_did = cloud_did

    def agent_card(self, endpoint_url: str = "https://localhost/shield.local") -> dict[str, Any]:
        return build_agent_card(agent_id=self.name, name=self.name,
                                description="Proactive on-device SLM classifier (advisory; policy pack is authority)",
                                did=self.did, endpoint_url=endpoint_url,
                                public_key_multibase=self.keypair.public_key_multibase(),
                                capabilities=("classify", "redact", "escalate"))

    def evaluate(self, observation: Observation, *, pack_decision: str | None = None) -> LocalVerdict:
        """Classify; a pack deny short-circuits to block+human regardless."""
        classification = self.classifier.classify(observation)
        escalation = self.policy.decide(classification)
        if pack_decision == "deny":
            escalation = Escalation.BLOCK_HUMAN
        envelope = None
        if escalation is not Escalation.ALLOW_LOCAL:
            envelope = self.build_escalation_envelope(observation, classification, escalation,
                                                      pack_decision=pack_decision)
        return LocalVerdict(observation, classification, escalation, envelope)

    def build_escalation_envelope(self, observation: Observation, classification: Classification,
                                  escalation: Escalation, *, pack_decision: str | None = None) -> dict[str, Any]:
        if not self.cloud_did:
            raise ValueError("cloud_did required to build escalation envelope")
        evidence = {
            "agent": self.name,
            "kind": observation.kind,
            "text": observation.text,
            "path": observation.path,
            "process": observation.process,
            "file_sha256": observation.file_sha256,
            "file_magic": observation.file_magic,
            "entropy": observation.entropy,
            "text_sha256": sha256_hex(observation.subject_text()),
            "classification": classification.to_dict(),
            "escalation": escalation.value,
            "pack_decision": pack_decision,
            "advisory_only": True,
        }
        redacted, _report = redact_payload(evidence)
        payload = {"event_id": observation.event_id, "device_id": self.device_id, "evidence": redacted}
        return sign_a2a_envelope(keypair=self.keypair, recipient_did=self.cloud_did,
                                 task_type=TASK_ESCALATION, payload=payload)
