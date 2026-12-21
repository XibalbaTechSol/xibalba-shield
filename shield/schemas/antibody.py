"""Shield Mesh antibody, descriptor and immunity-bundle schemas.

Design: ``docs/design/immunity-mesh.md``. Plan:
``docs/superpowers/plans/2026-12-20-shield-mesh-v1.md`` (Phase 0).

The privacy boundary lives in this module: a :class:`BehaviorDescriptor` describes
*classes* of behavior, never raw command lines, paths, addresses, prompts or model
output. :func:`find_forbidden_content` is the enforcement used by validation and by
tests, so a new descriptor field cannot quietly become a content leak.

Failure posture: fail-closed. Malformed or content-bearing payloads raise
:class:`AntibodySchemaError`; they are never coerced into a shareable antibody.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Iterable, Mapping

from ..canonical import canonical_bytes

ANTIBODY_SCHEMA = "shield.antibody/v1"
BUNDLE_SCHEMA = "shield.immunity_bundle/v1"
CANONICALIZATION = "xibalba.canonical-json.v2"

# Consent scopes. `global_anonymized` is reserved vocabulary: the v1 server rejects it
# (tenant-only sharing), and only `tenant_shared` can reach the mesh at all.
ConsentScope = str
CONSENT_SCOPES: tuple[str, ...] = ("local_only", "tenant_shared", "global_anonymized")
SERVER_ALLOWED_SCOPES_V1: tuple[str, ...] = ("tenant_shared",)
MIN_K_ANONYMITY = 5
#: How a published aggregate count was protected. ``none`` keeps the legacy
#: exact count (no accountant configured); ``laplace`` means the value is
#: epsilon-DP noised; ``suppressed`` means no count is published at all.
PRIVACY_MECHANISMS: tuple[str, ...] = ("none", "laplace", "suppressed")

BEHAVIOR_CLASSES: tuple[str, ...] = (
    "credential_access",
    "exfiltration",
    "ransomware",
    "reverse_shell",
    "persistence",
    "lateral_movement",
    "tool_abuse",
    "prompt_injection",
    "shadow_agent",
    "unknown_activity",
)
CAPABILITIES: tuple[str, ...] = (
    "read_sensitive",
    "write_sensitive",
    "network_egress",
    "encrypt",
    "spawn_shell",
    "modify_autostart",
    "privilege_escalation",
    "process_injection",
    "credential_theft",
    "data_staging",
)
TARGET_CLASSES: tuple[str, ...] = (
    "credential_store",
    "ssh_keyring",
    "agent_memory",
    "browser_profile",
    "system_binary",
    "config_store",
    "user_documents",
    "network_infra",
)
#: How a promoted rule's antibody cluster was assembled. ``exact`` is descriptor-hash
#: clustering (the v1 default); ``fuzzy`` is the opt-in weighted-token similarity path;
#: ``unknown`` means the producer could not say. Content-free by construction.
CLUSTER_MODES: tuple[str, ...] = ("exact", "fuzzy", "unknown")
LINEAGE_TOKENS: tuple[str, ...] = ("agent_runtime", "shell", "child", "service", "browser", "ide", "unknown")
AGENT_KINDS: tuple[str, ...] = ("mcp_tool", "llm_agent", "browser_agent", "coding_agent", "unknown")
TOOL_CLASSES: tuple[str, ...] = ("shell", "filesystem", "http", "database", "browser", "code_exec", "unknown")
MODEL_CLASSES: tuple[str, ...] = ("local", "frontier", "unknown")
TAINT_SOURCES: tuple[str, ...] = (
    "untrusted_web",
    "untrusted_document",
    "tool_output",
    "user_input",
    "agent_memory",
    "unknown",
)
TAINT_SINKS: tuple[str, ...] = ("tool_exec", "shell", "network_egress", "file_write", "model_context", "unknown")
FLOW_DIRECTIONS: tuple[str, ...] = ("inbound", "outbound", "internal")
DEST_CLASSES: tuple[str, ...] = ("known_service", "unknown_infra", "internal_service", "cloud_provider", "local_resource", "unknown")
PORT_CLASSES: tuple[str, ...] = ("standard", "nonstandard", "unknown")

LABELS: tuple[str, ...] = ("malicious", "suspicious", "benign")
# `edr` is a vendor EDR connector verdict (shield/edr/evidence.py). It is a
# machine observation, not an operator assertion, and it is deliberately not
# part of the mesh control plane's strong-evidence set: EDR-sourced promotion
# still requires operator approval.
EVIDENCE_SOURCES: tuple[str, ...] = ("tier1", "tier2_advisory", "tier3", "operator", "edr")
RULE_ACTIONS: tuple[str, ...] = ("observe", "escalate", "contain")
SEVERITIES: tuple[str, ...] = ("informational", "low", "medium", "high", "critical")
DECISION_ACTIONS: tuple[str, ...] = ("allow", "deny", "contain", "log_only", "escalate")
DECISION_TIERS: tuple[str, ...] = ("tier1", "tier2", "tier2_unresolved", "tier3")
SIGNATURE_ALGS: tuple[str, ...] = ("ed25519", "hybrid-ed25519-ml-dsa-65")

# Field names a descriptor/antibody/bundle must never carry, at any depth. This is a
# second line of defence behind the typed schema: from_dict() also rejects unknown keys.
FORBIDDEN_KEYS: frozenset[str] = frozenset(
    {
        "argv",
        "cmdline",
        "command",
        "command_line",
        "completion",
        "content",
        "domain",
        "dst_ip",
        "env",
        "environment",
        "exe_path",
        "file_content",
        "file_hash",
        "file_path",
        "filename",
        "hash",
        "ip",
        "md5",
        "model_output",
        "path",
        "process_name",
        "prompt",
        "query_name",
        "sha256",
        "src_ip",
        "system_prompt",
        "url",
        "user",
        "username",
    }
)
# Values under these keys are opaque cryptographic material (base64 may contain "/"),
# so the content scanner skips them. Their shape is validated by the typed field.
OPAQUE_VALUE_KEYS: frozenset[str] = frozenset({"signature", "sig", "signer_public_key", "public_key"})

_MAX_VALUE_LEN = 256
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_OPAQUE_ID = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_BUNDLE_ID = re.compile(r"^bnd-[A-Za-z0-9._-]{1,64}$")
_RULE_ID = re.compile(r"^mesh-r-[A-Za-z0-9._-]{1,64}$")

# Versioned identifiers are constants validated by their typed field, so the content
# scanner accepts exactly these strings and nothing else containing a separator.
_ALLOWED_SCHEMA_VALUES = frozenset({ANTIBODY_SCHEMA, BUNDLE_SCHEMA, CANONICALIZATION})


class AntibodySchemaError(ValueError):
    """A descriptor/antibody/bundle is malformed or carries raw content."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AntibodySchemaError(message)


def _member(value: Any, allowed: Iterable[str], where: str) -> str:
    text = str(value)
    _require(text in allowed, f"{where}: {value!r} is not one of {sorted(allowed)}")
    return text


def _token(value: Any, where: str) -> str:
    text = str(value or "")
    _require(bool(text), f"{where}: value is required")
    _require(len(text) <= _MAX_VALUE_LEN, f"{where}: value exceeds {_MAX_VALUE_LEN} chars")
    _require(not _CONTROL_CHARS.search(text), f"{where}: value contains control characters")
    _require("/" not in text and "\\" not in text, f"{where}: value must not contain a path separator")
    return text


def _timestamp(value: Any, where: str) -> datetime:
    text = str(value or "")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise AntibodySchemaError(f"{where}: {value!r} is not an ISO-8601 timestamp") from exc
    _require(parsed.tzinfo is not None, f"{where}: timestamp must carry a timezone")
    return parsed


def _mapping(raw: Any, where: str) -> Mapping[str, Any]:
    _require(isinstance(raw, Mapping), f"{where}: expected a JSON object")
    return raw


def _check_keys(raw: Mapping[str, Any], allowed: Iterable[str], where: str) -> None:
    extra = sorted(set(raw) - set(allowed))
    _require(not extra, f"{where}: unknown field(s) {extra}")


def _unique_subset(values: Any, allowed: Iterable[str], where: str, *, maximum: int = 16, minimum: int = 0) -> tuple[str, ...]:
    _require(isinstance(values, (list, tuple)), f"{where}: expected a list")
    out: list[str] = []
    for value in values:
        text = _member(value, allowed, where)
        _require(text not in out, f"{where}: duplicate value {text!r}")
        out.append(text)
    _require(minimum <= len(out) <= maximum, f"{where}: expected {minimum}..{maximum} values, got {len(out)}")
    return tuple(out)


def _string_list(values: Any, where: str, *, maximum: int = 64, minimum: int = 0) -> tuple[str, ...]:
    _require(isinstance(values, (list, tuple)), f"{where}: expected a list")
    out: list[str] = []
    for value in values:
        text = _token(value, where)
        _require(text not in out, f"{where}: duplicate value {text!r}")
        out.append(text)
    _require(minimum <= len(out) <= maximum, f"{where}: expected {minimum}..{maximum} values, got {len(out)}")
    return tuple(out)


def _check_string(value: str, path: str) -> list[str]:
    if value in _ALLOWED_SCHEMA_VALUES:
        return []
    violations: list[str] = []
    if len(value) > _MAX_VALUE_LEN:
        violations.append(f"{path}: value exceeds {_MAX_VALUE_LEN} chars")
    if _CONTROL_CHARS.search(value):
        violations.append(f"{path}: value contains control characters")
    if _IPV4.search(value):
        violations.append(f"{path}: value looks like an IPv4 address")
    if "/" in value or "\\" in value:
        violations.append(f"{path}: value contains a path separator")
    if value.lower().startswith(("http://", "https://")):
        violations.append(f"{path}: value looks like a URL")
    return violations


def find_forbidden_content(payload: Any, *, path: str = "$") -> list[str]:
    """Return every raw-content violation found anywhere in ``payload``.

    Empty list means clean. Used by ``__post_init__`` on every shareable object and by
    the tests that prove an event's raw artifacts never reach a descriptor.
    """
    violations: list[str] = []
    if isinstance(payload, Mapping):
        for key, value in payload.items():
            child = f"{path}.{key}"
            lowered = str(key).lower()
            if lowered in FORBIDDEN_KEYS:
                violations.append(f"{child}: forbidden field name {key!r}")
            if lowered in OPAQUE_VALUE_KEYS:
                continue
            violations.extend(find_forbidden_content(value, path=child))
    elif isinstance(payload, (list, tuple)):
        for index, item in enumerate(payload):
            violations.extend(find_forbidden_content(item, path=f"{path}[{index}]"))
    elif isinstance(payload, str):
        violations.extend(_check_string(payload, path))
    elif isinstance(payload, bool) or payload is None or isinstance(payload, (int, float)):
        pass
    else:
        violations.append(f"{path}: unsupported value type {type(payload).__name__}")
    return violations


def _assert_content_free(payload: Any, where: str) -> None:
    violations = find_forbidden_content(payload)
    _require(not violations, f"{where}: raw content is not allowed: {'; '.join(violations[:5])}")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_consent_scope(scope: str, *, server_side: bool = False) -> str:
    """Validate a consent scope; server-side callers reject reserved scopes in v1."""
    value = _member(scope, CONSENT_SCOPES, "consent_scope")
    if server_side:
        _require(
            value in SERVER_ALLOWED_SCOPES_V1,
            f"consent_scope: {value!r} is not accepted by the v1 mesh "
            f"(allowed: {list(SERVER_ALLOWED_SCOPES_V1)})",
        )
    return value


@dataclass(frozen=True)
class FlowClass:
    direction: str = "outbound"
    dest_class: str = "unknown"
    port_class: str = "unknown"

    def __post_init__(self) -> None:
        _member(self.direction, FLOW_DIRECTIONS, "flow.direction")
        _member(self.dest_class, DEST_CLASSES, "flow.dest_class")
        _member(self.port_class, PORT_CLASSES, "flow.port_class")

    _FIELDS = ("direction", "dest_class", "port_class")

    def to_dict(self) -> dict[str, Any]:
        return {"direction": self.direction, "dest_class": self.dest_class, "port_class": self.port_class}

    @classmethod
    def from_dict(cls, raw: Any) -> "FlowClass":
        data = _mapping(raw, "flow")
        _check_keys(data, cls._FIELDS, "flow")
        return cls(
            direction=data.get("direction", "outbound"),
            dest_class=data.get("dest_class", "unknown"),
            port_class=data.get("port_class", "unknown"),
        )


@dataclass(frozen=True)
class AgentClass:
    kind: str = "unknown"
    tool_class: str = "unknown"
    model_class: str = "unknown"

    def __post_init__(self) -> None:
        _member(self.kind, AGENT_KINDS, "agent.kind")
        _member(self.tool_class, TOOL_CLASSES, "agent.tool_class")
        _member(self.model_class, MODEL_CLASSES, "agent.model_class")

    _FIELDS = ("kind", "tool_class", "model_class")

    def to_dict(self) -> dict[str, Any]:
        return {"kind": self.kind, "tool_class": self.tool_class, "model_class": self.model_class}

    @classmethod
    def from_dict(cls, raw: Any) -> "AgentClass":
        data = _mapping(raw, "agent")
        _check_keys(data, cls._FIELDS, "agent")
        return cls(
            kind=data.get("kind", "unknown"),
            tool_class=data.get("tool_class", "unknown"),
            model_class=data.get("model_class", "unknown"),
        )


@dataclass(frozen=True)
class TaintClass:
    source: str = "unknown"
    sink: str = "unknown"

    def __post_init__(self) -> None:
        _member(self.source, TAINT_SOURCES, "taint.source")
        _member(self.sink, TAINT_SINKS, "taint.sink")

    _FIELDS = ("source", "sink")

    def to_dict(self) -> dict[str, Any]:
        return {"source": self.source, "sink": self.sink}

    @classmethod
    def from_dict(cls, raw: Any) -> "TaintClass":
        data = _mapping(raw, "taint")
        _check_keys(data, cls._FIELDS, "taint")
        return cls(source=data.get("source", "unknown"), sink=data.get("sink", "unknown"))


@dataclass(frozen=True)
class SlmEvidence:
    confidence: float = 0.0

    def __post_init__(self) -> None:
        _require(0.0 <= float(self.confidence) <= 1.0, "slm.confidence must be in [0, 1]")

    _FIELDS = ("confidence",)

    def to_dict(self) -> dict[str, Any]:
        return {"confidence": round(float(self.confidence), 6)}

    @classmethod
    def from_dict(cls, raw: Any) -> "SlmEvidence":
        data = _mapping(raw, "slm")
        _check_keys(data, cls._FIELDS, "slm")
        return cls(confidence=float(data.get("confidence", 0.0)))


@dataclass(frozen=True)
class PrivacyMarker:
    salt_id: str
    k_min: int = MIN_K_ANONYMITY

    def __post_init__(self) -> None:
        _require(bool(_OPAQUE_ID.fullmatch(str(self.salt_id or ""))), "privacy.salt_id must be an opaque id")
        _require(int(self.k_min) >= 1, "privacy.k_min must be >= 1")

    _FIELDS = ("salt_id", "k_min")

    def to_dict(self) -> dict[str, Any]:
        return {"salt_id": self.salt_id, "k_min": int(self.k_min)}

    @classmethod
    def from_dict(cls, raw: Any) -> "PrivacyMarker":
        data = _mapping(raw, "privacy")
        _check_keys(data, cls._FIELDS, "privacy")
        return cls(salt_id=str(data.get("salt_id") or ""), k_min=int(data.get("k_min", MIN_K_ANONYMITY)))


@dataclass(frozen=True)
class MeshContext:
    """Content-free herd context attached to a Tier-3 escalation.

    This is an annotation, never an authority. It records only classes and
    counts already present in a verified immunity bundle (which rule matched,
    what behavior class it covers, how many reporters corroborated it and
    whether the source bundle is stale). It carries no telemetry, no device or
    agent identifiers and no free text, so it cannot smuggle attacker-controlled
    content to a cloud adjudicator.

    A Tier-3 backend may read it to explain an escalation; a Tier-3 consumer
    must never read it when deciding whether to release or confirm -- caps,
    kill switches, process identity and the shadow/enforce mode are unchanged.
    """

    bundle_id: str | None = None
    rule_id: str | None = None
    behavior_class: str | None = None
    reporter_count: int = 0
    tenant_count: int = 0
    sources: tuple[str, ...] = ()
    cluster_mode: str = "unknown"
    bundle_retracted: bool = False
    bundle_expired: bool = False

    _FIELDS = (
        "bundle_id",
        "rule_id",
        "behavior_class",
        "reporter_count",
        "tenant_count",
        "sources",
        "cluster_mode",
        "bundle_retracted",
        "bundle_expired",
    )

    def __post_init__(self) -> None:
        if self.bundle_id is not None:
            _require(bool(_BUNDLE_ID.fullmatch(str(self.bundle_id))), "mesh_context.bundle_id must match 'bnd-...'")
        if self.rule_id is not None:
            _require(bool(_RULE_ID.fullmatch(str(self.rule_id))), "mesh_context.rule_id must match 'mesh-r-...'")
        if self.behavior_class is not None:
            _member(self.behavior_class, BEHAVIOR_CLASSES, "mesh_context.behavior_class")
        for name in ("reporter_count", "tenant_count"):
            value = getattr(self, name)
            _require(
                isinstance(value, int) and not isinstance(value, bool) and value >= 0,
                f"mesh_context.{name} must be a non-negative int",
            )
        _unique_subset(self.sources, EVIDENCE_SOURCES, "mesh_context.sources", maximum=4)
        _member(self.cluster_mode, CLUSTER_MODES, "mesh_context.cluster_mode")
        for name in ("bundle_retracted", "bundle_expired"):
            _require(isinstance(getattr(self, name), bool), f"mesh_context.{name} must be a bool")
        _assert_content_free(self.to_dict(), "mesh_context")

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "rule_id": self.rule_id,
            "behavior_class": self.behavior_class,
            "reporter_count": int(self.reporter_count),
            "tenant_count": int(self.tenant_count),
            "sources": list(self.sources),
            "cluster_mode": self.cluster_mode,
            "bundle_retracted": self.bundle_retracted,
            "bundle_expired": self.bundle_expired,
        }


_DESCRIPTOR_FIELDS = (
    "schema",
    "behavior_class",
    "capabilities",
    "target_classes",
    "lineage_shape",
    "flow",
    "agent",
    "taint",
    "slm",
    "privacy",
)


@dataclass(frozen=True)
class BehaviorDescriptor:
    """Content-free description of what a process or agent tried to do."""

    behavior_class: str
    capabilities: tuple[str, ...] = ()
    target_classes: tuple[str, ...] = ()
    lineage_shape: tuple[str, ...] = ()
    flow: FlowClass = field(default_factory=FlowClass)
    agent: AgentClass = field(default_factory=AgentClass)
    taint: TaintClass = field(default_factory=TaintClass)
    slm: SlmEvidence = field(default_factory=SlmEvidence)
    privacy: PrivacyMarker = field(default_factory=lambda: PrivacyMarker(salt_id="tenant-unknown"))
    schema: str = ANTIBODY_SCHEMA

    def __post_init__(self) -> None:
        _require(self.schema == ANTIBODY_SCHEMA, f"descriptor.schema must be {ANTIBODY_SCHEMA!r}")
        _member(self.behavior_class, BEHAVIOR_CLASSES, "descriptor.behavior_class")
        _unique_subset(self.capabilities, CAPABILITIES, "descriptor.capabilities", maximum=16)
        _unique_subset(self.target_classes, TARGET_CLASSES, "descriptor.target_classes", maximum=8)
        _unique_subset(self.lineage_shape, LINEAGE_TOKENS, "descriptor.lineage_shape", maximum=8)
        _require(isinstance(self.flow, FlowClass), "descriptor.flow must be a FlowClass")
        _require(isinstance(self.agent, AgentClass), "descriptor.agent must be an AgentClass")
        _require(isinstance(self.taint, TaintClass), "descriptor.taint must be a TaintClass")
        _require(isinstance(self.slm, SlmEvidence), "descriptor.slm must be SlmEvidence")
        _require(isinstance(self.privacy, PrivacyMarker), "descriptor.privacy must be PrivacyMarker")
        _assert_content_free(self.to_dict(), "descriptor")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "behavior_class": self.behavior_class,
            "capabilities": list(self.capabilities),
            "target_classes": list(self.target_classes),
            "lineage_shape": list(self.lineage_shape),
            "flow": self.flow.to_dict(),
            "agent": self.agent.to_dict(),
            "taint": self.taint.to_dict(),
            "slm": self.slm.to_dict(),
            "privacy": self.privacy.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "BehaviorDescriptor":
        data = _mapping(raw, "descriptor")
        _check_keys(data, _DESCRIPTOR_FIELDS, "descriptor")
        return cls(
            schema=str(data.get("schema", ANTIBODY_SCHEMA)),
            behavior_class=str(data.get("behavior_class") or ""),
            capabilities=tuple(data.get("capabilities") or ()),
            target_classes=tuple(data.get("target_classes") or ()),
            lineage_shape=tuple(data.get("lineage_shape") or ()),
            flow=FlowClass.from_dict(data.get("flow", {})),
            agent=AgentClass.from_dict(data.get("agent", {})),
            taint=TaintClass.from_dict(data.get("taint", {})),
            slm=SlmEvidence.from_dict(data.get("slm", {})),
            privacy=PrivacyMarker.from_dict(data.get("privacy", {})),
        )

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def descriptor_hash(self) -> str:
        return sha256_hex(self.canonical_bytes())


@dataclass(frozen=True)
class DecisionSummary:
    action: str
    rule_id: str
    tier: str = "tier1"
    policy_hash: str = ""

    _FIELDS = ("action", "rule_id", "tier", "policy_hash")

    def __post_init__(self) -> None:
        _member(self.action, DECISION_ACTIONS, "decision.action")
        _token(self.rule_id, "decision.rule_id")
        _member(self.tier, DECISION_TIERS, "decision.tier")
        _require(
            not self.policy_hash or re.fullmatch(r"[A-Fa-f0-9]{8,128}", str(self.policy_hash)) is not None,
            "decision.policy_hash must be hex",
        )

    def to_dict(self) -> dict[str, Any]:
        return {"action": self.action, "rule_id": self.rule_id, "tier": self.tier, "policy_hash": self.policy_hash}

    @classmethod
    def from_dict(cls, raw: Any) -> "DecisionSummary":
        data = _mapping(raw, "decision")
        _check_keys(data, cls._FIELDS, "decision")
        return cls(
            action=str(data.get("action") or ""),
            rule_id=str(data.get("rule_id") or ""),
            tier=str(data.get("tier", "tier1")),
            policy_hash=str(data.get("policy_hash") or ""),
        )


_ANTIBODY_FIELDS = (
    "schema",
    "descriptor",
    "label",
    "evidence_sources",
    "decision",
    "reporter_id",
    "tenant_ref",
    "consent_scope",
    "created_at",
    "nonce",
    "signature",
)


@dataclass(frozen=True)
class Antibody:
    """A signed, content-free contribution from one device or agent."""

    descriptor: BehaviorDescriptor
    label: str
    evidence_sources: tuple[str, ...]
    decision: DecisionSummary
    reporter_id: str
    tenant_ref: str
    consent_scope: str
    created_at: str
    nonce: str
    signature: str | None = None
    schema: str = ANTIBODY_SCHEMA

    def __post_init__(self) -> None:
        _require(self.schema == ANTIBODY_SCHEMA, f"antibody.schema must be {ANTIBODY_SCHEMA!r}")
        _require(isinstance(self.descriptor, BehaviorDescriptor), "antibody.descriptor must be a BehaviorDescriptor")
        _member(self.label, LABELS, "antibody.label")
        _unique_subset(self.evidence_sources, EVIDENCE_SOURCES, "antibody.evidence_sources", maximum=4, minimum=1)
        _require(isinstance(self.decision, DecisionSummary), "antibody.decision must be a DecisionSummary")
        _token(self.reporter_id, "antibody.reporter_id")
        _token(self.tenant_ref, "antibody.tenant_ref")
        validate_consent_scope(self.consent_scope, server_side=True)
        _timestamp(self.created_at, "antibody.created_at")
        _token(self.nonce, "antibody.nonce")
        if self.consent_scope == "tenant_shared":
            _require(
                self.descriptor.privacy.k_min >= MIN_K_ANONYMITY,
                f"antibody: tenant_shared requires privacy.k_min >= {MIN_K_ANONYMITY}",
            )
        _assert_content_free(self.to_dict(), "antibody")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "descriptor": self.descriptor.to_dict(),
            "label": self.label,
            "evidence_sources": list(self.evidence_sources),
            "decision": self.decision.to_dict(),
            "reporter_id": self.reporter_id,
            "tenant_ref": self.tenant_ref,
            "consent_scope": self.consent_scope,
            "created_at": self.created_at,
            "nonce": self.nonce,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "Antibody":
        data = _mapping(raw, "antibody")
        _check_keys(data, _ANTIBODY_FIELDS, "antibody")
        return cls(
            schema=str(data.get("schema", ANTIBODY_SCHEMA)),
            descriptor=BehaviorDescriptor.from_dict(data.get("descriptor")),
            label=str(data.get("label") or ""),
            evidence_sources=tuple(data.get("evidence_sources") or ()),
            decision=DecisionSummary.from_dict(data.get("decision")),
            reporter_id=str(data.get("reporter_id") or ""),
            tenant_ref=str(data.get("tenant_ref") or ""),
            consent_scope=str(data.get("consent_scope") or ""),
            created_at=str(data.get("created_at") or ""),
            nonce=str(data.get("nonce") or ""),
            signature=(str(data["signature"]) if data.get("signature") is not None else None),
        )

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def antibody_id(self) -> str:
        return sha256_hex(self.canonical_bytes())


@dataclass(frozen=True)
class SignatureBlock:
    alg: str
    key_id: str
    sig: str

    _FIELDS = ("alg", "key_id", "sig")

    def __post_init__(self) -> None:
        _member(self.alg, SIGNATURE_ALGS, "signature.alg")
        _token(self.key_id, "signature.key_id")
        _require(bool(self.sig), "signature.sig is required")

    def to_dict(self) -> dict[str, Any]:
        return {"alg": self.alg, "key_id": self.key_id, "sig": self.sig}

    @classmethod
    def from_dict(cls, raw: Any) -> "SignatureBlock":
        data = _mapping(raw, "signature")
        _check_keys(data, cls._FIELDS, "signature")
        return cls(alg=str(data.get("alg") or ""), key_id=str(data.get("key_id") or ""), sig=str(data.get("sig") or ""))


@dataclass(frozen=True)
class BundleProvenance:
    """Who contributed to a rule, as published in a signed bundle.

    ``reporter_count`` is an externally visible aggregate, so it is noised by the
    mesh's differential-privacy accountant (``shield/immunity/privacy.py``) before
    it lands here. ``privacy_mechanism``/``privacy_epsilon`` document how the count
    was protected, and ``suppressed`` marks a count withheld entirely: the marker
    is ``reporter_count == 0`` with ``suppressed == True``, never a raw count.

    The privacy fields are omitted from :meth:`to_dict` when they are at their
    defaults, so bundles signed before DP existed keep verifying byte-for-byte.
    """

    antibody_ids: tuple[str, ...]
    reporter_count: int
    tenants: int
    sources: tuple[str, ...]
    privacy_mechanism: str = "none"
    privacy_epsilon: float | None = None
    suppressed: bool = False

    _FIELDS = (
        "antibody_ids",
        "reporter_count",
        "tenants",
        "sources",
        "privacy_mechanism",
        "privacy_epsilon",
        "suppressed",
    )

    def __post_init__(self) -> None:
        _string_list(self.antibody_ids, "provenance.antibody_ids", minimum=1, maximum=256)
        _member(self.privacy_mechanism, PRIVACY_MECHANISMS, "provenance.privacy_mechanism")
        if self.suppressed:
            _require(
                int(self.reporter_count) == 0,
                "suppressed provenance must not publish a reporter count",
            )
            _require(
                self.privacy_mechanism == "suppressed",
                "suppressed provenance must report mechanism 'suppressed'",
            )
        else:
            _require(int(self.reporter_count) >= 1, "provenance.reporter_count must be >= 1")
            _require(
                self.privacy_mechanism != "suppressed",
                "provenance.privacy_mechanism 'suppressed' requires suppressed=True",
            )
        if self.privacy_epsilon is not None:
            _require(float(self.privacy_epsilon) >= 0.0, "provenance.privacy_epsilon must be >= 0")
        if self.privacy_mechanism == "laplace":
            _require(
                self.privacy_epsilon is not None and float(self.privacy_epsilon) > 0.0,
                "laplace provenance must report a positive privacy_epsilon",
            )
        _require(int(self.tenants) >= 1, "provenance.tenants must be >= 1")
        _unique_subset(self.sources, EVIDENCE_SOURCES, "provenance.sources", maximum=4, minimum=1)

    def to_dict(self) -> dict[str, Any]:
        document = {
            "antibody_ids": list(self.antibody_ids),
            "reporter_count": int(self.reporter_count),
            "tenants": int(self.tenants),
            "sources": list(self.sources),
        }
        if self.privacy_mechanism != "none" or self.privacy_epsilon is not None or self.suppressed:
            document["privacy_mechanism"] = self.privacy_mechanism
            document["privacy_epsilon"] = (
                None if self.privacy_epsilon is None else round(float(self.privacy_epsilon), 6)
            )
            document["suppressed"] = bool(self.suppressed)
        return document

    @classmethod
    def from_dict(cls, raw: Any) -> "BundleProvenance":
        data = _mapping(raw, "provenance")
        _check_keys(data, cls._FIELDS, "provenance")
        epsilon = data.get("privacy_epsilon")
        return cls(
            antibody_ids=tuple(data.get("antibody_ids") or ()),
            reporter_count=int(data.get("reporter_count", 0)),
            tenants=int(data.get("tenants", 0)),
            sources=tuple(data.get("sources") or ()),
            privacy_mechanism=str(data.get("privacy_mechanism") or "none"),
            privacy_epsilon=None if epsilon is None else float(epsilon),
            suppressed=bool(data.get("suppressed", False)),
        )


_MATCH_FIELDS = (
    "behavior_class",
    "capabilities_all",
    "target_classes_all",
    "agent_kind",
    "tool_class",
    "taint_source",
    "taint_sink",
    "dest_class",
)


@dataclass(frozen=True)
class BundleRule:
    rule_id: str
    match: Mapping[str, Any]
    action: str
    severity: str
    confidence: float
    provenance: BundleProvenance

    _FIELDS = ("rule_id", "match", "action", "severity", "confidence", "provenance")

    def __post_init__(self) -> None:
        _require(bool(_RULE_ID.fullmatch(str(self.rule_id or ""))), "rule.rule_id must match 'mesh-r-...'")
        data = _mapping(self.match, "rule.match")
        _check_keys(data, _MATCH_FIELDS, "rule.match")
        _require(bool(data), "rule.match must not be empty")
        if "behavior_class" in data:
            _member(data["behavior_class"], BEHAVIOR_CLASSES, "rule.match.behavior_class")
        if "capabilities_all" in data:
            _unique_subset(data["capabilities_all"], CAPABILITIES, "rule.match.capabilities_all", maximum=16, minimum=1)
        if "target_classes_all" in data:
            _unique_subset(data["target_classes_all"], TARGET_CLASSES, "rule.match.target_classes_all", maximum=8, minimum=1)
        if "agent_kind" in data:
            _member(data["agent_kind"], AGENT_KINDS, "rule.match.agent_kind")
        if "tool_class" in data:
            _member(data["tool_class"], TOOL_CLASSES, "rule.match.tool_class")
        if "taint_source" in data:
            _member(data["taint_source"], TAINT_SOURCES, "rule.match.taint_source")
        if "taint_sink" in data:
            _member(data["taint_sink"], TAINT_SINKS, "rule.match.taint_sink")
        if "dest_class" in data:
            _member(data["dest_class"], DEST_CLASSES, "rule.match.dest_class")
        _member(self.action, RULE_ACTIONS, "rule.action")
        _member(self.severity, SEVERITIES, "rule.severity")
        _require(0.0 <= float(self.confidence) <= 1.0, "rule.confidence must be in [0, 1]")
        _require(isinstance(self.provenance, BundleProvenance), "rule.provenance must be BundleProvenance")

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "match": dict(self.match),
            "action": self.action,
            "severity": self.severity,
            "confidence": round(float(self.confidence), 6),
            "provenance": self.provenance.to_dict(),
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "BundleRule":
        data = _mapping(raw, "rule")
        _check_keys(data, cls._FIELDS, "rule")
        return cls(
            rule_id=str(data.get("rule_id") or ""),
            match=dict(_mapping(data.get("match"), "rule.match")),
            action=str(data.get("action") or ""),
            severity=str(data.get("severity") or ""),
            confidence=float(data.get("confidence", 0.0)),
            provenance=BundleProvenance.from_dict(data.get("provenance")),
        )


_BUNDLE_FIELDS = ("schema", "bundle_id", "version", "created_at", "expires_at", "rules", "signature")


@dataclass(frozen=True)
class ImmunityBundle:
    bundle_id: str
    version: int
    created_at: str
    expires_at: str
    rules: tuple[BundleRule, ...]
    signature: SignatureBlock | None = None
    schema: str = BUNDLE_SCHEMA

    def __post_init__(self) -> None:
        _require(self.schema == BUNDLE_SCHEMA, f"bundle.schema must be {BUNDLE_SCHEMA!r}")
        _require(bool(_BUNDLE_ID.fullmatch(str(self.bundle_id or ""))), "bundle.bundle_id must match 'bnd-...'")
        _require(int(self.version) >= 1, "bundle.version must be >= 1")
        created = _timestamp(self.created_at, "bundle.created_at")
        expires = _timestamp(self.expires_at, "bundle.expires_at")
        _require(expires > created, "bundle.expires_at must be after created_at")
        # An empty rules tuple is legal: it is the signed revocation tombstone published
        # after the last active promotion is retracted.
        _require(isinstance(self.rules, tuple), "bundle.rules must be a tuple")
        rule_ids: list[str] = []
        for rule in self.rules:
            _require(isinstance(rule, BundleRule), "bundle.rules entries must be BundleRule")
            _require(rule.rule_id not in rule_ids, f"bundle.rules: duplicate rule_id {rule.rule_id!r}")
            rule_ids.append(rule.rule_id)
        _require(self.signature is None or isinstance(self.signature, SignatureBlock), "bundle.signature must be SignatureBlock or None")
        _assert_content_free(self.to_dict(), "bundle")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "bundle_id": self.bundle_id,
            "version": int(self.version),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "rules": [rule.to_dict() for rule in self.rules],
            "signature": self.signature.to_dict() if self.signature is not None else None,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> "ImmunityBundle":
        data = _mapping(raw, "bundle")
        _check_keys(data, _BUNDLE_FIELDS, "bundle")
        signature_raw = data.get("signature")
        return cls(
            schema=str(data.get("schema", BUNDLE_SCHEMA)),
            bundle_id=str(data.get("bundle_id") or ""),
            version=int(data.get("version", 0)),
            created_at=str(data.get("created_at") or ""),
            expires_at=str(data.get("expires_at") or ""),
            rules=tuple(BundleRule.from_dict(rule) for rule in data.get("rules") or ()),
            signature=SignatureBlock.from_dict(signature_raw) if signature_raw is not None else None,
        )

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())

    def bundle_hash(self) -> str:
        return sha256_hex(self.canonical_bytes())


__all__ = [
    "AGENT_KINDS",
    "ANTIBODY_SCHEMA",
    "Antibody",
    "AntibodySchemaError",
    "AgentClass",
    "BEHAVIOR_CLASSES",
    "BUNDLE_SCHEMA",
    "BehaviorDescriptor",
    "BundleProvenance",
    "BundleRule",
    "CANONICALIZATION",
    "CAPABILITIES",
    "CLUSTER_MODES",
    "CONSENT_SCOPES",
    "ConsentScope",
    "DECISION_ACTIONS",
    "DECISION_TIERS",
    "DEST_CLASSES",
    "DecisionSummary",
    "EVIDENCE_SOURCES",
    "FLOW_DIRECTIONS",
    "FlowClass",
    "FORBIDDEN_KEYS",
    "ImmunityBundle",
    "LABELS",
    "LINEAGE_TOKENS",
    "MIN_K_ANONYMITY",
    "MeshContext",
    "MODEL_CLASSES",
    "PORT_CLASSES",
    "PRIVACY_MECHANISMS",
    "PrivacyMarker",
    "RULE_ACTIONS",
    "SERVER_ALLOWED_SCOPES_V1",
    "SEVERITIES",
    "SIGNATURE_ALGS",
    "SignatureBlock",
    "SlmEvidence",
    "TAINT_SINKS",
    "TAINT_SOURCES",
    "TARGET_CLASSES",
    "TOOL_CLASSES",
    "TaintClass",
    "find_forbidden_content",
    "sha256_hex",
    "validate_consent_scope",
]
