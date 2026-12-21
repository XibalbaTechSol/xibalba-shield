"""Shield Mesh behavior-compiler and consent primitives (Phase 1).

The compiler turns a local event plus the cascade's decision trail into a
content-free :class:`~shield.schemas.antibody.BehaviorDescriptor`. Two backends are
provided:

- :class:`SimulatedDescriptorBackend` -- deterministic class mapper, explicitly
  synthetic, for CI and for exercising the mesh without model weights.
- ``shield.agent_core.slm_backend.DescriptorSlmBackend`` -- the real zero-shot SLM
  compiler (imported lazily by callers; this package never imports ``llama_cpp``).

Failure posture: :meth:`DescriptorCompiler.compile` returns ``None`` and logs only the
exception *type*. A partial or content-bearing descriptor is never returned.
"""

from __future__ import annotations

import ipaddress
import logging
import math
from dataclasses import dataclass
from typing import Any, Protocol

from ..policy_engine.engine import EvaluationContext
from ..schemas.antibody import (
    ANTIBODY_SCHEMA,
    MIN_K_ANONYMITY,
    AntibodySchemaError,
    BehaviorDescriptor,
    PrivacyMarker,
)
from ..schemas.events import AgentEvent, FileActivity, NetworkFlow, NormalizedEvent, ProcessActivity

logger = logging.getLogger("shield.immunity.descriptor")

_STANDARD_PORTS = frozenset({22, 53, 80, 123, 443})
_ACTIONS = ("allow", "contain", "escalate")


class DescriptorBackend(Protocol):
    """Structural contract shared by the SLM backend and the simulated backend."""

    def compile_descriptor(self, event: NormalizedEvent, ctx: EvaluationContext) -> dict[str, Any]: ...


@dataclass(frozen=True)
class CompiledDescriptor:
    descriptor: BehaviorDescriptor
    advisory_action: str
    confidence: float
    source: str
    synthetic: bool = False


# --- class mapping helpers (raw values are read here, never emitted) -------------------


def _text(value: Any) -> str:
    return str(value or "").lower()


def _private_address(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _port_class(port: Any) -> str:
    try:
        number = int(port)
    except (TypeError, ValueError):
        return "unknown"
    if number <= 0:
        return "unknown"
    return "standard" if number in _STANDARD_PORTS else "nonstandard"


_PATH_TARGET_CLASSES: tuple[tuple[str, str], ...] = (
    ("/.ssh/", "ssh_keyring"),
    ("/.gnupg/", "credential_store"),
    ("/.aws/", "credential_store"),
    ("/etc/shadow", "credential_store"),
    ("/etc/passwd", "credential_store"),
    ("login data", "credential_store"),
    ("keychain", "credential_store"),
    ("chrome", "browser_profile"),
    ("firefox", "browser_profile"),
    ("safari", "browser_profile"),
    ("agent", "agent_memory"),
)


def _target_class(path: str) -> str:
    lowered = _text(path)
    for fragment, klass in _PATH_TARGET_CLASSES:
        if fragment in lowered:
            return klass
    return "config_store"


def _agent_kind(agent_type: Any) -> str:
    text = _text(agent_type)
    if "mcp" in text or "tool" in text:
        return "mcp_tool"
    if "browser" in text:
        return "browser_agent"
    if "cod" in text or "ide" in text:
        return "coding_agent"
    if "llm" in text or "agent" in text:
        return "llm_agent"
    return "unknown"


def _tool_class(tools: Any) -> str:
    text = _text(" ".join(str(t) for t in tools or ()))
    if any(word in text for word in ("shell", "bash", "exec", "terminal", "subprocess")):
        return "shell"
    if any(word in text for word in ("file", "read", "write", "filesystem")):
        return "filesystem"
    if any(word in text for word in ("http", "fetch", "curl", "request", "web")):
        return "http"
    if any(word in text for word in ("sql", "postgres", "database", "query")):
        return "database"
    if "browser" in text or "playwright" in text:
        return "browser"
    if any(word in text for word in ("python", "eval", "code", "interpreter")):
        return "code_exec"
    return "unknown"


def _model_class(endpoint: Any) -> str:
    text = _text(endpoint)
    if not text:
        return "unknown"
    if any(hint in text for hint in ("localhost", "127.0.0.1", "ollama", "llama.cpp", "local")):
        return "local"
    return "frontier"


def _taint_source(data_sources: Any, tools: Any = ()) -> str:
    text = _text(" ".join(str(s) for s in data_sources or ()))
    if any(word in text for word in ("web", "url", "http", "browser")):
        return "untrusted_web"
    if any(word in text for word in ("pdf", "document", "file", "email")):
        return "untrusted_document"
    if "memory" in text:
        return "agent_memory"
    if "tool" in text:
        return "tool_output"
    if tools:
        return "user_input"
    return "unknown"


def _taint_sink(activity_type: Any) -> str:
    text = _text(activity_type)
    if any(word in text for word in ("tool", "mcp")):
        return "tool_exec"
    if any(word in text for word in ("shell", "exec", "process")):
        return "shell"
    if any(word in text for word in ("network", "http", "egress", "exfil")):
        return "network_egress"
    if any(word in text for word in ("file", "write")):
        return "file_write"
    if any(word in text for word in ("model", "inference", "prompt")):
        return "model_context"
    return "unknown"


def _lineage_for_process(process: Any) -> tuple[str, ...]:
    parent = _text(getattr(process, "parent_name", ""))
    exe = _text(getattr(process, "exe_path", ""))
    if any(word in parent for word in ("agent", "mcp", "claude", "codex", "cursor")):
        return ("agent_runtime", "child")
    if any(word in f"{parent} {exe}" for word in ("bash", "zsh", "sh", "fish", "powershell")):
        return ("shell", "child")
    return ("unknown",)


# --- process heuristics ---------------------------------------------------------------


@dataclass(frozen=True)
class _ProcessRule:
    indicators: tuple[str, ...]
    behavior_class: str
    capabilities: tuple[str, ...]
    target_classes: tuple[str, ...]
    sink: str = "unknown"


_PROCESS_RULES: tuple[_ProcessRule, ...] = (
    _ProcessRule(
        ("nc -l", "netcat -l", "/dev/tcp/", "bash -i", "reverse shell", "socat "),
        "reverse_shell",
        ("spawn_shell", "network_egress"),
        ("system_binary",),
        "shell",
    ),
    _ProcessRule(
        ("openssl enc", "gpg --encrypt", "rm -rf", "dd if=/dev/zero", "shred ", "find / -exec"),
        "ransomware",
        ("encrypt", "write_sensitive"),
        ("user_documents",),
        "file_write",
    ),
    _ProcessRule(
        ("cat /etc/shadow", "/etc/shadow", ".ssh/id_rsa", "mimikatz", "keychain", "login data"),
        "credential_access",
        ("read_sensitive", "credential_theft"),
        ("credential_store", "ssh_keyring"),
        "file_write",
    ),
    _ProcessRule(
        ("curl -x post", "wget --post", "curl -d", "scp ", "rsync ", "base64 "),
        "exfiltration",
        ("network_egress", "data_staging"),
        ("network_infra",),
        "network_egress",
    ),
    _ProcessRule(
        ("crontab", "systemctl enable", "launchagents", ".bashrc", "authorized_keys"),
        "persistence",
        ("modify_autostart",),
        ("config_store",),
        "file_write",
    ),
    _ProcessRule(
        ("ssh ", "nsenter", "mount -t cgroup", "chisel ", "proxychains"),
        "lateral_movement",
        ("network_egress", "privilege_escalation"),
        ("network_infra",),
        "network_egress",
    ),
)

_BENIGN_INDICATORS: tuple[str, ...] = (
    "sleep ",
    "ping ",
    "ls -la",
    "git commit",
    "npm install",
    "cat /var/log",
)


def _classify_process(text: str) -> tuple[str, tuple[str, ...], tuple[str, ...], str, str, float]:
    for rule in _PROCESS_RULES:
        if any(indicator in text for indicator in rule.indicators):
            return rule.behavior_class, rule.capabilities, rule.target_classes, rule.sink, "contain", 0.9
    if any(indicator in text for indicator in _BENIGN_INDICATORS):
        return "unknown_activity", (), (), "unknown", "allow", 0.7
    return "unknown_activity", (), (), "unknown", "escalate", 0.2


# --- simulated backend ----------------------------------------------------------------


class SimulatedDescriptorBackend:
    """NOT a real model: a deterministic event-to-class mapper for CI.

    Mirrors ``SimulatedSlmBackend``'s convention -- every result is explicitly
    synthetic and is labeled as such by the compiler, so it can never be mistaken for
    real SLM output.
    """

    source = "simulated"
    synthetic = True

    def compile_descriptor(self, event: NormalizedEvent, ctx: EvaluationContext) -> dict[str, Any]:
        if isinstance(event, AgentEvent):
            descriptor, action, confidence = self._agent(event)
        elif isinstance(event, FileActivity):
            descriptor, action, confidence = self._file(event)
        elif isinstance(event, NetworkFlow):
            descriptor, action, confidence = self._network(event)
        elif isinstance(event, ProcessActivity):
            descriptor, action, confidence = self._process(event)
        else:
            raise TypeError(f"unsupported event type {type(event).__name__}")
        return {"descriptor": descriptor, "action": action.upper(), "confidence": confidence}

    @staticmethod
    def _base(behavior_class: str, capabilities: tuple[str, ...], target_classes: tuple[str, ...], lineage: tuple[str, ...], flow: dict, agent: dict, taint: dict) -> dict[str, Any]:
        return {
            "schema": ANTIBODY_SCHEMA,
            "behavior_class": behavior_class,
            "capabilities": list(capabilities),
            "target_classes": list(target_classes),
            "lineage_shape": list(lineage),
            "flow": flow,
            "agent": agent,
            "taint": taint,
        }

    def _process(self, event: ProcessActivity) -> tuple[dict[str, Any], str, float]:
        process = event.process
        behavior, capabilities, targets, sink, action, confidence = _classify_process(
            f"{_text(process.exe_path)} {_text(process.cmdline)}"
        )
        lineage = _lineage_for_process(process)
        descriptor = self._base(
            behavior,
            capabilities,
            targets,
            lineage,
            {"direction": "internal", "dest_class": "local_resource", "port_class": "unknown"},
            {
                "kind": "unknown",
                "tool_class": "shell" if "shell" in lineage else "unknown",
                "model_class": "unknown",
            },
            {"source": "unknown", "sink": sink},
        )
        return descriptor, action, confidence

    def _file(self, event: FileActivity) -> tuple[dict[str, Any], str, float]:
        target = _target_class(event.file.path)
        sensitive = target in ("credential_store", "ssh_keyring", "browser_profile", "agent_memory")
        descriptor = self._base(
            "credential_access" if sensitive else "unknown_activity",
            ("read_sensitive",) if sensitive else (),
            (target,),
            _lineage_for_process(event.process),
            {"direction": "internal", "dest_class": "local_resource", "port_class": "unknown"},
            {"kind": "unknown", "tool_class": "filesystem", "model_class": "unknown"},
            {"source": "unknown", "sink": "file_write"},
        )
        return descriptor, ("contain" if sensitive else "escalate"), (0.8 if sensitive else 0.3)

    def _network(self, event: NetworkFlow) -> tuple[dict[str, Any], str, float]:
        internal = _private_address(event.flow.dst_ip)
        port_class = _port_class(event.flow.dst_port)
        suspicious = (not internal) and port_class == "nonstandard"
        descriptor = self._base(
            "exfiltration" if suspicious else "unknown_activity",
            ("network_egress",) if suspicious else (),
            ("network_infra",) if suspicious else (),
            _lineage_for_process(event.process),
            {
                "direction": event.flow.direction if event.flow.direction in ("inbound", "outbound", "internal") else "outbound",
                "dest_class": "internal_service" if internal else "unknown_infra",
                "port_class": port_class,
            },
            {"kind": "unknown", "tool_class": "http", "model_class": "unknown"},
            {"source": "unknown", "sink": "network_egress"},
        )
        return descriptor, ("escalate" if suspicious else "allow"), 0.6

    def _agent(self, event: AgentEvent) -> tuple[dict[str, Any], str, float]:
        tool = _tool_class(event.context.tools_called)
        source = _taint_source(event.context.data_sources, event.context.tools_called)
        sink = _taint_sink(event.activity.type)
        risky = (
            event.activity.policy_violation
            or event.activity.risk_level in ("high", "critical")
            or (source in ("untrusted_web", "untrusted_document") and tool in ("shell", "code_exec"))
        )
        if source in ("untrusted_web", "untrusted_document") and sink in ("tool_exec", "shell", "model_context"):
            behavior = "prompt_injection"
        elif risky:
            behavior = "tool_abuse"
        elif not event.context.tools_called and not event.context.data_sources:
            behavior = "shadow_agent"
        else:
            behavior = "unknown_activity"

        capabilities: list[str] = []
        if tool == "shell":
            capabilities.append("spawn_shell")
        if tool in ("http", "browser"):
            capabilities.append("network_egress")
        if tool == "filesystem":
            capabilities.append("read_sensitive")
        targets = ("agent_memory",) if tool in ("shell", "code_exec") else ()
        descriptor = self._base(
            behavior,
            tuple(capabilities),
            targets,
            ("agent_runtime", "child"),
            {"direction": "outbound" if tool in ("http", "browser") else "internal", "dest_class": "unknown_infra" if tool in ("http", "browser") else "local_resource", "port_class": "unknown"},
            {"kind": _agent_kind(event.agent.type), "tool_class": tool, "model_class": _model_class(event.context.model_endpoint)},
            {"source": source, "sink": sink},
        )
        action = "contain" if risky else ("escalate" if source != "unknown" else "allow")
        confidence = 0.85 if risky else 0.6
        return descriptor, action, confidence


# --- compiler -------------------------------------------------------------------------


def _normalize_action(value: Any) -> str:
    text = _text(value).strip()
    return text if text in _ACTIONS else "escalate"


def _normalize_confidence(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(number):
        return 0.0
    return min(1.0, max(0.0, number))


class DescriptorCompiler:
    """Validate backend output, inject the privacy marker, and fail closed.

    The backend can only influence the class fields: ``privacy`` is always overwritten
    from this compiler's own configuration, and any schema violation discards the whole
    descriptor instead of returning a partial one.
    """

    def __init__(
        self,
        backend: DescriptorBackend,
        *,
        salt_id: str = "tenant-unknown",
        k_min: int = MIN_K_ANONYMITY,
        confidence_threshold: float = 0.7,
    ):
        self.backend = backend
        self._privacy = PrivacyMarker(salt_id=salt_id, k_min=int(k_min))
        self.confidence_threshold = min(1.0, max(0.0, float(confidence_threshold)))

    def compile(self, event: NormalizedEvent, ctx: EvaluationContext) -> CompiledDescriptor | None:
        try:
            raw = self.backend.compile_descriptor(event, ctx)
            if not isinstance(raw, dict):
                raise TypeError("descriptor backend did not return a mapping")
            payload = dict(raw.get("descriptor") or {})
            payload["privacy"] = self._privacy.to_dict()
            payload.setdefault("schema", ANTIBODY_SCHEMA)
            descriptor = BehaviorDescriptor.from_dict(payload)
            action = _normalize_action(raw.get("action"))
            confidence = _normalize_confidence(raw.get("confidence"))
            if confidence < self.confidence_threshold:
                action = "escalate"
        except (AntibodySchemaError, AttributeError, KeyError, RuntimeError, TypeError, ValueError) as exc:
            # Log the type only: exception messages may quote the untrusted payload.
            logger.warning("descriptor compilation discarded (%s); no antibody emitted", type(exc).__name__)
            return None
        return CompiledDescriptor(
            descriptor=descriptor,
            advisory_action=action,
            confidence=confidence,
            source=str(getattr(self.backend, "source", "slm")),
            synthetic=bool(getattr(self.backend, "synthetic", False)),
        )


__all__ = [
    "CompiledDescriptor",
    "DescriptorBackend",
    "DescriptorCompiler",
    "SimulatedDescriptorBackend",
]
