"""Unified Multi-Engine Threat Scanner for Xibalba Shield.

Provides extensible, multi-scanner coordination across:
1. YARA (in-process compiled rules for agent prompt injection, reverse shells, secret harvest)
2. ClamAV (daemon via clamd UNIX socket or clamscan CLI)
3. Shield Heuristics (agent permissions, raw API keys, public socket bindings)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
import time
from typing import Any, Protocol


class ScanSeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ScanCategory(str, Enum):
    MALWARE = "malware"
    REVERSE_SHELL = "reverse_shell"
    PROMPT_INJECTION = "prompt_injection"
    CREDENTIAL_EXPOSURE = "credential_vaults"
    MCP_PERMISSIONS = "mcp_configurations"
    NETWORK_LISTENERS = "network_listeners"
    MODEL_INTEGRITY = "model_integrity"
    SHADOW_AGENT = "shadow_agent"


@dataclass
class ThreatFinding:
    id: str
    severity: ScanSeverity
    category: ScanCategory
    title: str
    description: str
    engine: str
    path: str | None = None
    rule_name: str | None = None
    remediation: str = ""
    auto_fixable: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["category"] = self.category.value
        return d


@dataclass
class ScanReport:
    status: str
    scan_type: str
    scan_duration_ms: int
    overall_posture: str
    threats_detected: int
    items_scanned: int
    engines_active: list[str]
    findings: list[ThreatFinding]
    categories: dict[str, dict[str, Any]]
    last_scan_time: float = field(default_factory=time.time)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "scan_type": self.scan_type,
            "last_scan_time": self.last_scan_time,
            "scan_duration_ms": self.scan_duration_ms,
            "overall_posture": self.overall_posture,
            "threats_detected": self.threats_detected,
            "items_scanned": self.items_scanned,
            "engines_active": self.engines_active,
            "engine": " + ".join(self.engines_active) if self.engines_active else "Shield Classical Agent Inspector",
            "findings": [f.to_dict() for f in self.findings],
            "categories": self.categories,
        }


class ScannerEngine(Protocol):
    name: str

    def is_available(self) -> bool:
        ...

    def scan_path(self, path: Path, *, deep: bool = False) -> tuple[list[ThreatFinding], int]:
        ...
