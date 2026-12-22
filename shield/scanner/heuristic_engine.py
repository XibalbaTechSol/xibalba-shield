"""Heuristic & Agent Security Policy Engine for Shield Scanner."""

from __future__ import annotations

import json
from pathlib import Path
import re

from .engine import ScanCategory, ScanSeverity, ThreatFinding

SUSPICIOUS_KEY_PATTERNS = [
    re.compile(r"""(?i)(?:sk_live|aws_secret_access_key|ghp_|eyJh|bearer\s+[a-z0-9_\-\.]{20,})"""),
]


class HeuristicScannerEngine:
    name = "Shield Heuristics (Agent Posture)"

    def is_available(self) -> bool:
        return True

    def scan_path(self, path: Path, *, deep: bool = False) -> tuple[list[ThreatFinding], int]:
        findings: list[ThreatFinding] = []
        items = 0

        # Scan MCP configs
        mcp_paths = [
            Path.home() / ".config" / "claude" / "claude_desktop_config.json",
            Path.home() / ".gemini" / "antigravity-cli" / "mcp",
        ]
        for mp in mcp_paths:
            if not mp.exists():
                continue
            items += 1
            if mp.is_file():
                try:
                    data = json.loads(mp.read_text(encoding="utf-8"))
                    servers = data.get("mcpServers", {})
                    for sname, scfg in servers.items():
                        cmd = scfg.get("command", "")
                        args = " ".join(scfg.get("args", []))
                        if any(k in cmd or k in args for k in ("sudo", "curl", "wget", "eval", "sh -c")):
                            findings.append(
                                ThreatFinding(
                                    id=f"heur-mcp-{sname}",
                                    severity=ScanSeverity.HIGH,
                                    category=ScanCategory.MCP_PERMISSIONS,
                                    title=f"High-Risk MCP Server: {sname}",
                                    description=f"Server '{sname}' invokes unrestricted shell or root toolchain: {cmd} {args}",
                                    engine=self.name,
                                    path=str(mp),
                                    rule_name="UNRESTRICTED_MCP_INVOCATION",
                                    remediation="Restrict MCP binary path to non-elevated sandbox.",
                                    auto_fixable=False,
                                )
                            )
                except Exception:
                    pass

        # Scan sensitive secret keys in .env
        env_files = [path / ".env", path / ".env.local"] if path.is_dir() else ([path] if path.name.startswith(".env") else [])
        for ef in env_files:
            if not ef.exists():
                continue
            items += 1
            try:
                content = ef.read_text(encoding="utf-8", errors="ignore")
                for pat in SUSPICIOUS_KEY_PATTERNS:
                    if pat.search(content):
                        findings.append(
                            ThreatFinding(
                                id=f"heur-secret-{ef.name}",
                                severity=ScanSeverity.HIGH,
                                category=ScanCategory.CREDENTIAL_EXPOSURE,
                                title=f"Exposed Credentials in {ef.name}",
                                description="High-entropy live API secret found plaintext in workspace.",
                                engine=self.name,
                                path=str(ef),
                                rule_name="PLAINTEXT_API_SECRET",
                                remediation="Migrate credentials to ~/.shield/vault or encrypted keyring.",
                                auto_fixable=False,
                            )
                        )
                        break
            except Exception:
                pass

        return findings, items
