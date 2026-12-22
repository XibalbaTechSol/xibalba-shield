"""YARA Engine implementation for Shield Scanner."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from .engine import ScanCategory, ScanSeverity, ThreatFinding

logger = logging.getLogger(__name__)

try:
    import yara  # type: ignore[import-not-found]
    _YARA_AVAILABLE = True
except ImportError:
    yara = None
    _YARA_AVAILABLE = False


class YaraScannerEngine:
    name = "YARA (AI Threat Signatures)"

    def __init__(self, custom_rule_source: str | None = None) -> None:
        self._compiled_rules: Any = None
        if _YARA_AVAILABLE:
            from .rules.agent_threats import AGENT_THREAT_RULES
            rules_src = custom_rule_source or AGENT_THREAT_RULES
            try:
                self._compiled_rules = yara.compile(source=rules_src)
            except Exception as exc:
                logger.warning("Failed to compile YARA rules: %s", exc)

    def is_available(self) -> bool:
        return _YARA_AVAILABLE and self._compiled_rules is not None

    def scan_text(self, text: str, source_label: str = "buffer") -> list[ThreatFinding]:
        if not self.is_available():
            return []
        findings: list[ThreatFinding] = []
        try:
            matches = self._compiled_rules.match(data=text)
            for idx, m in enumerate(matches):
                rule_name = m.rule
                meta = m.meta or {}
                sev_str = meta.get("severity", "MEDIUM")
                cat_str = meta.get("category", "malware")
                try:
                    sev = ScanSeverity(sev_str)
                except ValueError:
                    sev = ScanSeverity.MEDIUM
                try:
                    cat = ScanCategory(cat_str)
                except ValueError:
                    cat = ScanCategory.MALWARE

                desc = meta.get("description", f"YARA rule {rule_name} matched in {source_label}.")
                findings.append(
                    ThreatFinding(
                        id=f"yara-{idx+1}-{rule_name.lower()}",
                        severity=sev,
                        category=cat,
                        title=f"YARA Match: {rule_name}",
                        description=desc,
                        engine=self.name,
                        path=source_label,
                        rule_name=rule_name,
                        remediation="Quarantine untrusted payload and inspect execution logs.",
                        auto_fixable=False,
                        metadata={"matched_strings": [s[1] for s in m.strings[:5]] if hasattr(m, "strings") else []},
                    )
                )
        except Exception as exc:
            logger.debug("YARA text scan error: %s", exc)
        return findings

    def scan_path(self, path: Path, *, deep: bool = False) -> tuple[list[ThreatFinding], int]:
        if not self.is_available() or not path.exists():
            return [], 0
        findings: list[ThreatFinding] = []
        items = 0
        files_to_scan: list[Path] = []
        if path.is_file():
            files_to_scan.append(path)
        elif path.is_dir():
            for p in path.rglob("*"):
                if p.is_file() and p.stat().st_size <= 2 * 1024 * 1024:  # max 2MB
                    files_to_scan.append(p)
                    if not deep and len(files_to_scan) >= 50:
                        break

        for f in files_to_scan:
            items += 1
            try:
                matches = self._compiled_rules.match(str(f))
                for idx, m in enumerate(matches):
                    rule_name = m.rule
                    meta = m.meta or {}
                    sev_str = meta.get("severity", "MEDIUM")
                    cat_str = meta.get("category", "malware")
                    try:
                        sev = ScanSeverity(sev_str)
                    except ValueError:
                        sev = ScanSeverity.MEDIUM
                    try:
                        cat = ScanCategory(cat_str)
                    except ValueError:
                        cat = ScanCategory.MALWARE

                    findings.append(
                        ThreatFinding(
                            id=f"yara-{items}-{idx+1}-{rule_name.lower()}",
                            severity=sev,
                            category=cat,
                            title=f"YARA Match in {f.name}: {rule_name}",
                            description=meta.get("description", f"Rule {rule_name} matched file {f}."),
                            engine=self.name,
                            path=str(f),
                            rule_name=rule_name,
                            remediation="Isolate file from agent workspace.",
                            auto_fixable=False,
                        )
                    )
            except Exception:
                continue
        return findings, items
