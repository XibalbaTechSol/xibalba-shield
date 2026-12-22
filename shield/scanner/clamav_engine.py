"""ClamAV Engine adapter for Shield Scanner."""

from __future__ import annotations

import logging
from pathlib import Path
import shutil
import socket
import subprocess

from .engine import ScanCategory, ScanSeverity, ThreatFinding

logger = logging.getLogger(__name__)

DEFAULT_CLAMD_SOCKETS = (
    Path("/var/run/clamav/clamd.ctl"),
    Path("/tmp/clamd.socket"),
    Path("/var/run/clamd.scan/clamd.sock"),
)


class ClamAvScannerEngine:
    name = "ClamAV (Antivirus Core)"

    def __init__(self, socket_path: Path | None = None) -> None:
        self.socket_path = socket_path or self._detect_clamd_socket()
        self.has_clamscan = shutil.which("clamscan") is not None

    def _detect_clamd_socket(self) -> Path | None:
        for p in DEFAULT_CLAMD_SOCKETS:
            if p.exists():
                return p
        return None

    def is_available(self) -> bool:
        return (self.socket_path is not None and self.socket_path.exists()) or self.has_clamscan

    def scan_path(self, path: Path, *, deep: bool = False) -> tuple[list[ThreatFinding], int]:
        if not self.is_available() or not path.exists():
            return [], 0

        findings: list[ThreatFinding] = []
        items = 0

        # Method 1: clamd UNIX socket (instant daemon response)
        if self.socket_path and self.socket_path.exists():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(3.0)
                    s.connect(str(self.socket_path))
                    s.sendall(f"SCAN {path.resolve()}\n".encode())
                    resp = s.recv(4096).decode("utf-8", errors="ignore").strip()
                    items += 1
                    if "FOUND" in resp:
                        virus_name = resp.split(":")[-1].replace("FOUND", "").strip()
                        findings.append(
                            ThreatFinding(
                                id=f"clamav-{items}",
                                severity=ScanSeverity.CRITICAL,
                                category=ScanCategory.MALWARE,
                                title=f"ClamAV Malware Detection: {virus_name}",
                                description=f"Malicious binary or signature detected by ClamAV daemon ({resp}).",
                                engine=self.name,
                                path=str(path),
                                rule_name=virus_name,
                                remediation="Quarantine infected binary and terminate host PID.",
                                auto_fixable=True,
                            )
                        )
                    return findings, items
            except Exception as exc:
                logger.debug("clamd socket query failed, falling back: %s", exc)

        # Method 2: clamscan CLI fallback
        if self.has_clamscan:
            try:
                cmd = ["clamscan", "--no-summary", "-i"]
                if not deep:
                    cmd.append("--max-filesize=5M")
                cmd.append(str(path.resolve()))
                items += 1
                proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10.0)
                if proc.returncode == 1:  # virus found
                    for line in proc.stdout.splitlines():
                        if "FOUND" in line:
                            virus_name = line.split(":")[-1].replace("FOUND", "").strip()
                            findings.append(
                                ThreatFinding(
                                    id=f"clamav-cli-{items}",
                                    severity=ScanSeverity.CRITICAL,
                                    category=ScanCategory.MALWARE,
                                    title=f"ClamAV Detection: {virus_name}",
                                    description=f"Signature detected by clamscan engine: {line.strip()}",
                                    engine=self.name,
                                    path=str(path),
                                    rule_name=virus_name,
                                    remediation="Isolate and remove malicious payload.",
                                    auto_fixable=True,
                                )
                            )
            except Exception as exc:
                logger.debug("clamscan execution failed: %s", exc)

        return findings, items
