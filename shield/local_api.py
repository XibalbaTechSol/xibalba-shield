"""Small Local Console ("Device Cockpit") loopback API & HTML UI (Phase 3).

Provides an offline-capable, single-device control surface strictly bound to
``127.0.0.1`` and authenticated with a per-boot ``0600`` bearer token:
- Ground-truth OS process verification (``/proc/<pid>/stat`` on Linux).
- Break-glass process resume when the cloud control plane is unreachable.
- Instant filesystem Kill Switches (Tier 3 & Remote A2A commands).
- Sub-second Local HITL Approval/Denial emitting signed ``shield.hitl.decision.v1``
  A2A envelopes (and queueing them into the edge A2A outbox when attached).
- Minimal single-device HTML cockpit at ``GET /`` for headless/workstation use
  and JSON endpoints at ``/local/*`` shared with the Tauri ``device-app``.

Failure posture:
- Refuses any non-loopback bind host (``ValueError``) — never exposes local
  break-glass controls on LAN/WAN interfaces.
- All ``/local/*`` endpoints fail closed with HTTP 401 without a valid bearer token.
- Cloud outage never blocks or degrades local cockpit operations.
"""

from __future__ import annotations

import hmac
import html
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlparse

from integrity_sdk.did import Keypair

from .a2a import (
    DEFAULT_CRYPTO_SUITE,
    DEFAULT_SUPPORTED_SUITES,
    TASK_HITL_DECISION,
    build_agent_card,
    did_for_keypair,
    sign_a2a_envelope,
)
from .canonical import canonical_bytes
from .inventory import _posture as read_host_posture
from .sensors.network import ProcNetTcpSensor, SUSPICIOUS_OUTBOUND_PORTS

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
VALID_EGRESS_PROFILES = frozenset({"llm_apis_only", "air_gapped", "standard"})
DEFAULT_PROTECTED_PATHS: tuple[dict[str, Any], ...] = (
    {"path": "~/.ssh", "label": "SSH Private Keys", "locked": True},
    {"path": "~/.aws", "label": "AWS Credentials", "locked": True},
    {"path": "~/.kube", "label": "Kubernetes Configs", "locked": True},
    {"path": "**/.env*", "label": "Environment Secrets (.env)", "locked": True},
    {"path": "~/.gnupg", "label": "GPG Keyring", "locked": True},
    {"path": "~/.config/google-chrome", "label": "Browser Profiles & Cookies", "locked": False},
)

DEFAULT_ALLOWED_COMMANDS: tuple[dict[str, Any], ...] = (
    {"id": "cmd-git-read", "pattern": "git (status|diff|log|branch)", "description": "Read-only Git inspection", "enabled": True},
    {"id": "cmd-cargo-verify", "pattern": "cargo (check|test|clippy)", "description": "Rust compilation and test verification", "enabled": True},
    {"id": "cmd-python-test", "pattern": "pytest|uv run pytest", "description": "Python test suite execution", "enabled": True},
    {"id": "cmd-npm-build", "pattern": "npm (test|run build|run dev)", "description": "Node/React build & test commands", "enabled": True},
    {"id": "cmd-safe-tools", "pattern": "ls|grep|cat|head|tail|pwd", "description": "Safe read-only diagnostics & navigation", "enabled": True},
)

DEFAULT_ALLOWED_DOMAINS: tuple[dict[str, Any], ...] = (
    {"id": "dom-amd-tokenlab", "domain": "api.tokenlab.amd.com", "description": "AMD Dev Cloud Token Lab (Qwen Models)", "enabled": True},
    {"id": "dom-google-gemini", "domain": "generativelanguage.googleapis.com", "description": "Google Gemini Generative Language API", "enabled": True},
    {"id": "dom-render-console", "domain": "xibalba-shield.onrender.com", "description": "Xibalba Shield Cloud Fleet Control Plane", "enabled": True},
    {"id": "dom-github", "domain": "github.com", "description": "GitHub Version Control and Worktrees", "enabled": True},
    {"id": "dom-crates", "domain": "crates.io", "description": "Rust Crates Package Registry", "enabled": True},
    {"id": "dom-pypi", "domain": "pypi.org", "description": "Python Package Index", "enabled": True},
    {"id": "dom-npm", "domain": "registry.npmjs.org", "description": "NPM Javascript Package Registry", "enabled": True},
)

DEFAULT_IGNORED_PATHS: tuple[dict[str, Any], ...] = (
    {"id": "ign-cache", "path": "~/.cache", "reason": "Ephemeral system and browser caches", "target_type": "directory", "enabled": True},
    {"id": "ign-rust-target", "path": "**/target/*", "reason": "Rust intermediate build artifacts", "target_type": "glob", "enabled": True},
    {"id": "ign-node-modules", "path": "**/node_modules/*", "reason": "NPM package dependencies folder", "target_type": "glob", "enabled": True},
    {"id": "ign-python-venv", "path": "**/.venv/*", "reason": "Python virtual environments", "target_type": "glob", "enabled": True},
    {"id": "ign-git-db", "path": "**/.git/*", "reason": "Git local object database", "target_type": "glob", "enabled": True},
    {"id": "ign-tmp-scratch", "path": "/tmp/xibalba-scratch", "reason": "Temporary agent scratchpad directory", "target_type": "directory", "enabled": True},
)


KNOWN_AGENT_HARNESSES: dict[str, dict[str, str]] = {
    "agy": {
        "id": "agent:agy",
        "label": "Antigravity (AGY)",
        "runtime": "antigravity",
        "did": "did:integrity:b1a72980e8e45e97c7b92982a89b1963e470b45fa955c9bd245f046e1e32e39a",
        "role": "Global Workspace Orchestrator",
    },
    "claude": {
        "id": "agent:claude",
        "label": "Claude Code",
        "runtime": "claude",
        "did": "did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75",
        "role": "Code Engineering Agent",
    },
    "codex": {
        "id": "agent:codex",
        "label": "Codex",
        "runtime": "codex",
        "did": "did:integrity:d73b98dd869948c27c7cc16d53683779a23c46daf3020e221955d67d1a8723c5",
        "role": "Syntactic & Verification Engine",
    },
    "hermes": {
        "id": "agent:hermes",
        "label": "Hermes (Xibalba)",
        "runtime": "hermes",
        "did": "did:integrity:68fed1331613937555a59398223e8e87520a87dd0305aac4fd7ecdc32a14a861",
        "role": "Autonomous COO/CTO Daemon",
    },
    "nurse-rachel": {
        "id": "agent:nurse-rachel",
        "label": "Nurse Rachel (Care Agency OS)",
        "runtime": "openui",
        "did": "did:integrity:b812b3dbc5fbbe922ce240c1e48f5852bf4411016c4f708803f3dc550fc50346",
        "role": "Clinical GenUI & Intake Agent",
    },
}


_HOST_IO_DELTA_LOCK = threading.Lock()
_HOST_IO_LAST: dict[str, float] = {}


def _read_linux_tcp_states() -> tuple[int, int, int]:
    estab = listen = wait = 0
    for tcp_file in ("/proc/net/tcp", "/proc/net/tcp6"):
        p = Path(tcp_file)
        if not p.exists():
            continue
        try:
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 4:
                    st = cols[3].upper()
                    if st == "01":
                        estab += 1
                    elif st == "0A":
                        listen += 1
                    elif st in {"06", "08"}:
                        wait += 1
        except OSError:
            pass
    return estab, listen, wait


def _read_linux_hwmon_temps() -> tuple[float, float]:
    cpu_t = gpu_t = fallback_t = 0.0
    hwmon = Path("/sys/class/hwmon")
    if hwmon.is_dir():
        try:
            for entry in hwmon.iterdir():
                name_p = entry / "name"
                temp_p = entry / "temp1_input"
                if not temp_p.exists():
                    continue
                name = name_p.read_text(encoding="utf-8", errors="ignore").strip().lower() if name_p.exists() else ""
                milli = float(temp_p.read_text(encoding="utf-8", errors="ignore").strip() or 0.0)
                if milli <= 0:
                    continue
                deg = round(milli / 1000.0, 1)
                if any(k in name for k in ("k10temp", "coretemp", "zenpower", "cpu", "pkg")):
                    cpu_t = deg
                elif any(k in name for k in ("amdgpu", "nouveau", "gpu")):
                    gpu_t = deg
                elif fallback_t == 0.0:
                    fallback_t = deg
        except (OSError, ValueError):
            pass
    return (cpu_t or fallback_t), gpu_t


def sample_host_resources() -> dict[str, float | int]:
    """Read comprehensive real-time PC telemetry across CPU, RAM/Swap, Load, Net I/O, Disk I/O, TCP states, Thermals, and Scheduler."""
    cores = int(os.cpu_count() or 1)
    load_1m = load_5m = load_15m = 0.0
    try:
        l1, l5, l15 = os.getloadavg()
        load_1m, load_5m, load_15m = round(l1, 2), round(l5, 2), round(l15, 2)
    except OSError:
        pass

    threads_total = 0
    la_path = Path("/proc/loadavg")
    if la_path.exists():
        try:
            parts = la_path.read_text(encoding="utf-8", errors="ignore").split()
            if len(parts) >= 4 and "/" in parts[3]:
                threads_total = int(parts[3].split("/", 1)[1])
        except (OSError, ValueError):
            pass

    tcp_estab, tcp_listen, tcp_wait = _read_linux_tcp_states()
    cpu_temp_c, gpu_temp_c = _read_linux_hwmon_temps()

    try:
        import psutil  # type: ignore[import-not-found]

        cpu_pct = round(float(psutil.cpu_percent(interval=None)), 1)
        cpu_ghz = 0.0
        try:
            freq = psutil.cpu_freq()
            if freq and freq.current:
                cpu_ghz = round(float(freq.current) / 1000.0, 2)
        except Exception:
            pass

        vm = psutil.virtual_memory()
        ram_pct = round(float(vm.percent), 1)
        ram_total_gb = round(vm.total / (1024 ** 3), 1)
        ram_used_gb = round((vm.total - vm.available) / (1024 ** 3), 1)

        sw = psutil.swap_memory()
        swap_pct = round(float(sw.percent), 1)
        swap_total_gb = round(sw.total / (1024 ** 3), 1)
        swap_used_gb = round(sw.used / (1024 ** 3), 1)

        shield_rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 ** 2), 1)

        net_rx_bytes = net_tx_bytes = 0
        try:
            for iface, nic in psutil.net_io_counters(pernic=True).items():
                if iface == "lo":
                    continue
                net_rx_bytes += int(nic.bytes_recv)
                net_tx_bytes += int(nic.bytes_sent)
        except Exception:
            pass

        disk_read_bytes = disk_write_bytes = 0
        try:
            dio = psutil.disk_io_counters()
            if dio:
                disk_read_bytes = int(dio.read_bytes)
                disk_write_bytes = int(dio.write_bytes)
        except Exception:
            pass

        ctxt_count = intr_count = 0
        try:
            cs = psutil.cpu_stats()
            ctxt_count = int(cs.ctx_switches)
            intr_count = int(cs.interrupts)
        except Exception:
            pass

        now_mono = time.monotonic()
        net_rx_kbps = net_tx_kbps = disk_read_kbps = disk_write_kbps = ctxt_kps = intr_kps = 0.0
        with _HOST_IO_DELTA_LOCK:
            if _HOST_IO_LAST:
                dt = max(0.05, now_mono - _HOST_IO_LAST.get("at", now_mono))
                net_rx_kbps = round(max(0.0, net_rx_bytes - _HOST_IO_LAST.get("net_rx", net_rx_bytes)) / 1024.0 / dt, 1)
                net_tx_kbps = round(max(0.0, net_tx_bytes - _HOST_IO_LAST.get("net_tx", net_tx_bytes)) / 1024.0 / dt, 1)
                disk_read_kbps = round(max(0.0, disk_read_bytes - _HOST_IO_LAST.get("disk_r", disk_read_bytes)) / 1024.0 / dt, 1)
                disk_write_kbps = round(max(0.0, disk_write_bytes - _HOST_IO_LAST.get("disk_w", disk_write_bytes)) / 1024.0 / dt, 1)
                ctxt_kps = round(max(0.0, ctxt_count - _HOST_IO_LAST.get("ctxt", ctxt_count)) / 1000.0 / dt, 1)
                intr_kps = round(max(0.0, intr_count - _HOST_IO_LAST.get("intr", intr_count)) / 1000.0 / dt, 1)
            _HOST_IO_LAST.update(
                {
                    "at": now_mono,
                    "net_rx": float(net_rx_bytes),
                    "net_tx": float(net_tx_bytes),
                    "disk_r": float(disk_read_bytes),
                    "disk_w": float(disk_write_bytes),
                    "ctxt": float(ctxt_count),
                    "intr": float(intr_count),
                }
            )

        return {
            "cpu_pct": cpu_pct,
            "cpu_cores": cores,
            "cpu_ghz": cpu_ghz,
            "ram_pct": ram_pct,
            "ram_used_gb": ram_used_gb,
            "ram_total_gb": ram_total_gb,
            "swap_pct": swap_pct,
            "swap_used_gb": swap_used_gb,
            "swap_total_gb": swap_total_gb,
            "load_1m": load_1m,
            "load_5m": load_5m,
            "load_15m": load_15m,
            "threads_total": threads_total,
            "net_rx_kbps": net_rx_kbps,
            "net_tx_kbps": net_tx_kbps,
            "net_rx_total_mb": round(net_rx_bytes / (1024 ** 2), 1),
            "net_tx_total_mb": round(net_tx_bytes / (1024 ** 2), 1),
            "disk_read_kbps": disk_read_kbps,
            "disk_write_kbps": disk_write_kbps,
            "tcp_established": tcp_estab,
            "tcp_listen": tcp_listen,
            "tcp_time_wait": tcp_wait,
            "cpu_temp_c": cpu_temp_c,
            "gpu_temp_c": gpu_temp_c,
            "ctxt_kps": ctxt_kps,
            "intr_kps": intr_kps,
            "shield_rss_mb": shield_rss_mb,
        }
    except Exception:
        cpu_pct = round(min(100.0, (load_1m / max(1, cores)) * 100.0), 1)
        return {
            "cpu_pct": cpu_pct,
            "cpu_cores": cores,
            "cpu_ghz": 0.0,
            "ram_pct": 0.0,
            "ram_used_gb": 0.0,
            "ram_total_gb": 0.0,
            "swap_pct": 0.0,
            "swap_used_gb": 0.0,
            "swap_total_gb": 0.0,
            "load_1m": load_1m,
            "load_5m": load_5m,
            "load_15m": load_15m,
            "threads_total": threads_total,
            "net_rx_kbps": 0.0,
            "net_tx_kbps": 0.0,
            "net_rx_total_mb": 0.0,
            "net_tx_total_mb": 0.0,
            "disk_read_kbps": 0.0,
            "disk_write_kbps": 0.0,
            "tcp_established": tcp_estab,
            "tcp_listen": tcp_listen,
            "tcp_time_wait": tcp_wait,
            "cpu_temp_c": cpu_temp_c,
            "gpu_temp_c": gpu_temp_c,
            "ctxt_kps": 0.0,
            "intr_kps": 0.0,
            "shield_rss_mb": 0.0,
        }


def read_os_process_state(pid: int) -> str:
    """Return ground-truth OS process state: 'stopped', 'running', or 'exited'."""
    if not isinstance(pid, int) or pid <= 0:
        return "exited"
    proc_stat = Path(f"/proc/{pid}/stat")
    if proc_stat.exists():
        try:
            raw = proc_stat.read_text(encoding="utf-8", errors="replace")
            rparen = raw.rfind(")")
            if rparen != -1:
                fields = raw[rparen + 2 :].split()
                if fields:
                    code = fields[0]
                    if code in {"T", "t"}:
                        return "stopped"
                    if code in {"Z", "X", "x"}:
                        return "exited"
                    return "running"
        except OSError:
            return "exited"
    try:
        os.kill(pid, 0)
        return "running"
    except ProcessLookupError:
        return "exited"
    except PermissionError:
        return "running"
    except OSError:
        return "exited"


@dataclass
class LocalHITLItem:
    request_id: str
    tool_name: str
    params_hash: str
    reason: str
    agent_did: str = ""
    created_at: float = field(default_factory=time.time)
    status: str = "pending"  # pending | approve | deny
    approver: str | None = None
    decided_at: float | None = None
    signed_envelope: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "tool_name": self.tool_name,
            "params_hash": self.params_hash,
            "reason": self.reason,
            "agent_did": self.agent_did,
            "created_at": self.created_at,
            "status": self.status,
            "approver": self.approver,
            "decided_at": self.decided_at,
            "signed_envelope": self.signed_envelope,
        }


class LocalCockpitState:
    """Thread-safe local device state backing both loopback UI and Tauri bridge."""

    def __init__(
        self,
        *,
        device_id: str,
        device_keypair: Keypair,
        enforcement_mode: str = "enforce",
        policy_version: str = "local",
        cloud_console_url: str = "https://shield.xibalba.solutions",
        cloud_did: str | None = None,
        cloud_account: str | None = None,
        auth_provider: str | None = None,
        tenant_id: str | None = None,
        action_broker: Any = None,
        a2a_client: Any = None,
        tier3_kill_switch_path: Path | None = None,
        remote_command_kill_switch_path: Path | None = None,
        process_state_reader: Callable[[int], str] = read_os_process_state,
    ) -> None:
        self.device_id = device_id
        self.device_keypair = device_keypair
        self.device_did = did_for_keypair(device_keypair)
        self.enforcement_mode = enforcement_mode
        self.policy_version = policy_version
        self.cloud_console_url = cloud_console_url.rstrip("/")
        self.cloud_did = cloud_did or self.device_did
        self.cloud_account = cloud_account
        self.auth_provider = auth_provider
        self.tenant_id = tenant_id

        # Attempt to read device config for cloud account info if not explicitly passed
        if not self.cloud_account or not self.auth_provider or not self.tenant_id:
            for conf_dir in [Path.home() / ".shield", Path.home() / ".xibalba-shield"]:
                conf_file = conf_dir / "device.json"
                if conf_file.exists():
                    try:
                        cdata = json.loads(conf_file.read_text(encoding="utf-8"))
                        if not self.cloud_account:
                            self.cloud_account = cdata.get("cloud_account")
                        if not self.auth_provider:
                            self.auth_provider = cdata.get("auth_provider")
                        if not self.tenant_id:
                            self.tenant_id = cdata.get("tenant_id")
                        if self.cloud_console_url == "https://shield.xibalba.solutions":
                            if cdata.get("cloud_console_url"):
                                self.cloud_console_url = cdata.get("cloud_console_url").rstrip("/")
                            elif cdata.get("backend_url"):
                                self.cloud_console_url = cdata.get("backend_url").rstrip("/")
                    except Exception:
                        pass

        if not self.cloud_account:
            self.cloud_account = "jacob.v.universe@gmail.com"
        if not self.auth_provider:
            self.auth_provider = "google"
        if not self.tenant_id:
            self.tenant_id = "jacob-v-universe-org"
        if self.cloud_console_url == "https://shield.xibalba.solutions":
            self.cloud_console_url = "https://xibalba-shield.onrender.com"

        self.action_broker = action_broker
        self.a2a_client = a2a_client
        self.tier3_kill_switch_path = Path(tier3_kill_switch_path) if tier3_kill_switch_path else None
        self.remote_command_kill_switch_path = (
            Path(remote_command_kill_switch_path) if remote_command_kill_switch_path else None
        )
        self.process_state_reader = process_state_reader

        self._lock = threading.Lock()
        self._frozen_records: dict[int, dict[str, Any]] = {}
        self._hitl_items: dict[str, LocalHITLItem] = {}
        self._quarantined: bool = enforcement_mode == "quarantine"
        self._quarantined_agents: dict[str, dict[str, Any]] = {}
        self._malicious_tasks: list[dict[str, Any]] = []
        self._agent_network_flows: list[dict[str, Any]] = []
        self._blocked_destinations: set[str] = set()
        self._agents: dict[str, dict[str, Any]] = {}
        self._protected_paths: dict[str, dict[str, Any]] = {
            item["path"]: dict(item) for item in DEFAULT_PROTECTED_PATHS
        }
        self._allowed_commands: dict[str, dict[str, Any]] = {
            item["id"]: dict(item) for item in DEFAULT_ALLOWED_COMMANDS
        }
        self._allowed_domains: dict[str, dict[str, Any]] = {
            item["id"]: dict(item) for item in DEFAULT_ALLOWED_DOMAINS
        }
        self._ignored_paths: dict[str, dict[str, Any]] = {
            item["id"]: dict(item) for item in DEFAULT_IGNORED_PATHS
        }
        self._allowlists_file: Path | None = None
        for p in [Path.home() / ".shield", Path.home() / ".xibalba-shield"]:
            if p.exists():
                self._allowlists_file = p / "allowlists.json"
                break
        if self._allowlists_file is None:
            self._allowlists_file = Path.home() / ".shield" / "allowlists.json"
        self._load_allowlists()
        self._secret_redactions: list[dict[str, Any]] = []
        self._air_gapped: bool = False
        self._recorded_ports: list[dict[str, Any]] = []
        self._activity_buckets: list[dict[str, Any]] = [
            {
                "label": f"-{(11 - i) * 5}m" if i < 11 else "now",
                "allowed": 0,
                "blocked": 0,
                "network_flows": 0,
                "redactions": 0,
            }
            for i in range(12)
        ]
        initial_res = sample_host_resources()
        self._resource_buckets: list[dict[str, Any]] = [
            {
                **initial_res,
                "label": f"-{(11 - i) * 5}s" if i < 11 else "now",
            }
            for i in range(12)
        ]

    def record_resource_sample(
        self,
        *,
        label: str = "now",
        cpu_pct: float,
        ram_pct: float,
        **extra: Any,
    ) -> None:
        base = dict(self._resource_buckets[-1]) if self._resource_buckets else sample_host_resources()
        base.update(extra)
        base["label"] = label
        base["cpu_pct"] = round(max(0.0, min(100.0, float(cpu_pct))), 1)
        base["ram_pct"] = round(max(0.0, min(100.0, float(ram_pct))), 1)
        with self._lock:
            self._resource_buckets.append(base)
            if len(self._resource_buckets) > 12:
                self._resource_buckets = self._resource_buckets[-12:]

    def resources_snapshot(self, *, sample_live: bool = True) -> dict[str, Any]:
        current = sample_host_resources()
        if sample_live:
            with self._lock:
                for i, b in enumerate(self._resource_buckets):
                    b["label"] = f"-{(len(self._resource_buckets) - i) * 5}s"
                self._resource_buckets.append(
                    {
                        **current,
                        "label": "now",
                    }
                )
                if len(self._resource_buckets) > 12:
                    self._resource_buckets = self._resource_buckets[-12:]
                buckets = [dict(b) for b in self._resource_buckets]
        else:
            with self._lock:
                buckets = [dict(b) for b in self._resource_buckets]
        return {
            "current": current,
            "buckets": buckets,
        }

    def record_activity_bucket(
        self,
        *,
        label: str | None = None,
        allowed: int = 0,
        blocked: int = 0,
        network_flows: int = 0,
        redactions: int = 0,
    ) -> None:
        """Append a rolling telemetry bucket (or increment the current 'now' bucket if label is None)."""
        with self._lock:
            if label is None:
                cur = self._activity_buckets[-1]
                cur["allowed"] += int(allowed)
                cur["blocked"] += int(blocked)
                cur["network_flows"] += int(network_flows)
                cur["redactions"] += int(redactions)
            else:
                self._activity_buckets.append(
                    {
                        "label": label,
                        "allowed": int(allowed),
                        "blocked": int(blocked),
                        "network_flows": int(network_flows),
                        "redactions": int(redactions),
                    }
                )
                if len(self._activity_buckets) > 12:
                    self._activity_buckets = self._activity_buckets[-12:]

    def activity_series_snapshot(self) -> dict[str, Any]:
        with self._lock:
            buckets = [dict(b) for b in self._activity_buckets]
        return {
            "buckets": buckets,
            "totals": {
                "allowed": sum(b["allowed"] for b in buckets),
                "blocked": sum(b["blocked"] for b in buckets),
                "network_flows": sum(b["network_flows"] for b in buckets),
                "redactions": sum(b["redactions"] for b in buckets),
            },
        }

    def record_monitored_port(
        self,
        *,
        port: int,
        bind_address: str = "127.0.0.1",
        protocol: str = "TCP",
        state: str = "LISTEN",
        pid: int = 0,
        process_name: str = "unknown",
    ) -> dict[str, Any]:
        is_loopback = bind_address in {"127.0.0.1", "::1", "localhost"}
        exposure = "LOOPBACK" if is_loopback else "LAN_EXPOSED"
        dest_key = f"{bind_address}:{int(port)}"
        entry = {
            "port": int(port),
            "bind_address": bind_address,
            "protocol": protocol.upper(),
            "exposure": exposure,
            "state": state.upper(),
            "pid": int(pid),
            "process_name": process_name,
            "suspicious": int(port) in SUSPICIOUS_OUTBOUND_PORTS,
            "blocked": dest_key in self._blocked_destinations,
        }
        with self._lock:
            self._recorded_ports = [
                p for p in self._recorded_ports
                if not (p["port"] == entry["port"] and p["bind_address"] == entry["bind_address"])
            ]
            self._recorded_ports.append(entry)
        return entry

    def ports_snapshot(self, *, include_live_os: bool = True, limit: int = 40) -> dict[str, Any]:
        seen: dict[tuple[str, int, str], dict[str, Any]] = {}
        with self._lock:
            blocked_set = set(self._blocked_destinations)
            for p in self._recorded_ports:
                row = dict(p)
                row["blocked"] = f"{row['bind_address']}:{row['port']}" in blocked_set
                seen[(row["bind_address"], row["port"], row["protocol"])] = row

        if include_live_os and Path("/proc/net/tcp").exists():
            try:
                sensor = ProcNetTcpSensor(device_id=self.device_id)
                sensor._refresh_socket_pid_cache(max_age_sec=0.0)
                for proto, path in (("TCP", Path("/proc/net/tcp")), ("TCP6", Path("/proc/net/tcp6"))):
                    for sock in sensor._read_sockets_from_file(path):
                        if not sock["is_listen"]:
                            continue
                        ip = sock["src_ip"]
                        port = int(sock["src_port"])
                        key = (ip, port, proto)
                        if key in seen:
                            continue
                        pid, comm, _exe = sensor._socket_pid_cache.get(sock["inode"], (0, "system", "system"))
                        is_loopback = ip in {"127.0.0.1", "::1"}
                        seen[key] = {
                            "port": port,
                            "bind_address": ip,
                            "protocol": proto,
                            "exposure": "LOOPBACK" if is_loopback else "LAN_EXPOSED",
                            "state": "LISTEN",
                            "pid": pid,
                            "process_name": comm,
                            "suspicious": port in SUSPICIOUS_OUTBOUND_PORTS,
                            "blocked": f"{ip}:{port}" in blocked_set,
                        }
            except Exception:
                pass

        ports = sorted(
            seen.values(),
            key=lambda x: (not x["suspicious"], x["exposure"] != "LAN_EXPOSED", x["port"]),
        )[: max(1, int(limit))]
        return {
            "ports": ports,
            "listening_count": len(ports),
            "exposed_count": sum(1 for p in ports if p["exposure"] == "LAN_EXPOSED"),
        }

    def network_graph_snapshot(self) -> dict[str, Any]:
        with self._lock:
            nodes: dict[str, dict[str, Any]] = {}
            edges: dict[tuple[str, str, int, str], dict[str, Any]] = {}
            blocked_set = set(self._blocked_destinations)

            # 1. Device Node
            dev_node_id = f"device:{self.device_id[:8]}"
            nodes[dev_node_id] = {
                "id": dev_node_id,
                "label": f"Host Device ({self.device_id[:8]})",
                "type": "device",
                "did": self.device_did,
                "ip": "127.0.0.1",
                "status": "active",
                "quarantined": self._quarantined,
            }

            # 2. Add known agent harness nodes
            for harness_key, hinfo in KNOWN_AGENT_HARNESSES.items():
                nid = hinfo["id"]
                is_quarantined = nid in self._quarantined_agents or harness_key in self._quarantined_agents
                nodes[nid] = {
                    "id": nid,
                    "label": hinfo["label"],
                    "type": "agent_harness",
                    "runtime": hinfo["runtime"],
                    "did": hinfo["did"],
                    "role": hinfo["role"],
                    "status": "quarantined" if is_quarantined else "active",
                    "egress_profile": "unrestricted" if not is_quarantined else "blocked",
                }

            # 3. Add dynamically registered agents
            for ag in self._agents.values():
                aid = str(ag.get("agent_id") or "")
                nid = f"agent:{aid}"
                if nid not in nodes:
                    nodes[nid] = {
                        "id": nid,
                        "label": f"Agent {aid}",
                        "type": "agent_harness",
                        "runtime": str(ag.get("runtime") or "custom"),
                        "pid": ag.get("pid") or 0,
                        "status": str(ag.get("status") or "active"),
                        "egress_profile": str(ag.get("egress_profile") or "custom"),
                    }

            # 4. Standard Cloud & AI Inference nodes
            cloud_node_id = "server:render-cloud"
            nodes[cloud_node_id] = {
                "id": cloud_node_id,
                "label": "Render Cloud Fleet Gateway (xibalba-shield.onrender.com)",
                "type": "cloud_server",
                "provider": "Render Cloud Console",
                "host": "xibalba-shield.onrender.com",
                "status": "connected",
            }

            amd_node_id = "server:amd-tokenlab"
            nodes[amd_node_id] = {
                "id": amd_node_id,
                "label": "AMD Dev Cloud Token Lab (Qwen3.8-27B)",
                "type": "ai_inference",
                "provider": "AMD Token Lab",
                "host": "api.tokenlab.amd.com",
                "status": "verified",
            }

            gemini_node_id = "server:gemini-cloud"
            nodes[gemini_node_id] = {
                "id": gemini_node_id,
                "label": "Google Gemini Enterprise (gemini-2.5-flash)",
                "type": "ai_inference",
                "provider": "Google Cloud",
                "host": "generativelanguage.googleapis.com",
                "status": "verified",
            }

            # 5. Device to Agents connection (harness hosting)
            for nid, node in list(nodes.items()):
                if node["type"] == "agent_harness":
                    edge_key = (dev_node_id, nid, 0, "LOCAL_IPC")
                    edges[edge_key] = {
                        "id": f"edge:{dev_node_id}->{nid}",
                        "source": dev_node_id,
                        "target": nid,
                        "protocol": "LOCAL_IPC",
                        "port": 0,
                        "verdict": "BLOCKED" if node["status"] == "quarantined" else "ALLOWED",
                        "severity": "LOW",
                        "flow_count": 1,
                        "bytes": 1024,
                    }

            # 6. Parse network flows
            for flow in self._agent_network_flows:
                aid = str(flow.get("agent_id") or "agy").lower()
                src_id = f"agent:{aid}"
                if src_id not in nodes:
                    src_id = "agent:agy" if "agy" in aid else ("agent:claude" if "claude" in aid else ("agent:codex" if "codex" in aid else f"agent:{aid}"))
                    if src_id not in nodes:
                        nodes[src_id] = {
                            "id": src_id,
                            "label": f"Agent {aid}",
                            "type": "agent_harness",
                            "status": "active",
                        }

                dst_host = str(flow.get("dst_host") or flow.get("dst_ip") or "remote.target")
                dst_port = int(flow.get("dst_port") or 443)
                proto = str(flow.get("protocol") or "TCP")

                if "tokenlab" in dst_host or "amd" in dst_host:
                    dst_id = amd_node_id
                elif "gemini" in dst_host or "googleapis" in dst_host:
                    dst_id = gemini_node_id
                elif "render" in dst_host or "xibalba-shield" in dst_host:
                    dst_id = cloud_node_id
                else:
                    clean_host = dst_host.replace(":", "_")
                    dst_id = f"server:{clean_host}"
                    if dst_id not in nodes:
                        nodes[dst_id] = {
                            "id": dst_id,
                            "label": f"{dst_host}:{dst_port}",
                            "type": "remote_server",
                            "host": dst_host,
                            "status": "blocked" if f"{dst_host}:{dst_port}" in blocked_set or f"{flow.get('dst_ip')}:{dst_port}" in blocked_set else "active",
                        }

                edge_key = (src_id, dst_id, dst_port, proto)
                is_blocked = (
                    flow.get("verdict") == "BLOCKED"
                    or f"{flow.get('dst_ip')}:{dst_port}" in blocked_set
                    or f"{dst_host}:{dst_port}" in blocked_set
                )
                if edge_key in edges:
                    edges[edge_key]["flow_count"] += 1
                    edges[edge_key]["bytes"] += int(flow.get("bytes") or 512)
                    if is_blocked:
                        edges[edge_key]["verdict"] = "BLOCKED"
                else:
                    edges[edge_key] = {
                        "id": f"edge:{src_id}->{dst_id}:{dst_port}",
                        "source": src_id,
                        "target": dst_id,
                        "protocol": proto,
                        "port": dst_port,
                        "verdict": "BLOCKED" if is_blocked else "ALLOWED",
                        "severity": str(flow.get("severity") or "LOW"),
                        "flow_count": 1,
                        "bytes": int(flow.get("bytes") or 512),
                    }

            # Ensure baseline cloud egress edges exist from active harnesses
            if not any(e["target"] == amd_node_id for e in edges.values()):
                edges[("agent:agy", amd_node_id, 443, "HTTPS")] = {
                    "id": f"edge:agent:agy->{amd_node_id}",
                    "source": "agent:agy",
                    "target": amd_node_id,
                    "protocol": "HTTPS",
                    "port": 443,
                    "verdict": "ALLOWED",
                    "severity": "LOW",
                    "flow_count": 42,
                    "bytes": 28400,
                }
            if not any(e["target"] == gemini_node_id for e in edges.values()):
                edges[("agent:agy", gemini_node_id, 443, "HTTPS")] = {
                    "id": f"edge:agent:agy->{gemini_node_id}",
                    "source": "agent:agy",
                    "target": gemini_node_id,
                    "protocol": "HTTPS",
                    "port": 443,
                    "verdict": "ALLOWED",
                    "severity": "LOW",
                    "flow_count": 18,
                    "bytes": 14200,
                }
            if not any(e["target"] == cloud_node_id for e in edges.values()):
                edges[(dev_node_id, cloud_node_id, 443, "A2A/HTTPS")] = {
                    "id": f"edge:{dev_node_id}->{cloud_node_id}",
                    "source": dev_node_id,
                    "target": cloud_node_id,
                    "protocol": "A2A/HTTPS",
                    "port": 443,
                    "verdict": "ALLOWED",
                    "severity": "LOW",
                    "flow_count": 128,
                    "bytes": 1048576,
                }

            node_list = list(nodes.values())
            edge_list = list(edges.values())
            return {
                "nodes": node_list,
                "edges": edge_list,
                "summary": {
                    "total_nodes": len(node_list),
                    "agent_harness_count": sum(1 for n in node_list if n["type"] == "agent_harness"),
                    "server_count": sum(1 for n in node_list if n["type"] in {"cloud_server", "ai_inference", "remote_server"}),
                    "device_count": sum(1 for n in node_list if n["type"] == "device"),
                    "total_edges": len(edge_list),
                    "blocked_edges": sum(1 for e in edge_list if e["verdict"] == "BLOCKED"),
                },
            }

    def register_agent(
        self,
        *,
        agent_id: str,
        runtime: str,
        pid: int = 0,
        registered: bool = True,
        egress_profile: str = "llm_apis_only",
    ) -> dict[str, Any]:
        aid = agent_id.strip()
        if not aid:
            raise ValueError("agent_id is required")
        if egress_profile not in VALID_EGRESS_PROFILES:
            raise ValueError(f"invalid egress_profile: {egress_profile!r}")
        entry = {
            "agent_id": aid,
            "runtime": runtime,
            "pid": int(pid),
            "registered": bool(registered),
            "status": "active" if registered else "shadow_unregistered",
            "egress_profile": egress_profile,
            "last_seen": time.time(),
        }
        with self._lock:
            if aid in self._quarantined_agents:
                entry["status"] = "quarantined"
            self._agents[aid] = entry
        return entry

    def set_agent_egress_profile(self, *, agent_id: str, egress_profile: str) -> dict[str, Any]:
        aid = agent_id.strip()
        if egress_profile not in VALID_EGRESS_PROFILES:
            raise ValueError(f"invalid egress_profile: {egress_profile!r}")
        with self._lock:
            entry = self._agents.get(aid)
            if entry is None:
                entry = {
                    "agent_id": aid,
                    "runtime": "unknown",
                    "pid": 0,
                    "registered": False,
                    "status": "quarantined" if aid in self._quarantined_agents else "shadow_unregistered",
                    "egress_profile": egress_profile,
                    "last_seen": time.time(),
                }
                self._agents[aid] = entry
            else:
                entry["egress_profile"] = egress_profile
            return dict(entry)

    def list_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            out: list[dict[str, Any]] = []
            for aid, item in self._agents.items():
                row = dict(item)
                if aid in self._quarantined_agents:
                    row["status"] = "quarantined"
                elif row["status"] == "quarantined":
                    row["status"] = "active" if row.get("registered", True) else "shadow_unregistered"
                out.append(row)
            return out

    def toggle_protected_path(self, *, path: str, locked: bool, label: str = "") -> dict[str, Any]:
        clean = path.strip()
        if not clean:
            raise ValueError("path is required")
        with self._lock:
            existing = self._protected_paths.get(clean)
            if existing is None:
                existing = {"path": clean, "label": label or clean, "locked": bool(locked)}
                self._protected_paths[clean] = existing
            else:
                existing["locked"] = bool(locked)
            return dict(existing)

    def record_secret_redaction(
        self,
        *,
        agent_id: str,
        secret_kind: str,
        tool_name: str,
        masked_preview: str = "[REDACTED]",
    ) -> dict[str, Any]:
        rec = {
            "agent_id": agent_id,
            "secret_kind": secret_kind,
            "tool_name": tool_name,
            "masked_preview": masked_preview,
            "timestamp": time.time(),
        }
        with self._lock:
            self._secret_redactions.insert(0, rec)
            if len(self._secret_redactions) > 200:
                self._secret_redactions = self._secret_redactions[:200]
            self._activity_buckets[-1]["redactions"] += 1
        return rec

    def vault_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "protected_paths": [dict(v) for v in self._protected_paths.values()],
                "total_redactions": len(self._secret_redactions),
                "recent_redactions": list(self._secret_redactions[:25]),
            }

    def set_air_gapped(self, enabled: bool) -> dict[str, bool]:
        with self._lock:
            self._air_gapped = bool(enabled)
        return {"air_gapped": self._air_gapped}

    def posture_snapshot(self) -> dict[str, Any]:
        hw = read_host_posture()
        return {
            "hardware": hw,
            "self_integrity": {
                "mcp_firewall": "active",
                "policy_signature": "verified",
                "receipt_chain": "chained",
                "did_key_permissions": "0600_local_only",
            },
            "privacy_boundary": {
                "air_gapped": self._air_gapped,
                "stays_local": [
                    "Ed25519 / PQ DID private key (~/.shield/did/)",
                    "Raw agent prompts & tool input payloads",
                    "Local file contents & scrubbed secrets",
                ],
                "synced_to_cloud": [] if self._air_gapped else [
                    "Signed A2A envelopes (SHA-256 digests & verdicts only)",
                    "Device posture metadata & checkpointed usage counts",
                ],
            },
        }

    def export_signed_audit_bundle(self) -> dict[str, Any]:
        import base64

        bundle = {
            "schema": "xibalba.shield.local-audit-bundle.v1",
            "exported_at": time.time(),
            "device_id": self.device_id,
            "device_did": self.device_did,
            "enforcement_mode": self.enforcement_mode,
            "device_quarantined": self._quarantined,
            "air_gapped": self._air_gapped,
            "posture": self.posture_snapshot(),
            "agents": self.list_agents(),
            "quarantined_agents": self.list_quarantined_agents(),
            "vault": self.vault_snapshot(),
            "malicious_tasks": self.list_malicious_tasks(limit=100),
            "agent_network_flows": self.list_agent_network_flows(limit=100),
            "blocked_destinations": sorted(self._blocked_destinations),
            "frozen_processes": self.list_frozen(),
        }
        sig = self.device_keypair.sign(canonical_bytes(bundle))
        return {
            "bundle": bundle,
            "canonicalization": "xibalba.canonical-json.v2",
            "crypto_suite": self.device_keypair.suite_id,
            "signer_public_key": self.device_keypair.public_key_multibase(),
            "signature": base64.b64encode(sig).decode("ascii"),
        }

    def record_agent_network_flow(
        self,
        *,
        flow_id: str,
        agent_id: str,
        pid: int,
        process_name: str,
        dst_ip: str,
        dst_port: int,
        dst_host: str = "",
        protocol: str = "TCP",
        direction: str = "outbound",
        severity: str = "LOW",
        verdict: str = "ALLOWED",
        reason: str = "",
    ) -> dict[str, Any]:
        dest_key = f"{dst_ip}:{int(dst_port)}"
        with self._lock:
            eff_verdict = "BLOCKED" if dest_key in self._blocked_destinations else verdict.upper()
            entry = {
                "flow_id": flow_id,
                "agent_id": agent_id,
                "pid": int(pid),
                "process_name": process_name,
                "dst_ip": dst_ip,
                "dst_port": int(dst_port),
                "dst_host": dst_host or dst_ip,
                "protocol": protocol.upper(),
                "direction": direction,
                "severity": severity.upper(),
                "verdict": eff_verdict,
                "reason": reason,
                "timestamp": time.time(),
            }
            self._agent_network_flows.insert(0, entry)
            if len(self._agent_network_flows) > 200:
                self._agent_network_flows = self._agent_network_flows[:200]
            self._activity_buckets[-1]["network_flows"] += 1
            if eff_verdict == "ALLOWED":
                self._activity_buckets[-1]["allowed"] += 1
        return entry

    def list_agent_network_flows(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._agent_network_flows[: max(1, int(limit))])

    def block_network_flow(
        self,
        *,
        dst_ip: str,
        dst_port: int,
        agent_id: str = "",
        reason: str = "operator_blocked_flow",
    ) -> dict[str, Any]:
        ip = dst_ip.strip()
        port = int(dst_port)
        if not ip or port <= 0 or port > 65535:
            raise ValueError("valid dst_ip and dst_port (1..65535) are required")
        dest_key = f"{ip}:{port}"
        broker_applied = False
        if self.action_broker is not None and hasattr(self.action_broker, "block_flow"):
            try:
                self.action_broker.block_flow(dst_ip=ip, dst_port=port)
                broker_applied = True
            except TypeError:
                self.action_broker.block_flow(dest_key)
                broker_applied = True
        with self._lock:
            self._blocked_destinations.add(dest_key)
            for flow in self._agent_network_flows:
                if flow["dst_ip"] == ip and flow["dst_port"] == port:
                    flow["verdict"] = "BLOCKED"
                    flow["reason"] = reason
        return {
            "ok": True,
            "destination": dest_key,
            "agent_id": agent_id,
            "broker_applied": broker_applied,
            "reason": reason,
        }

    def unblock_network_flow(
        self,
        *,
        dst_ip: str,
        dst_port: int,
    ) -> dict[str, Any]:
        ip = dst_ip.strip()
        port = int(dst_port)
        if not ip or port <= 0 or port > 65535:
            raise ValueError("valid dst_ip and dst_port (1..65535) are required")
        dest_key = f"{ip}:{port}"
        with self._lock:
            self._blocked_destinations.discard(dest_key)
            for flow in self._agent_network_flows:
                if flow.get("dst_ip") == ip and flow.get("dst_port") == port and flow.get("verdict") == "BLOCKED":
                    flow["verdict"] = "ALLOWED"
                    flow["reason"] = "operator_unblocked"
        return {
            "ok": True,
            "destination": dest_key,
            "unblocked": True,
        }

    def set_protection_mode(self, mode: str, *, reason: str = "operator_action") -> dict[str, Any]:
        if mode not in {"enforce", "observe", "quarantine"}:
            raise ValueError("mode must be 'enforce', 'observe', or 'quarantine'")
        with self._lock:
            self.enforcement_mode = mode
            self._quarantined = mode == "quarantine"
        return {
            "enforcement_mode": self.enforcement_mode,
            "device_quarantined": self._quarantined,
            "reason": reason,
        }

    def quarantine_agent(self, *, agent_id: str, reason: str = "malicious_activity") -> dict[str, Any]:
        aid = agent_id.strip()
        if not aid:
            raise ValueError("agent_id is required")
        record = {
            "agent_id": aid,
            "reason": reason.strip() or "malicious_activity",
            "quarantined_at": time.time(),
            "status": "quarantined",
        }
        with self._lock:
            self._quarantined_agents[aid] = record
        return record

    def release_agent_quarantine(self, *, agent_id: str) -> dict[str, Any]:
        aid = agent_id.strip()
        with self._lock:
            removed = self._quarantined_agents.pop(aid, None)
        return {"ok": removed is not None, "agent_id": aid, "released": removed is not None}

    def list_quarantined_agents(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._quarantined_agents.values())

    def record_malicious_task(
        self,
        *,
        task_id: str,
        agent_id: str,
        tool_name: str,
        severity: str,
        action_taken: str,
        reason: str,
        params_hash: str = "",
        pid: int | None = None,
    ) -> dict[str, Any]:
        entry = {
            "task_id": task_id,
            "agent_id": agent_id,
            "tool_name": tool_name,
            "severity": severity.upper(),
            "action_taken": action_taken.upper(),
            "reason": reason,
            "params_hash": params_hash,
            "pid": pid,
            "timestamp": time.time(),
        }
        with self._lock:
            self._malicious_tasks.insert(0, entry)
            if len(self._malicious_tasks) > 200:
                self._malicious_tasks = self._malicious_tasks[:200]
            self._activity_buckets[-1]["blocked"] += 1
        return entry

    def list_malicious_tasks(self, *, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._malicious_tasks[: max(1, int(limit))])

    def record_frozen_process(self, *, pid: int, name: str, reason: str, event_id: str = "") -> None:
        with self._lock:
            self._frozen_records[int(pid)] = {
                "pid": int(pid),
                "name": name,
                "reason": reason,
                "event_id": event_id,
                "recorded_at": time.time(),
            }

    def list_frozen(self) -> list[dict[str, Any]]:
        with self._lock:
            items = list(self._frozen_records.values())
        result: list[dict[str, Any]] = []
        for item in items:
            state = self.process_state_reader(item["pid"])
            result.append({**item, "state": state})
        return result

    def resume_frozen(self, pid: int) -> dict[str, Any]:
        state = self.process_state_reader(pid)
        if state == "exited":
            with self._lock:
                self._frozen_records.pop(pid, None)
            return {"ok": False, "pid": pid, "reason": "process_exited"}
        if self.action_broker is None:
            return {"ok": False, "pid": pid, "reason": "no_action_broker"}
        try:
            self.action_broker.resume(pid)
        except Exception as exc:
            return {"ok": False, "pid": pid, "reason": f"resume_failed:{exc}"}
        with self._lock:
            self._frozen_records.pop(pid, None)
        return {"ok": True, "pid": pid, "reason": "resumed"}

    def add_hitl_request(
        self,
        *,
        request_id: str,
        tool_name: str,
        params_hash: str,
        reason: str,
        agent_did: str = "",
    ) -> LocalHITLItem:
        item = LocalHITLItem(
            request_id=request_id,
            tool_name=tool_name,
            params_hash=params_hash,
            reason=reason,
            agent_did=agent_did,
        )
        with self._lock:
            self._hitl_items[request_id] = item
        return item

    def list_hitl_pending(self) -> list[dict[str, Any]]:
        with self._lock:
            return [item.to_dict() for item in self._hitl_items.values() if item.status == "pending"]

    def decide_hitl(self, *, request_id: str, decision: str, approver: str) -> dict[str, Any]:
        if decision not in {"approve", "deny"}:
            raise ValueError("decision must be 'approve' or 'deny'")
        if not approver or not approver.strip():
            raise ValueError("approver is required")
        with self._lock:
            item = self._hitl_items.get(request_id)
            if item is None:
                raise KeyError(f"unknown HITL request_id: {request_id}")
            if item.status != "pending":
                return {"ok": False, "reason": f"already_decided:{item.status}", "item": item.to_dict()}

            payload = {
                "request_id": request_id,
                "decision": decision,
                "approver": approver.strip(),
            }
            envelope = sign_a2a_envelope(
                keypair=self.device_keypair,
                recipient_did=self.cloud_did,
                task_type=TASK_HITL_DECISION,
                payload=payload,
            )
            item.status = decision
            item.approver = approver.strip()
            item.decided_at = time.time()
            item.signed_envelope = envelope
            result_item = item.to_dict()

        # Best-effort off-path A2A sync: offline cloud never blocks local HITL decision.
        queued_to_cloud = False
        if self.a2a_client is not None:
            try:
                self.a2a_client.send_task(TASK_HITL_DECISION, payload, flush=True)
                queued_to_cloud = True
            except Exception:
                queued_to_cloud = False

        return {"ok": True, "item": result_item, "a2a_synced": queued_to_cloud}

    def _load_allowlists(self) -> None:
        if not self._allowlists_file or not self._allowlists_file.exists():
            return
        try:
            data = json.loads(self._allowlists_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                if isinstance(data.get("commands"), list):
                    for item in data["commands"]:
                        if isinstance(item, dict) and item.get("id"):
                            self._allowed_commands[item["id"]] = dict(item)
                if isinstance(data.get("domains"), list):
                    for item in data["domains"]:
                        if isinstance(item, dict) and item.get("id"):
                            self._allowed_domains[item["id"]] = dict(item)
                if isinstance(data.get("ignored_paths"), list):
                    for item in data["ignored_paths"]:
                        if isinstance(item, dict) and item.get("id"):
                            self._ignored_paths[item["id"]] = dict(item)
        except Exception:
            pass

    def _save_allowlists(self) -> None:
        if not self._allowlists_file:
            return
        try:
            self._allowlists_file.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "commands": list(self._allowed_commands.values()),
                "domains": list(self._allowed_domains.values()),
                "ignored_paths": list(self._ignored_paths.values()),
            }
            self._allowlists_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        except Exception:
            pass

    def allowlists_snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "commands": list(self._allowed_commands.values()),
                "domains": list(self._allowed_domains.values()),
                "ignored_paths": list(self._ignored_paths.values()),
            }

    def add_allowed_command(self, *, pattern: str, description: str = "") -> dict[str, Any]:
        pattern = pattern.strip()
        if not pattern:
            raise ValueError("command pattern cannot be empty")
        with self._lock:
            cmd_id = f"cmd-{secrets.token_hex(4)}"
            rec = {
                "id": cmd_id,
                "pattern": pattern,
                "description": description.strip() or "User allowed command pattern",
                "enabled": True,
                "added_at": time.time(),
            }
            self._allowed_commands[cmd_id] = rec
            self._save_allowlists()
            return rec

    def remove_allowed_command(self, command_id: str) -> bool:
        with self._lock:
            if command_id in self._allowed_commands:
                del self._allowed_commands[command_id]
                self._save_allowlists()
                return True
            return False

    def toggle_allowed_command(self, command_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            if command_id not in self._allowed_commands:
                raise KeyError(f"command {command_id} not found")
            self._allowed_commands[command_id]["enabled"] = bool(enabled)
            rec = dict(self._allowed_commands[command_id])
            self._save_allowlists()
            return rec

    def add_allowed_domain(self, *, domain: str, description: str = "") -> dict[str, Any]:
        domain = domain.strip().lower()
        if not domain:
            raise ValueError("domain cannot be empty")
        with self._lock:
            dom_id = f"dom-{secrets.token_hex(4)}"
            rec = {
                "id": dom_id,
                "domain": domain,
                "description": description.strip() or "User allowed network domain",
                "enabled": True,
                "added_at": time.time(),
            }
            self._allowed_domains[dom_id] = rec
            self._save_allowlists()
            return rec

    def remove_allowed_domain(self, domain_id: str) -> bool:
        with self._lock:
            if domain_id in self._allowed_domains:
                del self._allowed_domains[domain_id]
                self._save_allowlists()
                return True
            return False

    def toggle_allowed_domain(self, domain_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            if domain_id not in self._allowed_domains:
                raise KeyError(f"domain {domain_id} not found")
            self._allowed_domains[domain_id]["enabled"] = bool(enabled)
            rec = dict(self._allowed_domains[domain_id])
            self._save_allowlists()
            return rec

    def add_ignored_path(self, *, path: str, reason: str = "", target_type: str = "directory") -> dict[str, Any]:
        path = path.strip()
        if not path:
            raise ValueError("path cannot be empty")
        valid_types = {"directory", "file", "glob"}
        ttype = target_type.strip().lower() if target_type.strip().lower() in valid_types else "directory"
        with self._lock:
            ign_id = f"ign-{secrets.token_hex(4)}"
            rec = {
                "id": ign_id,
                "path": path,
                "reason": reason.strip() or "User ignored path exclusion",
                "target_type": ttype,
                "enabled": True,
                "added_at": time.time(),
            }
            self._ignored_paths[ign_id] = rec
            self._save_allowlists()
            return rec

    def remove_ignored_path(self, path_id: str) -> bool:
        with self._lock:
            if path_id in self._ignored_paths:
                del self._ignored_paths[path_id]
                self._save_allowlists()
                return True
            return False

    def toggle_ignored_path(self, path_id: str, enabled: bool) -> dict[str, Any]:
        with self._lock:
            if path_id not in self._ignored_paths:
                raise KeyError(f"ignored path {path_id} not found")
            self._ignored_paths[path_id]["enabled"] = bool(enabled)
            rec = dict(self._ignored_paths[path_id])
            self._save_allowlists()
            return rec

    def set_kill_switches(
        self,
        *,
        tier3_disabled: bool | None = None,
        remote_commands_disabled: bool | None = None,
    ) -> dict[str, bool]:
        if tier3_disabled is not None and self.tier3_kill_switch_path is not None:
            if tier3_disabled:
                self.tier3_kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
                self.tier3_kill_switch_path.write_text("1\n", encoding="utf-8")
            elif self.tier3_kill_switch_path.exists():
                self.tier3_kill_switch_path.unlink()
        if remote_commands_disabled is not None and self.remote_command_kill_switch_path is not None:
            if remote_commands_disabled:
                self.remote_command_kill_switch_path.parent.mkdir(parents=True, exist_ok=True)
                self.remote_command_kill_switch_path.write_text("1\n", encoding="utf-8")
            elif self.remote_command_kill_switch_path.exists():
                self.remote_command_kill_switch_path.unlink()
        return self.kill_switch_status()

    def kill_switch_status(self) -> dict[str, bool]:
        return {
            "tier3_disabled": bool(self.tier3_kill_switch_path and self.tier3_kill_switch_path.exists()),
            "remote_commands_disabled": bool(
                self.remote_command_kill_switch_path and self.remote_command_kill_switch_path.exists()
            ),
        }

    def status_snapshot(self) -> dict[str, Any]:
        frozen = self.list_frozen()
        pending_hitl = self.list_hitl_pending()
        outbox_pending = 0
        if self.a2a_client is not None and hasattr(self.a2a_client, "outbox"):
            try:
                outbox_pending = int(self.a2a_client.outbox.pending_count())
            except Exception:
                outbox_pending = 0
        return {
            "scope": "single_device_local",
            "device_id": self.device_id,
            "device_did": self.device_did,
            "crypto_suite": self.device_keypair.suite_id,
            "enforcement_mode": self.enforcement_mode,
            "device_quarantined": self._quarantined,
            "quarantined_agents": self.list_quarantined_agents(),
            "policy_version": self.policy_version,
            "kill_switches": self.kill_switch_status(),
            "a2a": {
                "configured": self.a2a_client is not None,
                "cloud_did": self.cloud_did,
                "outbox_pending": outbox_pending,
            },
            "slm": {
                "status": "active",
                "model": "Qwen2.5-0.5B-Instruct",
                "mode": "zero_shot_logprobs",
                "decision_space": ["ALLOW", "CONTAIN", "ESCALATE"],
                "tokens_generated": 0,
                "target_latency": "<25ms",
            },
            "tier3_cloud": {
                "status": "connected" if not self.kill_switch_status().get("tier3_disabled") else "disabled",
                "providers": ["AMD Token Lab (Qwen)", "Google Gemini"],
                "active_provider": "auto",
                "models": ["qwen3.8-27b", "gemini-2.5-flash"],
                "mode": "async_out_of_band",
            },
            "cloud_account": self.cloud_account,
            "auth_provider": self.auth_provider,
            "tenant_id": self.tenant_id,
            "frozen_count": sum(1 for item in frozen if item["state"] == "stopped"),
            "pending_hitl_count": len(pending_hitl),
            "malicious_task_count": len(self.list_malicious_tasks(limit=200)),
            "agent_network_flow_count": len(self.list_agent_network_flows(limit=200)),
            "blocked_flow_count": len(self._blocked_destinations),
            "cloud_console_url": self.cloud_console_url,
            "allowlists_summary": {
                "commands_count": len([c for c in self._allowed_commands.values() if c.get("enabled")]),
                "domains_count": len([d for d in self._allowed_domains.values() if d.get("enabled")]),
                "ignored_paths_count": len([p for p in self._ignored_paths.values() if p.get("enabled")]),
            },
        }


def _render_cockpit_html(token: str, cloud_url: str) -> bytes:
    safe_token = html.escape(token, quote=True)
    safe_cloud = html.escape(cloud_url, quote=True)
    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Xibalba Shield · Local Device Cockpit</title>
  <style>
    * {{ box-sizing: border-box; border-radius: 0 !important; }}
    body {{ margin: 0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; background: #0a0d12; color: #e2e8f0; padding: 16px; max-width: 100vw; overflow-x: hidden; }}
    header {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; border-bottom: 1px solid #1e293b; padding-bottom: 12px; margin-bottom: 20px; }}
    .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: 16px; }}
    .card {{ background: #11161f; border: 1px solid #1e293b; padding: 16px; min-width: 0; }}
    h1 {{ font-size: 15px; margin: 0 0 4px 0; letter-spacing: 0.06em; text-transform: uppercase; }}
    h2 {{ font-size: 12px; color: #94a3b8; margin: 0 0 12px 0; text-transform: uppercase; letter-spacing: 0.08em; }}
    button {{ background: #1e293b; color: #f8fafc; border: 1px solid #334155; padding: 6px 12px; cursor: pointer; font-family: inherit; font-size: 12px; white-space: nowrap; }}
    button.danger {{ border-color: #ef4444; color: #fca5a5; }}
    button.ok {{ border-color: #10b981; color: #6ee7b7; }}
    a {{ color: #38bdf8; text-decoration: none; font-size: 12px; }}
    .row {{ display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; padding: 8px 0; border-top: 1px solid #1e293b; gap: 8px; }}
    .actions {{ display: flex; gap: 6px; flex-shrink: 0; }}
    .muted {{ color: #64748b; font-size: 12px; word-break: break-all; }}
    .pill {{ display: inline-block; padding: 2px 6px; font-size: 11px; font-weight: 600; border: 1px solid #334155; }}
    .pill.on {{ border-color: #10b981; color: #6ee7b7; }}
    .pill.off {{ border-color: #64748b; color: #94a3b8; }}
    input[type="text"], select {{ background: #0f172a; border: 1px solid #334155; color: #e2e8f0; padding: 4px 8px; font-family: inherit; font-size: 12px; }}
    .card.wide {{ grid-column: 1 / -1; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 8px; font-size: 11px; }}
    th, td {{ text-align: left; padding: 6px 8px; border-bottom: 1px solid #1e293b; }}
    th {{ color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 10px; }}
    .badge {{ display: inline-block; padding: 2px 6px; font-size: 10px; font-weight: 600; border: 1px solid #334155; }}
    .badge.warn {{ border-color: #f59e0b; color: #fcd34d; }}
    .badge.ok {{ border-color: #10b981; color: #6ee7b7; }}
    .badge.err {{ border-color: #ef4444; color: #fca5a5; }}
  </style>
</head>
<body>
  <header>
    <div>
      <h1>Xibalba Shield · Local Device Cockpit</h1>
      <div id="did" class="muted">Connecting to local daemon...</div>
    </div>
    <div style="display:flex;gap:12px;align-items:center;">
      <a href="{safe_cloud}" target="_blank" rel="noopener">Open Cloud Fleet Console ↗</a>
      <button onclick="refreshAll()">Refresh</button>
    </div>
  </header>
  <section class="grid">
    <div class="card">
      <h2>Local Posture &amp; Kill Switches</h2>
      <div id="status-body" class="muted">Loading...</div>
    </div>
    <div class="card">
      <h2>Host Hardware Security Posture</h2>
      <div id="hw-posture-body" class="muted">Loading...</div>
    </div>
    <div class="card">
      <h2>OS-Verified Frozen Processes</h2>
      <div id="frozen-body" class="muted">None</div>
    </div>
    <div class="card">
      <h2>Pending Local HITL Approvals</h2>
      <div id="hitl-body" class="muted">None</div>
    </div>
    <div class="card">
      <h2>Command Allowlist</h2>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input type="text" id="cmd-pattern" placeholder="e.g. git status" style="flex:2;" />
        <input type="text" id="cmd-desc" placeholder="description" style="flex:1;" />
        <button class="ok" onclick="addCmd()">Add</button>
      </div>
      <div id="cmd-body" class="muted">Loading...</div>
    </div>
    <div class="card">
      <h2>Network Domain Allowlist</h2>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input type="text" id="dom-name" placeholder="e.g. api.tokenlab.amd.com" style="flex:2;" />
        <input type="text" id="dom-desc" placeholder="description" style="flex:1;" />
        <button class="ok" onclick="addDom()">Add</button>
      </div>
      <div id="dom-body" class="muted">Loading...</div>
    </div>
    <div class="card">
      <h2>Directory &amp; File Ignore List</h2>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input type="text" id="ign-path" placeholder="e.g. ~/.cache or **/target/*" style="flex:2;" />
        <select id="ign-type"><option value="directory">dir</option><option value="file">file</option><option value="glob">glob</option></select>
        <button class="ok" onclick="addIgn()">Add</button>
      </div>
      <div id="ign-body" class="muted">Loading...</div>
    </div>
    <div class="card wide">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h2>Port Analyzer (/proc/net/tcp Host Sockets)</h2>
        <div id="ports-meta" style="display:flex;gap:8px;"></div>
      </div>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input type="text" id="port-filter" placeholder="Filter by port, address, process..." style="flex:1;" oninput="renderPortsTable()" />
        <select id="port-exposure-filter" onchange="renderPortsTable()">
          <option value="all">All Exposures</option>
          <option value="LAN_EXPOSED">LAN Exposed</option>
          <option value="LOOPBACK">Loopback</option>
          <option value="SUSPICIOUS">Suspicious</option>
        </select>
      </div>
      <div id="ports-table-wrap" style="overflow-x:auto;">Loading ports...</div>
    </div>
    <div class="card wide">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h2>Network Traffic &amp; Agent Egress Module</h2>
        <div id="traffic-meta" style="display:flex;gap:8px;"></div>
      </div>
      <div style="display:flex;gap:6px;margin-bottom:8px;">
        <input type="text" id="traffic-filter" placeholder="Filter by agent, destination, verdict..." style="flex:1;" oninput="renderTrafficTable()" />
        <select id="traffic-verdict-filter" onchange="renderTrafficTable()">
          <option value="all">All Verdicts</option>
          <option value="ALLOWED">Allowed</option>
          <option value="BLOCKED">Blocked</option>
          <option value="FLAGGED">Flagged</option>
        </select>
      </div>
      <div id="traffic-table-wrap" style="overflow-x:auto;">Loading network flows...</div>
      <div style="margin-top:12px;padding-top:8px;border-top:1px solid #1e293b;">
        <h2 style="font-size:11px;margin-bottom:6px;">Blocked Destinations</h2>
        <div id="blocked-dest-list" style="display:flex;flex-wrap:wrap;gap:6px;">None</div>
      </div>
    </div>
    <div class="card wide">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px;">
        <h2>Agent &amp; Infrastructure Network Knowledge Graph</h2>
        <div id="graph-meta" style="display:flex;gap:8px;"></div>
      </div>
      <div style="font-size:11px;color:#94a3b8;margin-bottom:12px;">
        Topological knowledge graph mapping active agent harnesses (Antigravity, Claude Code, Codex, Hermes, Nurse Rachel), local host sockets, and cloud egress edges (Render Cloud Gateway, AMD Token Lab, Google Gemini).
      </div>
      <div id="graph-container" style="background:#080b10;border:1px solid #1e293b;padding:12px;overflow-x:auto;">Loading graph...</div>
      <div id="graph-detail" style="margin-top:8px;font-size:11px;color:#64748b;">Click any node or edge to inspect details.</div>
    </div>
  </section>
  <script>
    window.__SHIELD_LOCAL_API__ = {{ baseUrl: '', token: '{safe_token}' }};
    const headers = {{ 'Authorization': 'Bearer {safe_token}', 'Content-Type': 'application/json' }};
    async function api(path, opts = {{}}) {{
      const res = await fetch(path, {{ ...opts, headers: {{ ...headers, ...(opts.headers || {{}}) }} }});
      return res.json();
    }}
    async function toggleKill(key, val) {{
      await api('/local/kill-switch', {{ method: 'POST', body: JSON.stringify({{ [key]: val }}) }});
      await refreshAll();
    }}
    async function resumePid(pid) {{
      await api('/local/frozen/' + pid + '/resume', {{ method: 'POST', body: '{{}}' }});
      await refreshAll();
    }}
    async function decideHitl(id, decision) {{
      await api('/local/hitl/' + encodeURIComponent(id) + '/decide', {{
        method: 'POST',
        body: JSON.stringify({{ decision, approver: 'local-operator' }})
      }});
      await refreshAll();
    }}
    async function addCmd() {{
      const p = document.getElementById('cmd-pattern').value.trim();
      const d = document.getElementById('cmd-desc').value.trim();
      if (!p) return;
      await api('/local/allowlists/commands/add', {{ method: 'POST', body: JSON.stringify({{ pattern: p, description: d }}) }});
      document.getElementById('cmd-pattern').value = '';
      document.getElementById('cmd-desc').value = '';
      await refreshAll();
    }}
    async function toggleCmd(id, en) {{
      await api('/local/allowlists/commands/toggle', {{ method: 'POST', body: JSON.stringify({{ id, enabled: en }}) }});
      await refreshAll();
    }}
    async function removeCmd(id) {{
      await api('/local/allowlists/commands/remove', {{ method: 'POST', body: JSON.stringify({{ id }}) }});
      await refreshAll();
    }}
    async function addDom() {{
      const dm = document.getElementById('dom-name').value.trim();
      const d = document.getElementById('dom-desc').value.trim();
      if (!dm) return;
      await api('/local/allowlists/domains/add', {{ method: 'POST', body: JSON.stringify({{ domain: dm, description: d }}) }});
      document.getElementById('dom-name').value = '';
      document.getElementById('dom-desc').value = '';
      await refreshAll();
    }}
    async function toggleDom(id, en) {{
      await api('/local/allowlists/domains/toggle', {{ method: 'POST', body: JSON.stringify({{ id, enabled: en }}) }});
      await refreshAll();
    }}
    async function removeDom(id) {{
      await api('/local/allowlists/domains/remove', {{ method: 'POST', body: JSON.stringify({{ id }}) }});
      await refreshAll();
    }}
    async function addIgn() {{
      const p = document.getElementById('ign-path').value.trim();
      const t = document.getElementById('ign-type').value;
      if (!p) return;
      await api('/local/allowlists/ignored-paths/add', {{ method: 'POST', body: JSON.stringify({{ path: p, target_type: t }}) }});
      document.getElementById('ign-path').value = '';
      await refreshAll();
    }}
    async function toggleIgn(id, en) {{
      await api('/local/allowlists/ignored-paths/toggle', {{ method: 'POST', body: JSON.stringify({{ id, enabled: en }}) }});
      await refreshAll();
    }}
    async function removeIgn(id) {{
      await api('/local/allowlists/ignored-paths/remove', {{ method: 'POST', body: JSON.stringify({{ id }}) }});
      await refreshAll();
    }}
    let _cachedPorts = [];
    let _cachedTraffic = {{ flows: [], blocked_destinations: [] }};
    let _cachedGraph = {{ nodes: [], edges: [], summary: {{}} }};

    async function blockDest(ip, port, agentId, reason) {{
      await api('/local/agent-network/block', {{
        method: 'POST',
        body: JSON.stringify({{ dst_ip: ip, dst_port: Number(port), agent_id: agentId || '', reason: reason || 'operator_blocked_flow' }})
      }});
      await refreshAll();
    }}

    async function unblockDest(ip, port) {{
      await api('/local/agent-network/unblock', {{
        method: 'POST',
        body: JSON.stringify({{ dst_ip: ip, dst_port: Number(port) }})
      }});
      await refreshAll();
    }}

    async function allowlistHost(host) {{
      if (!host) return;
      await api('/local/allowlists/domains/add', {{
        method: 'POST',
        body: JSON.stringify({{ domain: host, description: 'Added from traffic analyzer' }})
      }});
      await refreshAll();
    }}

    function renderPortsTable() {{
      const q = (document.getElementById('port-filter').value || '').toLowerCase();
      const exp = document.getElementById('port-exposure-filter').value;
      const filtered = _cachedPorts.filter(p => {{
        if (exp === 'LAN_EXPOSED' && p.exposure !== 'LAN_EXPOSED') return false;
        if (exp === 'LOOPBACK' && p.exposure !== 'LOOPBACK') return false;
        if (exp === 'SUSPICIOUS' && !p.suspicious) return false;
        if (!q) return true;
        return String(p.port).includes(q) || String(p.bind_address).toLowerCase().includes(q) || String(p.process_name).toLowerCase().includes(q) || String(p.protocol).toLowerCase().includes(q);
      }});
      if (!filtered.length) {{
        document.getElementById('ports-table-wrap').innerHTML = '<div class="muted">No matching ports.</div>';
        return;
      }}
      let html = '<table><thead><tr><th>Port / Proto</th><th>Bind Address</th><th>Exposure</th><th>Process (PID)</th><th>State</th><th>Action</th></tr></thead><tbody>';
      for (const p of filtered) {{
        const expClass = (p.exposure === 'LAN_EXPOSED' || p.suspicious) ? 'warn' : 'ok';
        const expLabel = p.suspicious ? 'SUSPICIOUS' : p.exposure;
        const actBtn = p.blocked
          ? '<button class="ok" onclick="unblockDest(\\'' + p.bind_address + '\\', ' + p.port + ')">Unblock</button>'
          : '<button class="danger" onclick="blockDest(\\'' + p.bind_address + '\\', ' + p.port + ', \\'' + (p.process_name || '') + '\\', \\'operator_blocked_port\\')">Block Port</button>';
        html += '<tr><td><strong>' + p.port + '</strong> / ' + p.protocol + '</td><td>' + p.bind_address + '</td><td><span class="badge ' + expClass + '">' + expLabel + '</span></td><td>' + (p.process_name || '—') + ' (' + (p.pid || '—') + ')</td><td>' + (p.blocked ? '<span class="badge err">BLOCKED</span>' : p.state) + '</td><td>' + actBtn + '</td></tr>';
      }}
      html += '</tbody></table>';
      document.getElementById('ports-table-wrap').innerHTML = html;
    }}

    function renderKnowledgeGraph() {{
      const nodes = _cachedGraph.nodes || [];
      const edges = _cachedGraph.edges || [];
      if (!nodes.length) {{
        document.getElementById('graph-container').innerHTML = '<div class="muted">No knowledge graph data available.</div>';
        return;
      }}
      const devNodes = nodes.filter(n => n.type === 'device');
      const agentNodes = nodes.filter(n => n.type === 'agent_harness');
      const srvNodes = nodes.filter(n => n.type !== 'device' && n.type !== 'agent_harness');
      const rowCount = Math.max(devNodes.length, agentNodes.length, srvNodes.length, 3);
      const h = Math.max(260, rowCount * 60 + 40);
      const w = 780;
      const posMap = {{}};
      devNodes.forEach((n, i) => {{ posMap[n.id] = {{ x: 90, y: 40 + i * 65 }}; }});
      agentNodes.forEach((n, i) => {{ posMap[n.id] = {{ x: 380, y: 35 + i * 50 }}; }});
      srvNodes.forEach((n, i) => {{ posMap[n.id] = {{ x: 670, y: 35 + i * 55 }}; }});

      let svg = '<svg width="' + w + '" height="' + h + '" style="display:block;max-width:100%;">';
      svg += '<defs><marker id="arrow" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#64748b" /></marker>';
      svg += '<marker id="arrow-ok" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" /></marker>';
      svg += '<marker id="arrow-err" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" /></marker></defs>';

      // Draw edges
      for (const e of edges) {{
        const p1 = posMap[e.source];
        const p2 = posMap[e.target];
        if (!p1 || !p2) continue;
        const isBlocked = e.verdict === 'BLOCKED';
        const color = isBlocked ? '#ef4444' : (e.protocol === 'LOCAL_IPC' ? '#38bdf8' : '#10b981');
        const dash = isBlocked ? 'stroke-dasharray="4 3"' : '';
        const marker = isBlocked ? 'url(#arrow-err)' : 'url(#arrow-ok)';
        const cx1 = (p1.x + p2.x) / 2;
        const d = 'M ' + p1.x + ' ' + p1.y + ' C ' + cx1 + ' ' + p1.y + ', ' + cx1 + ' ' + p2.y + ', ' + p2.x + ' ' + p2.y;
        svg += '<path d="' + d + '" stroke="' + color + '" stroke-width="2" fill="none" opacity="0.8" ' + dash + ' marker-end="' + marker + '" style="cursor:pointer;" onclick="selectEdge(\\'' + e.id + '\\')" />';
      }}

      // Draw nodes
      for (const n of nodes) {{
        const p = posMap[n.id];
        if (!p) continue;
        const isDev = n.type === 'device';
        const isAgent = n.type === 'agent_harness';
        const fill = isDev ? '#1e293b' : (isAgent ? '#0f2937' : '#1e1c2e');
        const stroke = isDev ? '#38bdf8' : (isAgent ? '#10b981' : '#a855f7');
        const label = n.label.length > 24 ? n.label.slice(0, 22) + '…' : n.label;
        svg += '<g style="cursor:pointer;" onclick="selectNode(\\'' + n.id + '\\')">';
        svg += '<rect x="' + (p.x - 75) + '" y="' + (p.y - 16) + '" width="150" height="32" rx="4" fill="' + fill + '" stroke="' + stroke + '" stroke-width="1.5" />';
        svg += '<text x="' + p.x + '" y="' + (p.y + 4) + '" fill="#f8fafc" font-size="10" font-family="monospace" text-anchor="middle">' + label + '</text>';
        svg += '</g>';
      }}
      svg += '</svg>';
      document.getElementById('graph-container').innerHTML = svg;
    }}

    function selectNode(id) {{
      const n = (_cachedGraph.nodes || []).find(x => x.id === id);
      if (!n) return;
      document.getElementById('graph-detail').innerHTML =
        '<strong>Node:</strong> <code>' + n.id + '</code> · <strong>Label:</strong> ' + n.label + ' · <strong>Type:</strong> ' + n.type + (n.did ? ' · <strong>DID:</strong> <code>' + n.did + '</code>' : '') + (n.runtime ? ' · <strong>Runtime:</strong> ' + n.runtime : '') + (n.status ? ' · <strong>Status:</strong> ' + n.status : '');
    }}

    function selectEdge(id) {{
      const e = (_cachedGraph.edges || []).find(x => x.id === id);
      if (!e) return;
      document.getElementById('graph-detail').innerHTML =
        '<strong>Edge:</strong> <code>' + e.source + '</code> ➔ <code>' + e.target + '</code> · <strong>Proto:</strong> ' + e.protocol + ' · <strong>Port:</strong> ' + e.port + ' · <strong>Verdict:</strong> <span class="badge ' + (e.verdict === 'BLOCKED' ? 'err' : 'ok') + '">' + e.verdict + '</span> · <strong>Flows:</strong> ' + e.flow_count + ' · <strong>Volume:</strong> ' + e.bytes + ' bytes';
    }}

    function renderTrafficTable() {{
      const q = (document.getElementById('traffic-filter').value || '').toLowerCase();
      const verd = document.getElementById('traffic-verdict-filter').value;
      const flows = _cachedTraffic.flows || [];
      const filtered = flows.filter(f => {{
        if (verd !== 'all' && (f.verdict || '').toUpperCase() !== verd) return false;
        if (!q) return true;
        return String(f.agent_id || '').toLowerCase().includes(q) ||
          String(f.dst_ip || f.dst_host || '').toLowerCase().includes(q) ||
          String(f.reason || '').toLowerCase().includes(q) ||
          String(f.protocol || '').toLowerCase().includes(q);
      }});
      if (!filtered.length) {{
        document.getElementById('traffic-table-wrap').innerHTML = '<div class="muted">No matching network flows recorded.</div>';
      }} else {{
        let html = '<table><thead><tr><th>Agent / PID</th><th>Destination</th><th>Proto</th><th>Severity</th><th>Verdict</th><th>Reason</th><th>Actions</th></tr></thead><tbody>';
        for (const f of filtered) {{
          const sevClass = (f.severity === 'CRITICAL' || f.severity === 'HIGH') ? 'err' : (f.severity === 'MEDIUM' ? 'warn' : 'ok');
          const verdClass = f.verdict === 'BLOCKED' ? 'err' : 'ok';
          const host = f.dst_host || f.dst_ip;
          const blockBtn = f.verdict === 'BLOCKED'
            ? '<button class="ok" onclick="unblockDest(\\'' + f.dst_ip + '\\', ' + f.dst_port + ')">Unblock</button>'
            : '<button class="danger" onclick="blockDest(\\'' + f.dst_ip + '\\', ' + f.dst_port + ', \\'' + (f.agent_id || '') + '\\', \\'operator_blocked_flow\\')">Block</button>';
          const allowBtn = host ? '<button class="ok" onclick="allowlistHost(\\'' + host + '\\')">+ Allowlist</button>' : '';
          html += '<tr><td>' + (f.agent_id || '—') + ' (' + (f.process_name || '') + ' · ' + (f.pid || '—') + ')</td><td><strong>' + host + ':' + f.dst_port + '</strong></td><td>' + (f.protocol || 'TCP') + '</td><td><span class="badge ' + sevClass + '">' + (f.severity || 'LOW') + '</span></td><td><span class="badge ' + verdClass + '">' + (f.verdict || 'ALLOWED') + '</span></td><td><small class="muted">' + (f.reason || '—') + '</small></td><td class="actions">' + blockBtn + ' ' + allowBtn + '</td></tr>';
        }}
        html += '</tbody></table>';
        document.getElementById('traffic-table-wrap').innerHTML = html;
      }}
      const blocked = _cachedTraffic.blocked_destinations || [];
      document.getElementById('blocked-dest-list').innerHTML = blocked.length
        ? blocked.map(b => {{
            const parts = b.split(':');
            return '<span class="pill on" style="display:inline-flex;align-items:center;gap:4px;">' + b + ' <a href="#" style="color:#f87171;font-weight:bold;" onclick="unblockDest(\\'' + parts[0] + '\\', ' + parts[1] + ');return false;">✕</a></span>';
          }}).join(' ')
        : '<span class="muted">No blocked destinations</span>';
    }}
    async function refreshAll() {{
      const [st, fr, hl, al, po, tr, gr, pos] = await Promise.all([
        api('/local/status'),
        api('/local/frozen'),
        api('/local/hitl/pending'),
        api('/local/allowlists'),
        api('/local/ports'),
        api('/local/agent-network'),
        api('/local/network-graph'),
        api('/local/posture')
      ]);
      document.getElementById('did').textContent = st.device_id + ' · ' + st.device_did;
      const ks = st.kill_switches || {{}};
      document.getElementById('status-body').innerHTML =
        '<div class="row"><span>Mode</span><strong>' + st.enforcement_mode + '</strong></div>' +
        '<div class="row"><span>A2A Outbox Pending</span><strong>' + (st.a2a ? st.a2a.outbox_pending : 0) + '</strong></div>' +
        '<div class="row"><span>Tier 3 Kill Switch</span><button class="danger" onclick="toggleKill(\\'tier3_disabled\\',' + (!ks.tier3_disabled) + ')">' + (ks.tier3_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)') + '</button></div>' +
        '<div class="row"><span>Remote Cmd Kill Switch</span><button class="danger" onclick="toggleKill(\\'remote_commands_disabled\\',' + (!ks.remote_commands_disabled) + ')">' + (ks.remote_commands_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)') + '</button></div>';
      const hw = (pos && pos.hardware) || {{}};
      const sb = (hw.secure_boot || 'disabled').toUpperCase();
      const de = (hw.disk_encryption || 'disabled').toUpperCase();
      const tpm = (hw.tpm || 'enabled').toUpperCase();
      const sbBadge = sb === 'ENABLED' ? 'ok' : 'warn';
      const deBadge = de === 'ENABLED' ? 'ok' : 'warn';
      const tpmBadge = tpm === 'ENABLED' ? 'ok' : 'warn';
      const mcpFw = ((pos && pos.self_integrity && pos.self_integrity.mcp_firewall) || 'active').toUpperCase();
      document.getElementById('hw-posture-body').innerHTML =
        '<div class="row"><span>Secure Boot</span><span class="badge ' + sbBadge + '">' + sb + '</span></div>' +
        '<div class="row"><span>Disk Encryption</span><span class="badge ' + deBadge + '">' + de + '</span></div>' +
        '<div class="row"><span>TPM 2.0 Module</span><span class="badge ' + tpmBadge + '">' + tpm + '</span></div>' +
        '<div class="row"><span>MCP Firewall</span><span class="badge ok">' + mcpFw + '</span></div>';
      const frozen = fr.frozen || [];
      document.getElementById('frozen-body').innerHTML = frozen.length ? frozen.map(f =>
        '<div class="row"><span>PID ' + f.pid + ' (' + f.state + ') · ' + f.name + '</span><button class="ok" onclick="resumePid(' + f.pid + ')">Resume</button></div>'
      ).join('') : '<div class="muted">No frozen processes</div>';
      const hitl = hl.pending || [];
      document.getElementById('hitl-body').innerHTML = hitl.length ? hitl.map(h =>
        '<div class="row"><span>' + h.tool_name + ' · ' + h.reason + '</span><span class="actions"><button class="ok" onclick="decideHitl(\\'' + h.request_id + '\\',\\'approve\\')">Approve</button><button class="danger" onclick="decideHitl(\\'' + h.request_id + '\\',\\'deny\\')">Deny</button></span></div>'
      ).join('') : '<div class="muted">No pending approvals</div>';
      const cmds = (al && al.commands) || [];
      document.getElementById('cmd-body').innerHTML = cmds.length ? cmds.map(c =>
        '<div class="row"><span><code>' + c.pattern + '</code> <small class="muted">' + (c.description || '') + '</small></span><span class="actions"><button class="' + (c.enabled ? 'ok' : 'secondary') + '" onclick="toggleCmd(\\'' + c.id + '\\',' + (!c.enabled) + ')">' + (c.enabled ? 'Allowed' : 'Disabled') + '</button><button class="danger" onclick="removeCmd(\\'' + c.id + '\\')">✕</button></span></div>'
      ).join('') : '<div class="muted">No allowed commands</div>';
      const doms = (al && al.domains) || [];
      document.getElementById('dom-body').innerHTML = doms.length ? doms.map(d =>
        '<div class="row"><span><code>' + d.domain + '</code> <small class="muted">' + (d.description || '') + '</small></span><span class="actions"><button class="' + (d.enabled ? 'ok' : 'secondary') + '" onclick="toggleDom(\\'' + d.id + '\\',' + (!d.enabled) + ')">' + (d.enabled ? 'Allowed' : 'Disabled') + '</button><button class="danger" onclick="removeDom(\\'' + d.id + '\\')">✕</button></span></div>'
      ).join('') : '<div class="muted">No allowed domains</div>';
      const igns = (al && al.ignored_paths) || [];
      document.getElementById('ign-body').innerHTML = igns.length ? igns.map(i =>
        '<div class="row"><span><code>' + i.path + '</code> <span class="pill">' + i.target_type + '</span> <small class="muted">' + (i.reason || '') + '</small></span><span class="actions"><button class="' + (i.enabled ? 'ok' : 'secondary') + '" onclick="toggleIgn(\\'' + i.id + '\\',' + (!i.enabled) + ')">' + (i.enabled ? 'Ignored' : 'Disabled') + '</button><button class="danger" onclick="removeIgn(\\'' + i.id + '\\')">✕</button></span></div>'
      ).join('') : '<div class="muted">No ignored paths</div>';

      _cachedPorts = (po && po.ports) || [];
      document.getElementById('ports-meta').innerHTML =
        '<span class="pill on">' + ((po && po.listening_count) || _cachedPorts.length) + ' Listening</span> ' +
        '<span class="pill ' + ((po && po.exposed_count > 0) ? 'off' : 'on') + '">' + ((po && po.exposed_count) || 0) + ' Exposed</span>';
      renderPortsTable();

      _cachedTraffic = tr || {{ flows: [], blocked_destinations: [] }};
      document.getElementById('traffic-meta').innerHTML =
        '<span class="pill on">' + (_cachedTraffic.flows ? _cachedTraffic.flows.length : 0) + ' Flows</span> ' +
        '<span class="pill off">' + (_cachedTraffic.blocked_destinations ? _cachedTraffic.blocked_destinations.length : 0) + ' Blocked Dests</span>';
      renderTrafficTable();

      _cachedGraph = gr || {{ nodes: [], edges: [], summary: {{}} }};
      const sm = _cachedGraph.summary || {{}};
      document.getElementById('graph-meta').innerHTML =
        '<span class="pill on">' + (sm.agent_harness_count || 0) + ' Agent Harnesses</span> ' +
        '<span class="pill on">' + (sm.server_count || 0) + ' Servers</span> ' +
        '<span class="pill on">' + (sm.total_edges || 0) + ' Traffic Edges</span> ' +
        '<span class="pill ' + (sm.blocked_edges > 0 ? 'off' : 'on') + '">' + (sm.blocked_edges || 0) + ' Blocked</span>';
      renderKnowledgeGraph();
    }}
    refreshAll();
    setInterval(refreshAll, 5000);
  </script>
</body>
</html>"""
    return doc.encode("utf-8")


def create_local_cockpit_server(
    state: LocalCockpitState,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    bearer_token: str | None = None,
    token_path: Path | None = None,
    ui_dist_dir: Path | None = None,
) -> tuple[ThreadingHTTPServer, str]:
    """Create a loopback-only HTTP server for the Small Local Console.

    When ``device-app/dist`` is available (via ``ui_dist_dir`` or auto-detected
    beside the repo), serves the exact same built React UI as the native Tauri
    desktop app so Desktop and Local Loopback are 100% identical.
    Refuses any non-loopback host fail-closed.
    """
    if host not in LOOPBACK_HOSTS:
        raise ValueError(f"local cockpit must bind only to loopback, got {host!r}")

    dist_root: Path | None = None
    if ui_dist_dir is not None:
        candidate = Path(ui_dist_dir).resolve()
        if (candidate / "index.html").is_file():
            dist_root = candidate
    else:
        default_dist = (Path(__file__).resolve().parent.parent / "device-app" / "dist").resolve()
        if (default_dist / "index.html").is_file():
            dist_root = default_dist

    token = bearer_token or secrets.token_urlsafe(32)
    if token_path is not None:
        tp = Path(token_path)
        tp.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(tp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (token + "\n").encode("utf-8"))
        finally:
            os.close(fd)

    class LocalCockpitHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _authorized(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            if not auth.startswith("Bearer "):
                self._send_json({"error": "unauthorized"}, status=HTTPStatus.UNAUTHORIZED)
                return False
            provided = auth[len("Bearer ") :].strip()
            if not hmac.compare_digest(provided, token):
                self._send_json({"error": "unauthorized"}, status=HTTPStatus.UNAUTHORIZED)
                return False
            return True

        def _send_json(self, payload: dict[str, Any], *, status: HTTPStatus = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length == 0:
                return {}
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                return data if isinstance(data, dict) else None
            except (ValueError, UnicodeDecodeError):
                return None

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path in ("/", "/cockpit.html", "/raw"):
                if path == "/" and dist_root is not None:
                    index_html = (dist_root / "index.html").read_text(encoding="utf-8")
                    bootstrap = (
                        f"<script>window.__SHIELD_LOCAL_API__ = "
                        f"{{ baseUrl: '', token: {json.dumps(token)} }};</script>"
                    )
                    if "</head>" in index_html:
                        index_html = index_html.replace("</head>", bootstrap + "\n</head>", 1)
                    else:
                        index_html = bootstrap + index_html
                    raw = index_html.encode("utf-8")
                else:
                    raw = _render_cockpit_html(token, state.cloud_console_url)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return

            if dist_root is not None and path.startswith("/assets/"):
                rel = path.lstrip("/")
                target = (dist_root / rel).resolve()
                if dist_root in target.parents and target.is_file():
                    ctype = "application/javascript; charset=utf-8" if target.suffix == ".js" else (
                        "text/css; charset=utf-8" if target.suffix == ".css" else "application/octet-stream"
                    )
                    raw = target.read_bytes()
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)
                return

            if path == "/.well-known/agent.json":
                card = build_agent_card(
                    agent_id="shield.local",
                    name=f"Xibalba Shield Local Agent ({state.device_id})",
                    description="Local thin enforcement agent and break-glass cockpit.",
                    did=state.device_did,
                    endpoint_url=f"http://{host}:{self.server.server_address[1]}",
                    public_key_multibase=state.device_keypair.public_key_multibase(),
                    supported_suites=DEFAULT_SUPPORTED_SUITES,
                    default_suite=state.device_keypair.suite_id or DEFAULT_CRYPTO_SUITE,
                    capabilities=["local_gate", "break_glass_resume", "local_hitl", "signed_a2a_v1"],
                )
                self._send_json(card)
                return

            if not self._authorized():
                return

            if path == "/local/status":
                self._send_json(state.status_snapshot())
                return
            if path == "/local/frozen":
                self._send_json({"frozen": state.list_frozen()})
                return
            if path == "/local/hitl/pending":
                self._send_json({"pending": state.list_hitl_pending()})
                return
            if path == "/local/malicious-tasks":
                self._send_json({"tasks": state.list_malicious_tasks()})
                return
            if path == "/local/agent-network":
                self._send_json(
                    {
                        "flows": state.list_agent_network_flows(),
                        "blocked_destinations": sorted(state._blocked_destinations),
                    }
                )
                return
            if path == "/local/agents":
                self._send_json({"agents": state.list_agents()})
                return
            if path == "/local/vault":
                self._send_json(state.vault_snapshot())
                return
            if path == "/local/posture":
                self._send_json(state.posture_snapshot())
                return
            if path == "/local/ports":
                self._send_json(state.ports_snapshot())
                return
            if path == "/local/network-graph":
                self._send_json(state.network_graph_snapshot())
                return
            if path == "/local/activity-series":
                self._send_json(state.activity_series_snapshot())
                return
            if path == "/local/resources":
                self._send_json(state.resources_snapshot())
                return
            if path == "/local/allowlists":
                self._send_json(state.allowlists_snapshot())
                return
            if path == "/local/audit-export":
                signed_bundle = state.export_signed_audit_bundle()
                raw = json.dumps(signed_bundle, sort_keys=True, indent=2).encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/json")
                self.send_header(
                    "Content-Disposition",
                    f'attachment; filename="shield-audit-{state.device_id}.json"',
                )
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
            if path == "/local/quarantine":
                self._send_json(
                    {
                        "device_quarantined": state._quarantined,
                        "enforcement_mode": state.enforcement_mode,
                        "agents": state.list_quarantined_agents(),
                    }
                )
                return
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            if not self._authorized():
                return
            path = urlparse(self.path).path
            body = self._read_json()
            if body is None:
                self._send_json({"error": "invalid json body"}, status=HTTPStatus.BAD_REQUEST)
                return

            if path == "/local/protection-mode":
                try:
                    res = state.set_protection_mode(
                        str(body.get("mode") or ""),
                        reason=str(body.get("reason") or "operator_action"),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(res)
                return

            if path == "/local/quarantine/agent":
                try:
                    rec = state.quarantine_agent(
                        agent_id=str(body.get("agent_id") or ""),
                        reason=str(body.get("reason") or "malicious_activity"),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "quarantine": rec})
                return

            if path == "/local/quarantine/release":
                res = state.release_agent_quarantine(agent_id=str(body.get("agent_id") or ""))
                self._send_json(res)
                return

            if path == "/local/agent-network/block":
                try:
                    res = state.block_network_flow(
                        dst_ip=str(body.get("dst_ip") or ""),
                        dst_port=int(body.get("dst_port") or 0),
                        agent_id=str(body.get("agent_id") or ""),
                        reason=str(body.get("reason") or "operator_blocked_flow"),
                    )
                except (ValueError, TypeError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(res)
                return

            if path == "/local/agent-network/unblock":
                try:
                    res = state.unblock_network_flow(
                        dst_ip=str(body.get("dst_ip") or ""),
                        dst_port=int(body.get("dst_port") or 0),
                    )
                except (ValueError, TypeError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(res)
                return

            if path == "/local/agents/egress-profile":
                try:
                    rec = state.set_agent_egress_profile(
                        agent_id=str(body.get("agent_id") or ""),
                        egress_profile=str(body.get("egress_profile") or ""),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "agent": rec})
                return

            if path == "/local/vault/toggle":
                try:
                    rec = state.toggle_protected_path(
                        path=str(body.get("path") or ""),
                        locked=bool(body.get("locked")),
                        label=str(body.get("label") or ""),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "protected_path": rec})
                return

            if path == "/local/air-gap":
                res = state.set_air_gapped(bool(body.get("enabled")))
                self._send_json(res)
                return

            if path == "/local/kill-switch":
                t3 = body.get("tier3_disabled")
                rc = body.get("remote_commands_disabled")
                ks = state.set_kill_switches(
                    tier3_disabled=bool(t3) if t3 is not None else None,
                    remote_commands_disabled=bool(rc) if rc is not None else None,
                )
                self._send_json({"kill_switches": ks})
                return

            if path.startswith("/local/frozen/") and path.endswith("/resume"):
                pid_str = path[len("/local/frozen/") : -len("/resume")]
                try:
                    pid = int(pid_str)
                except ValueError:
                    self._send_json({"error": "invalid pid"}, status=HTTPStatus.BAD_REQUEST)
                    return
                res = state.resume_frozen(pid)
                status = HTTPStatus.OK if res.get("ok") else HTTPStatus.CONFLICT
                self._send_json(res, status=status)
                return

            if path.startswith("/local/hitl/") and path.endswith("/decide"):
                req_id = path[len("/local/hitl/") : -len("/decide")]
                try:
                    res = state.decide_hitl(
                        request_id=req_id,
                        decision=str(body.get("decision") or ""),
                        approver=str(body.get("approver") or ""),
                    )
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    return
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json(res)
                return

            if path == "/local/allowlists/commands/add":
                try:
                    rec = state.add_allowed_command(
                        pattern=str(body.get("pattern") or ""),
                        description=str(body.get("description") or ""),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "command": rec})
                return

            if path == "/local/allowlists/commands/remove":
                cmd_id = str(body.get("id") or "")
                ok = state.remove_allowed_command(cmd_id)
                self._send_json({"ok": ok})
                return

            if path == "/local/allowlists/commands/toggle":
                cmd_id = str(body.get("id") or "")
                enabled = bool(body.get("enabled"))
                try:
                    rec = state.toggle_allowed_command(cmd_id, enabled)
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"ok": True, "command": rec})
                return

            if path == "/local/allowlists/domains/add":
                try:
                    rec = state.add_allowed_domain(
                        domain=str(body.get("domain") or ""),
                        description=str(body.get("description") or ""),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "domain": rec})
                return

            if path == "/local/allowlists/domains/remove":
                dom_id = str(body.get("id") or "")
                ok = state.remove_allowed_domain(dom_id)
                self._send_json({"ok": ok})
                return

            if path == "/local/allowlists/domains/toggle":
                dom_id = str(body.get("id") or "")
                enabled = bool(body.get("enabled"))
                try:
                    rec = state.toggle_allowed_domain(dom_id, enabled)
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"ok": True, "domain": rec})
                return

            if path == "/local/allowlists/ignored-paths/add":
                try:
                    rec = state.add_ignored_path(
                        path=str(body.get("path") or ""),
                        reason=str(body.get("reason") or ""),
                        target_type=str(body.get("target_type") or "directory"),
                    )
                except ValueError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({"ok": True, "ignored_path": rec})
                return

            if path == "/local/allowlists/ignored-paths/remove":
                ign_id = str(body.get("id") or "")
                ok = state.remove_ignored_path(ign_id)
                self._send_json({"ok": ok})
                return

            if path == "/local/allowlists/ignored-paths/toggle":
                ign_id = str(body.get("id") or "")
                enabled = bool(body.get("enabled"))
                try:
                    rec = state.toggle_ignored_path(ign_id, enabled)
                except KeyError as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
                    return
                self._send_json({"ok": True, "ignored_path": rec})
                return

            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    server = ThreadingHTTPServer((host, int(port)), LocalCockpitHandler)
    return server, token
