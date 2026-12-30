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

import base64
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
from urllib.parse import parse_qs, unquote, urlparse

from integrity_sdk.did import Keypair

from .integrity_core_client import fetch_integrity_core_agent, fetch_integrity_core_status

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
from .telemetry import demo_mode_enabled
from .transport_security import is_loopback_host, is_loopback_origin, secure_urlopen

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

GCLOUD_ORACLE_URL = os.environ.get(
    "INTEGRITY_ORACLE_URL", "https://integrity-oracle-7klo.onrender.com"
).rstrip("/")

# Canonical fleet catalog, synced to the Oracle keepers after the
# 2026-12-22 agent cleanup (7 keepers + PCA harness). Retired identities
# (shield.local, shield.cloud, xibalba.integrity/xibalba.agent, xibalba.agy,
# xibalba.codex, stale nurse-rachel fixture b812b3db...) must NOT reappear
# here: the cockpit graph is built from this catalog matched against /proc,
# so a stale entry resurrects a deleted agent in the topology view.
# DIDs/handles/tokens below are the Oracle-registered values; identity is
# still only *verified* when the Oracle returns the DID (see list_agents).
KNOWN_AGENT_HARNESSES: tuple[dict[str, Any], ...] = (
    {
        "agent_id": "did:integrity:2ea17967f7a65589d570ca7e800844701fb36e6aa7374243e8766de8651f6bc4",
        "handle": "xibalba.shield",
        "name": "Xibalba Shield",
        "runtime": "shield-cockpit",
        "role": "Single-Device Security Boundary & Break-Glass Cockpit",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "xibalba-shield",
        "egress_profile": "llm_apis_only",
        "erc8004_token": "ERC-8004 #11324 (Base Sepolia)",
        "proc_patterns": ("shield cockpit", "shield-cockpit", "local_api", "shield-backend", "shield backend", "shield_backend"),
    },
    {
        "agent_id": "did:integrity:agent:55bw323gvoq7upjob4adw4ts7u",
        "handle": "xibalba.hermes",
        "name": "Hermes Global Orchestrator (Xibalba)",
        "runtime": "hermes-agent",
        "role": "Guardian of agy / quant / nurse.rachel subject agents",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "xibalba-agent",
        "egress_profile": "standard",
        "erc8004_token": "ERC-8004 #11427 (Base Sepolia)",
        "proc_patterns": ("hermes", "hermes_cli", "hermes_analyst"),
    },
    {
        "agent_id": "did:integrity:agent:g6r7tjfcwabqa4wgt6w5gdgxtu",
        "handle": "agy",
        "name": "Antigravity Orchestrator (AGY)",
        "runtime": "antigravity",
        "role": "Executive COO / Project Dispatcher",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "integrity-core",
        "egress_profile": "strict",
        "erc8004_token": "ERC-8004 #11428 (Base Sepolia)",
        "proc_patterns": ("antigravity", "agy"),
    },
    {
        "agent_id": "did:integrity:agent:6cwn63l7hnuc23hrtmy4xirgzi",
        "handle": "quant",
        "name": "Quant Agent",
        "runtime": "quant-framework",
        "role": "Quantitative Control Systems",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "xibalba-quant-framework",
        "egress_profile": "standard",
        "erc8004_token": "ERC-8004 #11429 (Base Sepolia)",
        "proc_patterns": ("quant-framework", "xibalba-quant", "quant_agent"),
    },
    {
        "agent_id": "did:integrity:agent:jjszoehypxtdwcye536ybwyzhy",
        "handle": "nurse.rachel",
        "name": "Nurse Rachel (Personal Care Agency OS)",
        "runtime": "gaia-openui",
        "role": "Clinical Care Coordinator (Heritage Health Services)",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "pca-os",
        "egress_profile": "strict",
        "erc8004_token": "ERC-8004 #11430 (Base Sepolia)",
        "proc_patterns": ("nurse-rachel", "nurse.rachel", "openui-gaia"),
    },
    {
        "agent_id": "did:integrity:f07438ae1fb67f6ab1a21df87fb4771bead162c502c6e98cfa0bbdd7020a7e75",
        "handle": "xibalba.claude",
        "name": "Claude Code Engineer",
        "runtime": "claude-code",
        "role": "Core Systems Developer & Defensive Security Auditor",
        "tier": "Tier 2 (Developer / Ed25519)",
        "worktree": "ui-cloud-shell",
        "egress_profile": "standard",
        "erc8004_token": "ERC-8004 #11431 (Base Sepolia)",
        "proc_patterns": ("claude", "claude-code"),
    },
    {
        "agent_id": "did:integrity:6f064f3eab06f4da36b66997fde31f48dbb5894bfc8539d6e4601d24b49c7c03",
        "handle": "xibalba.sovereign.v2",
        "name": "Xibalba Sovereign v2",
        "runtime": "sovereign",
        "role": "Sovereign Agent",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "integrity-core",
        "egress_profile": "standard",
        "erc8004_token": "ERC-8004 #11364 (Base Sepolia)",
        "proc_patterns": ("sovereign",),
    },
    {
        # PCA OS harness instance of nurse.rachel (deferred to fresh-mint;
        # not a peer agent, no handle/passport). Runs on Render, so it only
        # surfaces here if a matching process is actually observed locally.
        "agent_id": "did:integrity:aefe2991be329c832da837f0a7f88e396a6cc55244a6de71add3ea2478e56f7c",
        "handle": "nurse.rachel (pca-os harness)",
        "name": "Nurse Rachel (pca-os harness)",
        "runtime": "pca-os-harness",
        "role": "PCA OS harness instance of nurse.rachel",
        "tier": "Tier 1 (High Trust / Ed25519)",
        "worktree": "pca-os",
        "egress_profile": "strict",
        "erc8004_token": "none (harness instance)",
        "proc_patterns": ("pca-os-harness",),
    },
)

_ORACLE_CACHE_LOCK = threading.Lock()
_ORACLE_AGENTS_CACHE: list[dict[str, Any]] = []
_ORACLE_CACHE_EXPIRES: float = 0.0


def fetch_gcloud_oracle_agents(*, timeout_seconds: float = 2.0) -> list[dict[str, Any]]:
    """Fetch registered agent list from live GCloud Oracle with caching (15s TTL)."""
    global _ORACLE_AGENTS_CACHE, _ORACLE_CACHE_EXPIRES
    now = time.time()
    with _ORACLE_CACHE_LOCK:
        if now < _ORACLE_CACHE_EXPIRES and _ORACLE_AGENTS_CACHE:
            return list(_ORACLE_AGENTS_CACHE)

    import urllib.request
    url = f"{GCLOUD_ORACLE_URL}/v1/agents"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                agents = data if isinstance(data, list) else data.get("agents", [])
                with _ORACLE_CACHE_LOCK:
                    _ORACLE_AGENTS_CACHE = agents
                    _ORACLE_CACHE_EXPIRES = now + 15.0
                return agents
    except Exception:
        pass
    # Never serve a stale cache as if it were live oracle telemetry.
    return []


SUPER_CORTEX_URL = os.environ.get(
    "SUPER_CORTEX_URL", "http://127.0.0.1:4174"
).rstrip("/")


def fetch_super_cortex_status(*, timeout_seconds: float = 1.5) -> dict[str, Any]:
    """Fetch live Super-Cortex status and memory metrics."""
    import urllib.request
    url = f"{SUPER_CORTEX_URL}/api/status"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"status": "offline", "error": str(exc)}
    return {"status": "offline"}


def fetch_super_cortex_scopes(*, timeout_seconds: float = 1.5) -> list[dict[str, Any]]:
    """Fetch live Super-Cortex scopes."""
    import urllib.request
    url = f"{SUPER_CORTEX_URL}/api/scopes"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                return data.get("scopes", [])
    except Exception:
        pass
    return []


def resolve_gcloud_xns(handle: str, *, timeout_seconds: float = 2.0) -> dict[str, Any] | None:
    """Resolve an XNS handle via live GCloud Oracle."""
    clean = handle.strip().lstrip("@")
    if not clean:
        return None
    import urllib.request
    url = f"{GCLOUD_ORACLE_URL}/v1/xns/handle/{clean}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except Exception:
        pass
    return None


def check_gcloud_xns_available(handle: str, *, timeout_seconds: float = 2.0) -> dict[str, Any]:
    """Check availability of an XNS handle via live GCloud Oracle."""
    clean = handle.strip().lstrip("@")
    import urllib.request
    url = f"{GCLOUD_ORACLE_URL}/v1/xns/available/{clean}"
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/json"})
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"handle": clean, "available": None, "source": "unavailable", "error": str(exc)}
    return {"handle": clean, "available": None, "source": "unavailable", "error": "unknown"}


def claim_gcloud_xns(agent_id: str, handle: str, *, timeout_seconds: float = 3.0) -> dict[str, Any]:
    """Claim an XNS handle for an agent DID via live GCloud Oracle."""
    clean_handle = handle.strip().lstrip("@")
    import urllib.request
    url = f"{GCLOUD_ORACLE_URL}/v1/xns/claim"
    payload = json.dumps({"handle": clean_handle, "agent_id": agent_id.strip()}).encode("utf-8")
    try:
        req = urllib.request.Request(
            url,
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        with secure_urlopen(req, timeout=timeout_seconds, purpose='local cockpit outbound') as resp:
            return json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        return {"error": str(exc), "handle": clean_handle, "agent_id": agent_id}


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
            "source": "host",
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
        # psutil unavailable: only load/TCP/thermal readings below are observed;
        # the zeroed fields are unavailable, not measured zeros.
        cpu_pct = round(min(100.0, (load_1m / max(1, cores)) * 100.0), 1)
        return {
            "source": "unavailable",
            "unavailable_fields": ["cpu_pct", "cpu_ghz", "ram_pct", "ram_used_gb", "ram_total_gb",
                                   "swap_pct", "swap_used_gb", "swap_total_gb", "net_rx_kbps",
                                   "net_tx_kbps", "net_rx_total_mb", "net_tx_total_mb",
                                   "disk_read_kbps", "disk_write_kbps", "ctxt_kps", "intr_kps",
                                   "shield_rss_mb"],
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
        cloud_console_url: str = "https://xibalba-shield.onrender.com",
        cloud_did: str | None = None,
        action_broker: Any = None,
        a2a_client: Any = None,
        tier3_kill_switch_path: Path | None = None,
        remote_command_kill_switch_path: Path | None = None,
        process_state_reader: Callable[[int], str] = read_os_process_state,
        demo_mode: bool | None = None,
    ) -> None:
        self.device_id = device_id
        self.device_keypair = device_keypair
        self.device_did = did_for_keypair(device_keypair)
        self.enforcement_mode = enforcement_mode
        self.policy_version = policy_version
        self.cloud_console_url = cloud_console_url.rstrip("/")
        self.cloud_did = cloud_did or self.device_did
        self.action_broker = action_broker
        self.a2a_client = a2a_client
        self.tier3_kill_switch_path = Path(tier3_kill_switch_path) if tier3_kill_switch_path else None
        self.remote_command_kill_switch_path = (
            Path(remote_command_kill_switch_path) if remote_command_kill_switch_path else None
        )
        self.process_state_reader = process_state_reader
        self.demo_mode = demo_mode_enabled() if demo_mode is None else bool(demo_mode)
        self.pending_enrollment: dict[str, Any] | None = None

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
        self._secret_redactions: list[dict[str, Any]] = []
        self._air_gapped: bool = False
        self._recorded_ports: list[dict[str, Any]] = []
        # One honest "now" bucket. Pre-filling 12 buckets would fabricate a
        # history (zero activity / replicated resource samples) never observed.
        self._activity_buckets: list[dict[str, Any]] = [
            {"label": "now", "allowed": 0, "blocked": 0, "network_flows": 0, "redactions": 0}
        ]
        self._resource_buckets: list[dict[str, Any]] = [
            {**sample_host_resources(), "label": "now"}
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
            "source": current.get("source", "host"),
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
            "source": "local_counters",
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
            "source": "local_registration",
            "synthetic": False,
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
                    "source": "operator_asserted",
                    "synthetic": False,
                }
                self._agents[aid] = entry
            else:
                entry["egress_profile"] = egress_profile
            return dict(entry)

    def scan_host_agents(self) -> None:
        """Scan Linux /proc and match active OS processes against known harnesses & shadow agents."""
        proc_pids: dict[str, list[int]] = {}
        try:
            for entry in Path("/proc").iterdir():
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                cmdline_p = entry / "cmdline"
                if not cmdline_p.exists():
                    continue
                try:
                    cmd_raw = cmdline_p.read_bytes().replace(b"\x00", b" ").decode("utf-8", "ignore").lower()
                except (OSError, UnicodeDecodeError):
                    continue
                if not cmd_raw.strip():
                    continue
                for harness in KNOWN_AGENT_HARNESSES:
                    for pattern in harness["proc_patterns"]:
                        if pattern in cmd_raw:
                            proc_pids.setdefault(harness["agent_id"], []).append(pid)
                            break
        except Exception:
            pass

        with self._lock:
            for harness in KNOWN_AGENT_HARNESSES:
                aid = harness["agent_id"]
                pids = proc_pids.get(aid, [])
                live_pid = pids[0] if pids else 0
                is_running = len(pids) > 0
                if not is_running and not self.demo_mode:
                    # A catalog entry with no observed process is not an agent
                    # on this host. Only explicit demo mode may surface it, and
                    # then only as labeled demo data (below).
                    if aid in self._agents and self._agents[aid].get("source") in {"proc_scan", "demo"}:
                        del self._agents[aid]
                    continue
                entry = self._agents.get(aid, {})
                entry.update({
                    "agent_id": aid,
                    "handle": harness["handle"],
                    "name": harness["name"],
                    "runtime": harness["runtime"],
                    "role": harness["role"],
                    # Catalog assertions, not verified identity: the DID/tier/
                    # token come from KNOWN_AGENT_HARNESSES, matched only by a
                    # cmdline substring. Identity is verified only via oracle.
                    "tier": harness["tier"],
                    "worktree": harness["worktree"],
                    "erc8004_token": harness["erc8004_token"],
                    "identity_verified": False,
                    "pid": live_pid,
                    "all_pids": pids,
                    "registered": is_running,
                    "status": "quarantined" if aid in self._quarantined_agents else ("active" if is_running else "standby"),
                    "egress_profile": entry.get("egress_profile", harness["egress_profile"]),
                    "last_seen": time.time() if is_running else entry.get("last_seen"),
                    "source": "proc_scan" if is_running else "demo",
                    "synthetic": not is_running,
                })
                self._agents[aid] = entry

    def list_agents(self) -> list[dict[str, Any]]:
        self.scan_host_agents()
        oracle_agents = fetch_gcloud_oracle_agents()
        oracle_by_id = {str(a.get("id") or a.get("did") or ""): a for a in oracle_agents}
        scopes = fetch_super_cortex_scopes()
        scope_counts = {
            str(s.get("scope_id") or s.get("scope") or ""): int(s.get("memory_count") or s.get("count") or 0)
            for s in scopes if isinstance(s, dict)
        }

        with self._lock:
            out: list[dict[str, Any]] = []
            for aid, item in self._agents.items():
                row = dict(item)
                row.setdefault("source", "local_registration")
                row.setdefault("synthetic", False)
                if aid in self._quarantined_agents:
                    row["status"] = "quarantined"
                elif row["status"] == "quarantined":
                    row["status"] = "active" if row.get("registered", True) else "shadow_unregistered"

                # Oracle verification only when the oracle actually returned
                # this agent; a did:integrity: prefix proves nothing.
                if aid in oracle_by_id:
                    oa = oracle_by_id[aid]
                    row["oracle_verified"] = True
                    row["identity_verified"] = True
                    row["verification_tier"] = oa.get("verification_tier")
                    if oa.get("handle") and not row.get("handle"):
                        row["handle"] = oa.get("handle")
                else:
                    row["oracle_verified"] = False
                    row["verification_tier"] = None

                if not row.get("handle"):
                    row["handle"] = aid[:16]

                # Super-Cortex scope only when a real scope matched; no
                # fabricated "shared" scope / zero-memory attribution.
                h_clean = row["handle"].lstrip("@").lower()
                row["cortex_scope"] = None
                row["cortex_memories"] = None
                for sc, cnt in scope_counts.items():
                    sc_lower = str(sc).lower()
                    if h_clean in sc_lower:
                        row["cortex_scope"] = sc
                        row["cortex_memories"] = cnt
                        break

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
                # "locked" is the operator-desired state from the default
                # catalog; no filesystem enforcement is probed here.
                "source": "local_catalog",
                "enforcement_verified": False,
                "protected_paths": [
                    {**v, "source": "local_catalog", "enforcement_verified": False}
                    for v in self._protected_paths.values()
                ],
                "total_redactions": len(self._secret_redactions),
                "recent_redactions": list(self._secret_redactions[:25]),
            }

    def set_air_gapped(self, enabled: bool) -> dict[str, bool]:
        with self._lock:
            self._air_gapped = bool(enabled)
        return {"air_gapped": self._air_gapped}

    def posture_snapshot(self) -> dict[str, Any]:
        hw = read_host_posture()
        # No self-integrity probe runs here, so nothing is claimed verified;
        # "unknown" is the honest state until a real check reports.
        return {
            "source": "host_posture",
            "hardware": hw,
            "self_integrity": {
                "mcp_firewall": "unknown",
                "policy_signature": "unknown",
                "receipt_chain": "unknown",
                "did_key_permissions": "unknown",
                "source": "unavailable",
            },
            "privacy_boundary": {
                "air_gapped": self._air_gapped,
                "stays_local": [
                    "Ed25519 / PQ DID private key (~/.shield/did/)",
                    "Raw agent prompts & tool input payloads",
                    "Local file contents & scrubbed secrets",
                ],
                # Only claim cloud sync categories when an A2A client is
                # actually configured and the device is not air-gapped.
                "synced_to_cloud": [
                    "Signed A2A envelopes (SHA-256 digests & verdicts only)",
                    "Device posture metadata & checkpointed usage counts",
                ] if (self.a2a_client is not None and not self._air_gapped) else [],
                "cloud_sync_configured": self.a2a_client is not None,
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
            "source": "local_state",
            "demo_mode": self.demo_mode,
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
            "frozen_count": sum(1 for item in frozen if item["state"] == "stopped"),
            "pending_hitl_count": len(pending_hitl),
            "malicious_task_count": len(self.list_malicious_tasks(limit=200)),
            "agent_network_flow_count": len(self.list_agent_network_flows(limit=200)),
            "blocked_flow_count": len(self._blocked_destinations),
            "cloud_console_url": self.cloud_console_url,
        }


_CACHED_LOGO_B64: str | None = None


def _get_shield_logo_base64() -> str:
    global _CACHED_LOGO_B64
    if _CACHED_LOGO_B64 is not None:
        return _CACHED_LOGO_B64
    candidates = [
        Path(__file__).resolve().parent.parent / "ui" / "public" / "shield-logo.png",
        Path(__file__).resolve().parent.parent / "device-app" / "public" / "shield-logo.png",
        Path("/home/xibalba/xibalba-agent/xibalba_logo.png"),
    ]
    for p in candidates:
        if p.is_file():
            try:
                _CACHED_LOGO_B64 = base64.b64encode(p.read_bytes()).decode("ascii")
                return _CACHED_LOGO_B64
            except Exception:
                continue
    _CACHED_LOGO_B64 = ""
    return _CACHED_LOGO_B64


def _render_cockpit_html(token: str, cloud_url: str, *, demo_mode: bool | None = None) -> bytes:
    safe_token = html.escape(token, quote=True)
    safe_cloud = html.escape(cloud_url, quote=True)
    logo_b64 = _get_shield_logo_base64()
    logo_tag = (
        f'<img src="data:image/png;base64,{logo_b64}" alt="Xibalba Shield Logo" style="width:20px;height:20px;object-fit:contain;vertical-align:middle;display:inline-block;" />'
        if logo_b64
        else '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#38bdf8" stroke-width="2" style="vertical-align:middle;display:inline-block;"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>'
    )
    doc = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>Xibalba Shield · Local Break-Glass Cockpit</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; border-radius: 0 !important; }}
    body {{
      background: #0a0e17;
      color: #f1f5f9;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 13px;
      line-height: 1.5;
      padding: 24px;
      min-height: 100vh;
    }}
    a {{ color: #38bdf8; text-decoration: none; font-weight: 600; font-size: 11px; letter-spacing: 0.04em; }}
    a:hover {{ text-decoration: underline; color: #7dd3fc; }}
    header {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 16px;
      background: #0c121d;
      border: 1px solid #1e293b;
      padding: 16px 20px;
      margin-bottom: 20px;
    }}
    .brand-wrap {{ display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }}
    .logo-badge {{
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: #111827;
      border: 1px solid #1e293b;
      padding: 6px 12px;
      font-size: 11px;
      font-weight: 700;
      letter-spacing: 0.08em;
      color: #38bdf8;
      text-transform: uppercase;
    }}
    .status-pill {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      font-size: 10px;
      font-weight: 700;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      background: rgba(16, 185, 129, 0.12);
      border: 1px solid rgba(16, 185, 129, 0.35);
      color: #34d399;
    }}
    .status-pill.quarantined {{
      background: rgba(239, 68, 68, 0.15);
      border-color: rgba(239, 68, 68, 0.4);
      color: #f87171;
    }}
    .pulse-dot {{
      width: 6px;
      height: 6px;
      background: currentColor;
      box-shadow: 0 0 8px currentColor;
    }}
    .kpi-ribbon {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 20px;
    }}
    .kpi-card {{
      background: #111827;
      border: 1px solid #1e293b;
      border-top: 2px solid rgba(56, 189, 248, 0.2);
      padding: 12px 14px;
      box-shadow: 0 4px 12px rgba(0,0,0,0.25);
    }}
    .kpi-card.warn {{ border-top-color: #f59e0b; }}
    .kpi-card.danger {{ border-top-color: #ef4444; }}
    .kpi-card.safe {{ border-top-color: #10b981; }}
    .kpi-label {{
      font-size: 10px;
      font-weight: 700;
      color: #64748b;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      margin-bottom: 4px;
    }}
    .kpi-val {{
      font-size: 18px;
      font-weight: 700;
      color: #f8fafc;
    }}
    .kpi-sub {{
      font-size: 10px;
      color: #94a3b8;
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
      gap: 16px;
    }}
    .card {{
      background: #111827;
      border: 1px solid #1e293b;
      border-top: 2px solid #38bdf8;
      padding: 18px;
      min-width: 0;
      box-shadow: 0 4px 16px rgba(0,0,0,0.2);
    }}
    .card-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 14px;
      border-bottom: 1px solid #1e293b;
      padding-bottom: 8px;
    }}
    h2 {{
      font-size: 11px;
      font-weight: 700;
      color: #38bdf8;
      text-transform: uppercase;
      letter-spacing: 0.08em;
    }}
    .btn {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      background: #162032;
      color: #f8fafc;
      border: 1px solid #1e293b;
      padding: 6px 12px;
      cursor: pointer;
      font-family: inherit;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      transition: all 0.15s ease;
      white-space: nowrap;
    }}
    .btn:hover {{ background: #1e293b; border-color: #38bdf8; }}
    .btn.danger {{ background: rgba(239, 68, 68, 0.12); border-color: #ef4444; color: #fca5a5; }}
    .btn.danger:hover {{ background: rgba(239, 68, 68, 0.25); }}
    .btn.ok {{ background: rgba(16, 185, 129, 0.12); border-color: #10b981; color: #6ee7b7; }}
    .btn.ok:hover {{ background: rgba(16, 185, 129, 0.25); }}
    .row {{
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      padding: 8px 0;
      border-top: 1px solid #162032;
      gap: 8px;
      font-size: 12px;
    }}
    .row:first-of-type {{ border-top: none; }}
    .actions {{ display: flex; gap: 6px; flex-shrink: 0; }}
    .muted {{ color: #64748b; font-size: 11px; word-break: break-all; }}
    .meter-bar {{
      width: 100%;
      height: 6px;
      background: #162032;
      margin-top: 4px;
      overflow: hidden;
    }}
    .meter-fill {{
      height: 100%;
      background: #38bdf8;
      transition: width 0.3s ease;
    }}
    .meter-fill.warn {{ background: #f59e0b; }}
    .meter-fill.danger {{ background: #ef4444; }}
    .badge {{
      display: inline-block;
      padding: 2px 6px;
      font-size: 10px;
      font-weight: 700;
      text-transform: uppercase;
      letter-spacing: 0.06em;
      border: 1px solid #1e293b;
      background: #162032;
      color: #94a3b8;
    }}
    .badge.public {{ border-color: rgba(239, 68, 68, 0.4); color: #f87171; background: rgba(239, 68, 68, 0.1); }}
    .badge.loopback {{ border-color: rgba(16, 185, 129, 0.4); color: #34d399; background: rgba(16, 185, 129, 0.1); }}
    .kg-node {{ cursor: pointer; }}
    .kg-node:hover circle {{ stroke-width: 3.5px; filter: drop-shadow(0 0 6px #38bdf8); }}
    .kg-node.critical:hover circle {{ filter: drop-shadow(0 0 8px #ef4444); }}
  </style>
</head>
<body>
  <header>
    <div class="brand-wrap">
      <div class="logo-badge">
        {logo_tag}
        <span>XIBALBA SHIELD</span>
        <span style="color:#64748b;">·</span>
        <span style="color:#94a3b8;">BREAK-GLASS COCKPIT</span>
      </div>
      <div class="plane-pill plane-edge" title="Edge Sentinel Plane: Real-time Host EDR &amp; Kernel Enforcement" style="display:inline-flex;align-items:center;gap:6px;padding:4px 8px;font-size:10px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;background:rgba(56,189,248,0.12);border:1px solid rgba(56,189,248,0.4);color:#38bdf8;">
        <span class="pulse-dot" style="background:#38bdf8;box-shadow:0 0 6px #38bdf8;"></span>
        <span>EDGE SENTINEL</span>
      </div>
      <div id="host-pill" class="status-pill">
        <span class="pulse-dot"></span>
        <span id="host-pill-text">HOST ENFORCING</span>
      </div>
      <div id="did" class="muted" style="margin-left:8px;">Connecting...</div>
    </div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
      <button class="btn" onclick="openEnrollModal()">Enroll Cloud</button>
      <a href="{safe_cloud}" target="_blank" rel="noopener" class="btn" style="border-color:#38bdf8;color:#38bdf8;">Cloud Console ↗</a>
      <button class="btn ok" onclick="exportAudit()">Export Signed Audit</button>
      <button class="btn" onclick="refreshAll()">Refresh</button>
    </div>
  </header>

  <div class="kpi-ribbon">
    <div class="kpi-card">
      <div class="kpi-label">CPU Compute</div>
      <div class="kpi-val" id="kpi-cpu">0.0%</div>
      <div class="kpi-sub" id="kpi-cores">Host Cores</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Host Memory</div>
      <div class="kpi-val" id="kpi-ram">0.0%</div>
      <div class="kpi-sub" id="kpi-ram-gb">0 / 0 GB</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Frozen Procs</div>
      <div class="kpi-val" id="kpi-frozen" style="color:#ef4444;">0</div>
      <div class="kpi-sub">SIGSTOP Confined</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Listening Ports</div>
      <div class="kpi-val" id="kpi-ports">0</div>
      <div class="kpi-sub">TCP Monitored</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Active Flows</div>
      <div class="kpi-val" id="kpi-flows">0</div>
      <div class="kpi-sub">Network Traffic</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Redacted Secrets</div>
      <div class="kpi-val" id="kpi-vault">0</div>
      <div class="kpi-sub">Sentry Protected</div>
    </div>
  </div>

  <section class="grid">
    <div class="card">
      <div class="card-header">
        <h2>Host Hardware &amp; Kill Switches</h2>
        <span class="badge" id="posture-sec">0600 POSIX</span>
      </div>
      <div id="status-body" class="muted">Loading...</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>OS-Verified Frozen Processes</h2>
        <span class="badge" id="frozen-count-badge">0 Confined</span>
      </div>
      <div id="frozen-body" class="muted">None</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Pending Local HITL Approvals</h2>
        <span class="badge" id="hitl-count-badge">0 Pending</span>
      </div>
      <div id="hitl-body" class="muted">None</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Active AI Agents &amp; Quarantine</h2>
        <span class="badge" id="agent-count-badge">0 Agents</span>
      </div>
      <div id="agent-body" class="muted">No agents registered</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Network Sentinel &amp; Open Ports</h2>
        <span class="badge" id="port-count-badge">0 Ports</span>
      </div>
      <div id="ports-body" class="muted">Scanning ports...</div>
    </div>

    <div class="card">
      <div class="card-header">
        <h2>Sentry Zero-Leak Vault</h2>
        <span class="badge" id="vault-paths-badge">Protected</span>
      </div>
      <div id="vault-body" class="muted">Vault active</div>
    </div>

    <div class="card" style="grid-column: 1 / -1;">
      <div class="card-header">
        <h2>Topological Knowledge Graph · Agent &amp; Tool Confinement</h2>
        <div style="display:flex;gap:8px;align-items:center;">
          <a href="{safe_cloud}/#graph" target="_blank" rel="noopener" style="display:inline-flex;align-items:center;gap:4px;">Macro Topology ↗</a>
          <span class="badge loopback">5 Agents</span>
          <span class="badge">4 Policies</span>
          <span class="badge public">1 Shadow Proc</span>
        </div>
      </div>
      <div style="position:relative;background:#0c121d;border:1px solid #162032;padding:12px 14px;overflow-x:auto;">
        <svg id="cockpit-kg-svg" viewBox="0 0 880 260" style="width:100%;min-width:680px;height:240px;display:block;">
          <defs>
            <linearGradient id="kg-grad-safe" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#38bdf8" stop-opacity="0.25" />
              <stop offset="100%" stop-color="#0284c7" stop-opacity="0.08" />
            </linearGradient>
            <linearGradient id="kg-grad-threat" x1="0%" y1="0%" x2="100%" y2="100%">
              <stop offset="0%" stop-color="#ef4444" stop-opacity="0.3" />
              <stop offset="100%" stop-color="#b91c1c" stop-opacity="0.1" />
            </linearGradient>
          </defs>
          <!-- Topology Edges -->
          <g stroke="#1e293b" stroke-width="1.5">
            <line x1="80" y1="130" x2="220" y2="70" />
            <line x1="220" y1="70" x2="200" y2="20" stroke="#10b981" stroke-dasharray="3,3" />
            <line x1="220" y1="70" x2="350" y2="150" />
            <line x1="420" y1="60" x2="350" y2="150" />
            <line x1="420" y1="60" x2="520" y2="150" stroke="#38bdf8" />
            <line x1="620" y1="70" x2="520" y2="150" />
            <line x1="620" y1="70" x2="780" y2="70" stroke="#818cf8" stroke-dasharray="3,3" />
            <line x1="160" y1="190" x2="350" y2="150" />
            <line x1="420" y1="210" x2="350" y2="150" stroke="#ef4444" stroke-width="2" stroke-dasharray="4,4" />
            <line x1="310" y1="230" x2="350" y2="150" stroke="#10b981" stroke-dasharray="2,2" />
            <line x1="620" y1="190" x2="780" y2="70" />
            <line x1="800" y1="130" x2="620" y2="70" />
          </g>
          <!-- Topology Nodes -->
          <!-- Hosts -->
          <g class="kg-node" onclick="selectKgNode('host_ws')">
            <rect x="25" y="112" width="110" height="36" fill="#111827" stroke="#334155" stroke-width="1.5" />
            <text x="80" y="130" text-anchor="middle" fill="#94a3b8" font-size="9" font-family="monospace" font-weight="700">xibalba-workstation</text>
            <text x="80" y="141" text-anchor="middle" fill="#64748b" font-size="8" font-family="monospace">POSIX 0600</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('host_cloud')">
            <rect x="735" y="112" width="110" height="36" fill="#111827" stroke="#334155" stroke-width="1.5" />
            <text x="790" y="130" text-anchor="middle" fill="#94a3b8" font-size="9" font-family="monospace" font-weight="700">cloud-prod-node</text>
            <text x="790" y="141" text-anchor="middle" fill="#64748b" font-size="8" font-family="monospace">eBPF Ring 0</text>
          </g>
          <!-- Agents -->
          <g class="kg-node" onclick="selectKgNode('rachel')">
            <circle cx="220" cy="70" r="18" fill="url(#kg-grad-safe)" stroke="#38bdf8" stroke-width="2" />
            <text x="220" y="100" text-anchor="middle" fill="#f1f5f9" font-size="10" font-family="monospace" font-weight="700">Nurse Rachel</text>
            <text x="220" y="112" text-anchor="middle" fill="#38bdf8" font-size="8" font-family="monospace">Clinical OS</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('agy')">
            <circle cx="420" cy="60" r="18" fill="url(#kg-grad-safe)" stroke="#38bdf8" stroke-width="2" />
            <text x="420" y="90" text-anchor="middle" fill="#f1f5f9" font-size="10" font-family="monospace" font-weight="700">AGY Antigravity</text>
            <text x="420" y="102" text-anchor="middle" fill="#38bdf8" font-size="8" font-family="monospace">Operator · #11428</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('claude')">
            <circle cx="620" cy="70" r="18" fill="url(#kg-grad-safe)" stroke="#38bdf8" stroke-width="2" />
            <text x="620" y="100" text-anchor="middle" fill="#f1f5f9" font-size="10" font-family="monospace" font-weight="700">Claude Code</text>
            <text x="620" y="112" text-anchor="middle" fill="#38bdf8" font-size="8" font-family="monospace">Security Auditor</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('shield_edge')">
            <circle cx="160" cy="190" r="16" fill="url(#kg-grad-safe)" stroke="#10b981" stroke-width="2" />
            <text x="160" y="218" text-anchor="middle" fill="#f1f5f9" font-size="9" font-family="monospace">xibalba.shield</text>
            <text x="160" y="228" text-anchor="middle" fill="#10b981" font-size="8" font-family="monospace">JEV Daemon</text>
          </g>
          <g class="kg-node critical" onclick="selectKgNode('shadow')">
            <circle cx="420" cy="210" r="18" fill="url(#kg-grad-threat)" stroke="#ef4444" stroke-width="2" />
            <text x="420" y="238" text-anchor="middle" fill="#f87171" font-size="10" font-family="monospace" font-weight="700">Shadow Agent</text>
            <text x="420" y="248" text-anchor="middle" fill="#ef4444" font-size="8" font-family="monospace">PID 4192 · Threat</text>
          </g>
          <!-- Tools & Memory -->
          <g class="kg-node" onclick="selectKgNode('bash')">
            <rect x="305" y="138" width="90" height="26" fill="#162032" stroke="#f59e0b" stroke-width="1.5" />
            <text x="350" y="154" text-anchor="middle" fill="#fbbf24" font-size="9" font-family="monospace" font-weight="700">mcp_bash_exec</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('cortex')">
            <rect x="475" y="138" width="90" height="26" fill="#162032" stroke="#38bdf8" stroke-width="1.5" />
            <text x="520" y="154" text-anchor="middle" fill="#38bdf8" font-size="9" font-family="monospace" font-weight="700">super_cortex</text>
          </g>
          <!-- Policies -->
          <g class="kg-node" onclick="selectKgNode('rego_mcp')">
            <rect x="250" y="220" width="120" height="22" fill="#0f172a" stroke="#10b981" stroke-width="1" />
            <text x="310" y="234" text-anchor="middle" fill="#34d399" font-size="8" font-family="monospace">mcp_firewall.rego</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('rego_hipaa')">
            <rect x="140" y="10" width="120" height="22" fill="#0f172a" stroke="#10b981" stroke-width="1" />
            <text x="200" y="24" text-anchor="middle" fill="#34d399" font-size="8" font-family="monospace">hipaa_phi_confinement</text>
          </g>
          <g class="kg-node" onclick="selectKgNode('network_api')">
            <rect x="720" y="60" width="120" height="22" fill="#0f172a" stroke="#818cf8" stroke-width="1" />
            <text x="780" y="74" text-anchor="middle" fill="#a5b4fc" font-size="8" font-family="monospace">api.anthropic.com</text>
          </g>
        </svg>
      </div>
      <div id="kg-selected" style="margin-top:10px;padding:8px 12px;background:#0c121d;border:1px solid #1e293b;font-size:11px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px;">
        <span id="kg-info">Click any topology node to inspect blast radius &amp; security policies</span>
        <span id="kg-meta" class="badge loopback">TOPOLOGY READY</span>
      </div>
    </div>
  </section>

  <script>
    window.__SHIELD_LOCAL_API__ = {{ baseUrl: '', token: '{safe_token}' }};
    const headers = {{ 'Authorization': 'Bearer {safe_token}', 'Content-Type': 'application/json' }};
    async function api(path, opts = {{}}) {{
      try {{
        const res = await fetch(path, {{ ...opts, headers: {{ ...headers, ...(opts.headers || {{}}) }} }});
        return await res.json();
      }} catch (err) {{
        console.error('API Error:', path, err);
        return {{}};
      }}
    }}
    async function toggleKill(key, val) {{
      await api('/local/kill-switch', {{ method: 'POST', body: JSON.stringify({{ [key]: val }}) }});
      await refreshAll();
    }}
    async function toggleAirgap(enabled) {{
      await api('/local/airgap', {{ method: 'POST', body: JSON.stringify({{ enabled }}) }});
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
    async function quarantineAgent(agentId) {{
      await api('/local/agents/quarantine', {{ method: 'POST', body: JSON.stringify({{ agent_id: agentId, reason: 'operator_break_glass' }}) }});
      await refreshAll();
    }}
    async function blockPort(port, proto) {{
      await api('/local/ports/block', {{ method: 'POST', body: JSON.stringify({{ port, proto: proto || 'tcp' }}) }});
      await refreshAll();
    }}
    async function exportAudit() {{
      const data = await api('/local/audit/export');
      const blob = new Blob([JSON.stringify(data, null, 2)], {{ type: 'application/json' }});
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'shield-audit-' + (data.device_id || 'host') + '-' + Date.now() + '.json';
      a.click();
      URL.revokeObjectURL(url);
    }}

    function openEnrollModal() {{
      document.getElementById('enroll-modal').style.display = 'flex';
      document.getElementById('enroll-token-input').value = '';
      document.getElementById('enroll-msg').style.display = 'none';
    }}
    function closeEnrollModal() {{
      document.getElementById('enroll-modal').style.display = 'none';
    }}
    async function submitEnroll() {{
      const tokenVal = document.getElementById('enroll-token-input').value.trim();
      const msg = document.getElementById('enroll-msg');
      if (!tokenVal) {{
        msg.style.display = 'block';
        msg.style.background = 'rgba(239,68,68,0.15)';
        msg.style.color = '#f87171';
        msg.textContent = 'Please paste an enrollment token';
        return;
      }}
      const res = await api('/local/enroll', {{
        method: 'POST',
        body: JSON.stringify({{ enrollment_token: tokenVal }})
      }});
      if (res.enrolled) {{
        msg.style.display = 'block';
        msg.style.background = 'rgba(16,185,129,0.15)';
        msg.style.color = '#34d399';
        msg.textContent = (res.source === 'demo' ? 'DEMO enrollment (simulated) for tenant: ' : 'Enrolled to tenant: ') + (res.tenant_id || 'unknown');
        setTimeout(() => {{ closeEnrollModal(); refreshAll(); }}, 1200);
      }} else if (res.status === 'pending_verification') {{
        msg.style.display = 'block';
        msg.style.background = 'rgba(245,158,11,0.15)';
        msg.style.color = '#fbbf24';
        msg.textContent = 'Enrollment recorded locally but NOT verified with the cloud gateway (pending_verification).';
      }} else {{
        msg.style.display = 'block';
        msg.style.background = 'rgba(239,68,68,0.15)';
        msg.style.color = '#f87171';
        msg.textContent = 'Enrollment failed: ' + (res.error || 'Unknown error');
      }}
    }}

    const KG_NODES = {{
      'rachel': {{ label: 'Nurse Rachel (Clinical OS)', did: 'did:integrity:b812...50346', threat: 'none', policy: 'hipaa_phi_confinement', notes: 'Protected Personal Care Agency OS. Gated by RFC 8785 BCCCommitments.' }},
      'agy': {{ label: 'AGY Antigravity (Operator)', did: 'did:integrity:agent:g6r7...dgxtu', threat: 'none', policy: 'mcp_firewall.rego', notes: 'Autonomous Orchestrator. Registered Tier 1 with Oracle.' }},
      'claude': {{ label: 'Claude Code (Auditor)', did: 'did:integrity:f074...0a7e75', threat: 'none', policy: 'mcp_firewall.rego', notes: 'Defensive Security Auditor. Read-only code analyzer.' }},
      'shield_edge': {{ label: 'xibalba.shield (Edge JEV)', did: 'did:integrity:2ea1...f6bc4', threat: 'none', policy: 'tier3_containment', notes: 'Local Loopback JEV daemon. POSIX 0600 token isolation.' }},
      'shadow': {{ label: 'Shadow Agent (Unregistered Process)', did: 'PID 4192 (None)', threat: 'CRITICAL', policy: 'BLOCKED', notes: 'CRITICAL ALERT: Process attempting unauthenticated mcp_bash_exec socket access.' }},
      'bash': {{ label: 'mcp_bash_exec', did: 'Tool Runtime', threat: 'Gated', policy: 'mcp_firewall.rego', notes: 'Shell execution tool. Requires explicit OPA rule allowance.' }},
      'cortex': {{ label: 'super_cortex', did: 'Memory Fabric', threat: 'Protected', policy: 'cortex_read_write', notes: 'Cognitive Memory Fabric backed by Super-Cortex ProvenanceStore.' }},
      'rego_mcp': {{ label: 'mcp_firewall.rego', did: 'OPA Rego Policy', threat: 'none', policy: 'Enforced', notes: 'Denies unauthorized shell spawning; limits argument lengths.' }},
      'rego_hipaa': {{ label: 'hipaa_phi_confinement', did: 'HIPAA §164.312', threat: 'none', policy: 'Enforced', notes: 'Confines PHI/PII data within local boundary.' }},
      'network_api': {{ label: 'api.anthropic.com', did: 'Network Endpoint', threat: 'none', policy: 'network_egress.rego', notes: 'HTTPS TLS 1.3 socket allowed by network egress policy.' }},
      'host_ws': {{ label: 'xibalba-workstation', did: 'Local Linux 6.8', threat: 'none', policy: 'POSIX 0600', notes: 'Hardware posture: SECURE, non-root loopback confinement.' }},
      'host_cloud': {{ label: 'cloud-prod-node', did: 'Cluster Gateway', threat: 'none', policy: 'eBPF Ring 0', notes: 'Cloud A2A Gateway node with signed envelope verification.' }}
    }};
    function selectKgNode(id) {{
      const n = KG_NODES[id];
      if (!n) return;
      const meta = document.getElementById('kg-meta');
      meta.className = 'badge ' + (n.threat === 'CRITICAL' ? 'public' : 'loopback');
      meta.textContent = n.threat === 'CRITICAL' ? 'THREAT DETECTED' : 'ENFORCING';
      document.getElementById('kg-info').innerHTML = '<strong>' + n.label + '</strong> · <span class=\"muted\">' + n.did + '</span> · Policy: <code>' + n.policy + '</code> — ' + n.notes;
    }}

    async function refreshAll() {{
      const [st, fr, hl, res, ag, pt, vt, pos] = await Promise.all([
        api('/local/status'),
        api('/local/frozen'),
        api('/local/hitl/pending'),
        api('/local/resources'),
        api('/local/agents'),
        api('/local/ports'),
        api('/local/vault'),
        api('/local/posture')
      ]);

      if (st.device_id) {{
        document.getElementById('did').textContent = st.device_id + ' · ' + (st.device_did || '').slice(0, 24) + '...';
      }}
      const isQuar = st.device_quarantined;
      const pill = document.getElementById('host-pill');
      pill.className = 'status-pill' + (isQuar ? ' quarantined' : '');
      document.getElementById('host-pill-text').textContent = isQuar ? 'HOST QUARANTINED' : 'HOST ENFORCING';

      // KPIs
      const cpuPct = res.cpu_percent != null ? res.cpu_percent : 0;
      const ramPct = res.memory_percent != null ? res.memory_percent : 0;
      document.getElementById('kpi-cpu').textContent = cpuPct.toFixed(1) + '%';
      document.getElementById('kpi-cores').textContent = (res.cpu_count || 4) + ' Cores Online';
      document.getElementById('kpi-ram').textContent = ramPct.toFixed(1) + '%';
      document.getElementById('kpi-ram-gb').textContent = (res.memory_used_gb || 0).toFixed(1) + ' / ' + (res.memory_total_gb || 0).toFixed(1) + ' GB';
      
      const frozen = fr.frozen || [];
      document.getElementById('kpi-frozen').textContent = frozen.length;
      document.getElementById('frozen-count-badge').textContent = frozen.length + ' Confined';

      const ports = pt.ports || [];
      document.getElementById('kpi-ports').textContent = ports.length;
      document.getElementById('port-count-badge').textContent = ports.length + ' Monitored';

      const flows = st.agent_network_flow_count != null ? st.agent_network_flow_count : 0;
      document.getElementById('kpi-flows').textContent = flows;

      const secretsCount = vt.redacted_secrets_count || 0;
      document.getElementById('kpi-vault').textContent = secretsCount;

      // Status card
      const ks = st.kill_switches || {{}};
      const airgap = pos.air_gapped || false;
      document.getElementById('status-body').innerHTML =
        '<div class="row"><span>Enforcement Mode</span><strong>' + (st.enforcement_mode || 'enforce').toUpperCase() + '</strong></div>' +
        '<div class="row"><span>Air-Gap Privacy Boundary</span><button class="btn ' + (airgap ? 'ok' : '') + '" onclick="toggleAirgap(' + (!airgap) + ')">' + (airgap ? 'AIR-GAPPED (Disable)' : 'CONNECTED (Enable)') + '</button></div>' +
        '<div class="row"><span>Tier 3 Kill Switch</span><button class="btn danger" onclick="toggleKill(\\'tier3_disabled\\',' + (!ks.tier3_disabled) + ')">' + (ks.tier3_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)') + '</button></div>' +
        '<div class="row"><span>Remote Cmd Kill Switch</span><button class="btn danger" onclick="toggleKill(\\'remote_commands_disabled\\',' + (!ks.remote_commands_disabled) + ')">' + (ks.remote_commands_disabled ? 'DISABLED (Re-enable)' : 'ACTIVE (Kill)') + '</button></div>' +
        '<div class="row"><span>A2A Outbox Pending</span><span class="badge">' + (st.a2a ? st.a2a.outbox_pending : 0) + ' messages</span></div>';

      // Frozen
      document.getElementById('frozen-body').innerHTML = frozen.length ? frozen.map(f =>
        '<div class="row"><span>PID ' + f.pid + ' (' + f.state + ') · ' + f.name + '</span><button class="btn ok" onclick="resumePid(' + f.pid + ')">Resume</button></div>'
      ).join('') : '<div class="muted">No frozen processes (SIGSTOP clear)</div>';

      // HITL
      const hitl = hl.pending || [];
      document.getElementById('hitl-count-badge').textContent = hitl.length + ' Pending';
      document.getElementById('hitl-body').innerHTML = hitl.length ? hitl.map(h =>
        '<div class="row"><span>' + h.tool_name + ' · ' + h.reason + '</span><span class="actions"><button class="btn ok" onclick="decideHitl(\\'' + h.request_id + '\\',\\'approve\\')">Approve</button><button class="btn danger" onclick="decideHitl(\\'' + h.request_id + '\\',\\'deny\\')">Deny</button></span></div>'
      ).join('') : '<div class="muted">No pending HITL approvals</div>';

      // Agents
      const agents = Array.isArray(ag) ? ag : (ag.agents || []);
      document.getElementById('agent-count-badge').textContent = agents.length + ' Agents';
      document.getElementById('agent-body').innerHTML = agents.length ? agents.map(a =>
        '<div class="row"><div><strong>' + (a.name || a.agent_id) + '</strong><br><span class="muted">' + (a.egress_profile || 'strict') + ' profile</span></div><button class="btn danger" onclick="quarantineAgent(\\'' + a.agent_id + '\\')">Quarantine</button></div>'
      ).join('') : '<div class="muted">No active agent runtimes detected</div>';

      // Ports
      document.getElementById('ports-body').innerHTML = ports.length ? ports.slice(0, 8).map(p => {{
        const proto = p.protocol || p.proto || 'TCP';
        const proc = p.process_name ? ' · ' + p.process_name : '';
        const isExp = p.exposure === 'LAN_EXPOSED' || p.exposure === 'public';
        return '<div class="row"><div><span>Port ' + p.port + '/' + proto + '</span> <span class="badge ' + (isExp ? 'public' : 'loopback') + '">' + p.exposure + '</span><span class="muted">' + proc + '</span></div><button class="btn danger" onclick="blockPort(' + p.port + ',\\'' + proto + '\\')">Block</button></div>';
      }}).join('') : '<div class="muted">No exposed TCP ports</div>';

      // Vault
      const paths = vt.protected_paths || [];
      document.getElementById('vault-body').innerHTML =
        '<div class="row"><span>Protected Sensitive Paths</span><span class="badge">' + paths.length + ' Paths Gated</span></div>' +
        '<div class="row"><span>Sentry Zero-Leak Redactions</span><strong>' + secretsCount + ' Secret Leaks Blocked</strong></div>' +
        paths.slice(0, 4).map(pt => '<div class="row"><span class="muted">' + pt.path + '</span><span class="badge ' + (pt.locked ? 'loopback' : 'public') + '">' + (pt.locked ? 'LOCKED' : 'UNLOCKED') + '</span></div>').join('');
    }}

    refreshAll();
    setInterval(refreshAll, 3000);
  </script>

  <div id="enroll-modal" style="display:none;position:fixed;inset:0;background:rgba(10,14,23,0.85);backdrop-filter:blur(4px);z-index:9999;align-items:center;justify-content:center;padding:20px;">
    <div style="background:#111827;border:1px solid #38bdf8;max-width:520px;width:100%;padding:20px;box-shadow:0 12px 32px rgba(0,0,0,0.6);">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:14px;border-bottom:1px solid #1e293b;padding-bottom:10px;">
        <h2 style="font-size:12px;color:#38bdf8;letter-spacing:0.08em;">ENROLL DEVICE WITH CLOUD CONSOLE</h2>
        <button class="btn" onclick="closeEnrollModal()" style="padding:2px 8px;">✕</button>
      </div>
      <p class="muted" style="margin-bottom:12px;font-size:11px;">Paste your Base64 enrollment token from the Cloud Console Device Pairing modal.</p>
      <textarea id="enroll-token-input" rows="4" style="width:100%;background:#0c121d;border:1px solid #1e293b;color:#f8fafc;padding:10px;font-family:inherit;font-size:11px;resize:vertical;margin-bottom:12px;" placeholder="Paste token here..."></textarea>
      <div id="enroll-msg" style="display:none;padding:8px;font-size:11px;margin-bottom:12px;"></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;">
        <button class="btn" onclick="closeEnrollModal()">Cancel</button>
        <button class="btn ok" onclick="submitEnroll()">Enroll Device</button>
      </div>
    </div>
  </div>
</body>
</html>"""
    if demo_mode_enabled() if demo_mode is None else demo_mode:
        doc = doc.replace(
            "<h2>Topological Knowledge Graph",
            "<h2>DEMO \u2014 illustrative topology, not live telemetry \u00b7 Topological Knowledge Graph",
            1,
        )
    else:
        # The knowledge-graph card is a static illustration (hard-coded nodes,
        # a fabricated shadow-agent PID, fixed counts). Outside explicit demo
        # mode it must not be presented as observed topology.
        start = doc.find('<div class="card" style="grid-column: 1 / -1;">')
        end = doc.find("</section>", start)
        if start != -1 and end != -1:
            empty = (
                '<div class="card" style="grid-column: 1 / -1;">'
                '<div class="card-header"><h2>Topological Knowledge Graph</h2>'
                '<span class="badge">UNAVAILABLE</span></div>'
                '<div class="muted">No live topology source is connected to this '
                'cockpit. Enable SHIELD_DEMO_MODE=1 for the labeled illustrative graph.</div></div>\n  '
            )
            doc = doc[:start] + empty + doc[end:]
        kg_start = doc.find("const KG_NODES =")
        kg_end = doc.find("async function refreshAll()", kg_start)
        if kg_start != -1 and kg_end != -1:
            doc = doc[:kg_start] + "const KG_NODES = {}; function selectKgNode(id) {}\n    " + doc[kg_end:]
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

    When a built React UI is available (via ``ui_dist_dir``, ``SHIELD_UI_DIR``,
    or auto-detected beside the repo), serves it with the loopback bootstrap
    (``__SHIELD_LOCAL_API__`` token + ``__SHIELD_UI_CONTEXT__``). Preference
    order: the unified operator console in ``ui/dist``, then the Tauri
    ``device-app/dist``, then the minimal inline cockpit HTML fallback.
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
        repo_root = Path(__file__).resolve().parent.parent
        candidates: list[Path] = []
        env_ui_dir = os.environ.get("SHIELD_UI_DIR", "").strip()
        if env_ui_dir:
            candidates.append(Path(env_ui_dir).expanduser())
        candidates.append(repo_root / "ui" / "dist")
        candidates.append(repo_root / "device-app" / "dist")
        for candidate in candidates:
            resolved = candidate.resolve()
            if (resolved / "index.html").is_file():
                dist_root = resolved
                break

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

        def _host_is_loopback(self) -> bool:
            host = (self.headers.get("Host") or "").strip()
            hostname = host.rsplit(":", 1)[0] if host.count(":") == 1 else host
            return is_loopback_host(hostname.strip("[]"))

        def _cors_origin(self) -> str | None:
            path = urlparse(self.path).path
            if path in {"/local/probe", "/.well-known/agent.json"}:
                return "*"  # unauthenticated liveness/card; no credentials accepted
            origin = self.headers.get("Origin") or ""
            configured = os.environ.get("SHIELD_COCKPIT_ALLOWED_ORIGIN", "").strip().rstrip("/")
            if origin and (is_loopback_origin(origin) or (configured and origin.rstrip("/") == configured)):
                return origin
            return None

        def _send_cors(self) -> None:
            origin = self._cors_origin()
            if origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.send_header("Vary", "Origin")

        def _send_json(self, payload: dict[str, Any], *, status: HTTPStatus = HTTPStatus.OK) -> None:
            raw = json.dumps(payload, sort_keys=True).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self._send_cors()
            self.end_headers()
            self.wfile.write(raw)

        def do_OPTIONS(self) -> None:
            if not self._host_is_loopback():
                self.send_response(HTTPStatus.FORBIDDEN)
                self.end_headers()
                return
            self.send_response(HTTPStatus.NO_CONTENT)
            self._send_cors()
            self.send_header("Cache-Control", "no-store")
            self.end_headers()

        def _read_json(self) -> dict[str, Any] | None:
            length = int(self.headers.get("Content-Length") or 0)
            if length == 0:
                return {}
            if length < 0 or length > 1_000_000:
                return None
            try:
                data = json.loads(self.rfile.read(length).decode("utf-8"))
                return data if isinstance(data, dict) else None
            except (ValueError, UnicodeDecodeError):
                return None

        def do_GET(self) -> None:
            if not self._host_is_loopback():
                self._send_json({"error": "forbidden host"}, status=HTTPStatus.FORBIDDEN)
                return
            path = urlparse(self.path).path
            if path == "/":
                if dist_root is not None:
                    index_html = (dist_root / "index.html").read_text(encoding="utf-8")
                    ui_context = {
                        "mode": "local",
                        "deviceId": state.device_id,
                        "cloudUrl": state.cloud_console_url,
                        "features": {"localActions": True, "cloudTenant": False},
                    }
                    bootstrap = (
                        f"<script>window.__SHIELD_LOCAL_API__ = "
                        f"{{ baseUrl: '', token: {json.dumps(token)} }};"
                        f"window.__SHIELD_UI_CONTEXT__ = {json.dumps(ui_context)};</script>"
                    )
                    if "</head>" in index_html:
                        index_html = index_html.replace("</head>", bootstrap + "\n</head>", 1)
                    else:
                        index_html = bootstrap + index_html
                    raw = index_html.encode("utf-8")
                else:
                    raw = _render_cockpit_html(token, state.cloud_console_url, demo_mode=state.demo_mode)
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return

            if dist_root is not None and not path.startswith("/local/") and path != "/.well-known/agent.json":
                rel = path.lstrip("/")
                target = (dist_root / rel).resolve()
                if (dist_root in target.parents or target == dist_root) and target.is_file():
                    content_types = {
                        ".js": "application/javascript; charset=utf-8",
                        ".mjs": "application/javascript; charset=utf-8",
                        ".css": "text/css; charset=utf-8",
                        ".html": "text/html; charset=utf-8",
                        ".json": "application/json",
                        ".png": "image/png",
                        ".jpg": "image/jpeg",
                        ".jpeg": "image/jpeg",
                        ".svg": "image/svg+xml",
                        ".ico": "image/x-icon",
                        ".woff": "font/woff",
                        ".woff2": "font/woff2",
                        ".ttf": "font/ttf",
                    }
                    ctype = content_types.get(target.suffix.lower(), "application/octet-stream")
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

            if path == "/local/probe":
                self._send_json({
                    "status": "online",
                    "daemon": "xibalba-shield-device-core",
                    "device_id": state.device_id,
                    "device_did": state.device_did,
                    "quarantined": state._quarantined,
                    "enforcement_mode": state.enforcement_mode,
                    "version": None,
                    "source": "local_state",
                })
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
            if path == "/local/activity-series":
                self._send_json(state.activity_series_snapshot())
                return
            if path == "/local/resources":
                self._send_json(state.resources_snapshot())
                return
            if path in ("/local/audit-export", "/local/audit/export"):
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
            if path == "/local/cortex/status":
                self._send_json(fetch_super_cortex_status())
                return
            if path == "/local/cortex/scopes":
                self._send_json({"scopes": fetch_super_cortex_scopes()})
                return
            if path == "/local/integrity-core/status":
                qs = parse_qs(urlparse(self.path).query)
                force = str((qs.get("refresh") or [""])[0]).lower() in ("1", "true", "yes")
                self._send_json(fetch_integrity_core_status(force_refresh=force))
                return
            if path.startswith("/local/integrity-core/agent/"):
                qs = parse_qs(urlparse(self.path).query)
                did_arg = unquote(path.removeprefix("/local/integrity-core/agent/")).strip()
                force = str((qs.get("refresh") or [""])[0]).lower() in ("1", "true", "yes")
                self._send_json(fetch_integrity_core_agent(did_arg, force_refresh=force))
                return
            if path.startswith("/local/xns/resolve/"):
                handle_arg = path.removeprefix("/local/xns/resolve/").strip()
                res = resolve_gcloud_xns(handle_arg)
                if res is None:
                    self._send_json({"error": f"xns handle not found: {handle_arg}"}, status=HTTPStatus.NOT_FOUND)
                else:
                    self._send_json(res)
                return
            if path.startswith("/local/xns/available/"):
                handle_arg = path.removeprefix("/local/xns/available/").strip()
                res = check_gcloud_xns_available(handle_arg)
                self._send_json(res)
                return
            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            if not self._host_is_loopback():
                self._send_json({"error": "forbidden host"}, status=HTTPStatus.FORBIDDEN)
                return
            if not self._authorized():
                return
            path = urlparse(self.path).path
            body = self._read_json()
            if body is None:
                self._send_json({"error": "invalid json body"}, status=HTTPStatus.BAD_REQUEST)
                return

            # Canonicalize legacy inline-cockpit route spellings.
            if path == "/local/airgap":
                path = "/local/air-gap"
            elif path == "/local/agents/quarantine":
                path = "/local/quarantine/agent"

            if path == "/local/xns/claim":
                handle_val = str(body.get("handle") or "").strip()
                agent_id_val = str(body.get("agent_id") or "").strip()
                if not handle_val or not agent_id_val:
                    self._send_json({"error": "handle and agent_id are required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                claim_res = claim_gcloud_xns(agent_id=agent_id_val, handle=handle_val)
                self._send_json(claim_res)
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

            if path == "/local/ports/block":
                # Legacy inline-cockpit spelling: block by listening port.
                # Resolve the bind address from the live port snapshot, then
                # record the destination blocked exactly like a flow block.
                try:
                    want_port = int(body.get("port") or 0)
                except (TypeError, ValueError):
                    self._send_json({"error": "valid port is required"}, status=HTTPStatus.BAD_REQUEST)
                    return
                want_proto = str(body.get("proto") or body.get("protocol") or "tcp").upper()
                match = next(
                    (p for p in state.ports_snapshot()["ports"]
                     if int(p["port"]) == want_port and str(p["protocol"]).upper() == want_proto),
                    None,
                )
                if match is None:
                    self._send_json({"error": f"no listening {want_proto} port {want_port}"}, status=HTTPStatus.NOT_FOUND)
                    return
                try:
                    res = state.block_network_flow(
                        dst_ip=str(match["bind_address"]),
                        dst_port=want_port,
                        agent_id="",
                        reason="operator_blocked_port",
                    )
                except (ValueError, TypeError) as exc:
                    self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)
                    return
                self._send_json({**res, "port": want_port, "protocol": want_proto})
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

            if path == "/local/enroll":
                token_raw = str(body.get("enrollment_token") or "")
                tenant_id = str(body.get("tenant_id") or "")
                gateway_url = str(body.get("gateway_url") or "")
                if not token_raw and not tenant_id:
                    self._send_json(
                        {"error": "enrollment_token or tenant_id required"},
                        status=HTTPStatus.BAD_REQUEST,
                    )
                    return
                # Decode pairing payload if token provided. NOTE: this only
                # base64-decodes unverified claims; it does not contact the
                # gateway, verify a signature, or complete enrollment.
                decoded_claims: dict[str, Any] = {}
                if token_raw:
                    try:
                        decoded_bytes = base64.b64decode(token_raw)
                        decoded_claims = json.loads(decoded_bytes.decode("utf-8"))
                    except Exception as exc:
                        self._send_json(
                            {"error": f"invalid enrollment token: {exc}"},
                            status=HTTPStatus.BAD_REQUEST,
                        )
                        return
                    tenant_id = str(decoded_claims.get("tenant_id") or tenant_id)
                    gateway_url = str(decoded_claims.get("gateway_url") or gateway_url)

                state.pending_enrollment = {
                    "tenant_id": tenant_id,
                    "gateway_url": gateway_url,
                    "claims": decoded_claims,
                    "recorded_at": time.time(),
                }
                if state.demo_mode:
                    self._send_json({
                        "ok": True,
                        "enrolled": True,
                        "status": "demo_enrolled",
                        "source": "demo",
                        "synthetic": True,
                        "tenant_id": tenant_id,
                        "gateway_url": gateway_url,
                        "device_id": state.device_id,
                        "device_did": state.device_did,
                        "claims": decoded_claims,
                    })
                    return
                self._send_json({
                    "ok": True,
                    "enrolled": False,
                    "status": "pending_verification",
                    "source": "local_unverified",
                    "synthetic": False,
                    "detail": "Enrollment claims recorded locally; no cloud gateway was contacted and no signature was verified.",
                    "tenant_id": tenant_id,
                    "gateway_url": gateway_url,
                    "device_id": state.device_id,
                    "device_did": state.device_did,
                    "claims": decoded_claims,
                })
                return

            if path == "/local/cloud/sync":
                # No cloud gateway call is made here. Report the local
                # snapshot honestly instead of a fabricated sync receipt;
                # only explicit demo mode may claim a (labeled) sync.
                snapshot = {
                    "device_id": state.device_id,
                    "device_did": state.device_did,
                    "enforcement_mode": state.enforcement_mode,
                    "quarantined": state._quarantined,
                    "agent_count": len(state.list_agents()),
                    "flow_count": len(state.list_agent_network_flows()),
                    "timestamp": time.time(),
                }
                if state.demo_mode:
                    self._send_json({"ok": True, "synced": True, "status": "demo_synced",
                                     "source": "demo", "synthetic": True, **snapshot})
                else:
                    self._send_json({
                        "ok": True,
                        "synced": False,
                        "status": "not_synced",
                        "source": "local_snapshot",
                        "synthetic": False,
                        "detail": "No cloud gateway sync was performed; counts are a local snapshot only.",
                        **snapshot,
                    })
                return

            self._send_json({"error": "not found"}, status=HTTPStatus.NOT_FOUND)

    server = ThreadingHTTPServer((host, int(port)), LocalCockpitHandler)
    return server, token
