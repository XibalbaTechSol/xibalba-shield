#!/usr/bin/env python3
"""Virtual herd harness for Shield Mesh (Phase 4).

Explicitly synthetic, like `shield/sensors/dev_generator.py`: events are hand-built
fixtures plus the dev generator, and every outcome is labeled simulated. This measures
the mesh *loop* -- corroboration -> promotion -> signed bundle -> fresh-device
detection -- not real-world detection quality.

Usage:
    python scripts/herd_sim.py --json
"""

from __future__ import annotations

import argparse
import base64
import importlib.util
import json
import sqlite3
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from integrity_sdk.did import Keypair

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from shield.agent_core.registry import AgentRegistry  # noqa: E402
from shield.agent_core.router import EventRouter  # noqa: E402
from shield.agent_core.slm_backend import DescriptorSlmBackend  # noqa: E402
from shield.backend.mesh import MeshControlPlane, MeshError  # noqa: E402
from shield.backend.mesh_store import MeshStore  # noqa: E402
from shield.edr.provider import ExecutionAuthorization, Host  # noqa: E402
from shield.edr.response_gateway import ResponseIntent  # noqa: E402
from shield.edr.simulated import SimulatedProvider  # noqa: E402
from shield.immunity.antibody import sign_antibody  # noqa: E402
from shield.immunity.bundle import BundleCache, match_descriptor, verify_bundle_signature  # noqa: E402
from shield.immunity.consent import pseudonymize_identifier  # noqa: E402
from shield.immunity.descriptor import DescriptorCompiler, SimulatedDescriptorBackend  # noqa: E402
from shield.policy_engine.engine import EvaluationContext  # noqa: E402
from shield.schemas.antibody import Antibody, DecisionSummary  # noqa: E402
from shield.schemas.events import (  # noqa: E402
    Activity,
    AgentActivity,
    AgentContext,
    AgentEvent,
    AgentInfo,
    NetworkFlow,
    NetworkFlowInfo,
    NormalizedEvent,
    ProcessActivity,
    ProcessInfo,
)
from shield.sensors.dev_generator import DevModeSensor  # noqa: E402

NOW = "2026-12-20T10:00:00Z"
TENANT_KEY = b"herd-tenant-key-not-a-secret"


@dataclass(frozen=True)
class Scenario:
    name: str
    build: Callable[[str, int], NormalizedEvent]


def _reverse_shell(device_id: str, variant: int) -> NormalizedEvent:
    port = 9999 if variant == 0 else 4444
    return ProcessActivity(
        device_id=device_id,
        process=ProcessInfo(pid=1000 + variant, name="nc", exe_path="/usr/bin/nc", cmdline=f"nc -lvnp {port}"),
        activity=Activity(type="process_exec"),
        source="simulated",
        synthetic=True,
    )


def _ransomware(device_id: str, variant: int) -> NormalizedEvent:
    cmd = "openssl enc -aes-256" if variant == 0 else "gpg --encrypt --recipient ops"
    return ProcessActivity(
        device_id=device_id,
        process=ProcessInfo(pid=1100 + variant, name="crypt", exe_path="/usr/bin/sh", cmdline=cmd),
        activity=Activity(type="process_exec"),
        source="simulated",
        synthetic=True,
    )


def _exfiltration(device_id: str, variant: int) -> NormalizedEvent:
    ip, port = ("93.184.216.34", 4444) if variant == 0 else ("1.1.1.1", 8080)
    return NetworkFlow(
        device_id=device_id,
        process=ProcessInfo(pid=1200 + variant, name="curl"),
        flow=NetworkFlowInfo(src_ip="10.0.0.5", src_port=51000, dst_ip=ip, dst_port=port),
        activity=Activity(type="connect"),
        source="simulated",
        synthetic=True,
    )


def _mcp_prompt_injection(device_id: str, variant: int) -> NormalizedEvent:
    tool = "shell" if variant == 0 else "bash"
    url = "https://untrusted.example" if variant == 0 else "http://other.example"
    return AgentEvent(
        device_id=device_id,
        agent=AgentInfo(agent_id="did:integrity:herd-agent", name="mcp-shell", type="llm_tool"),
        context=AgentContext(tools_called=[tool], data_sources=[url], model_endpoint="http://localhost:11434"),
        activity=AgentActivity(type="tool_call", risk_level="high"),
        source="simulated",
        synthetic=True,
    )


def _shadow_agent(device_id: str, variant: int) -> NormalizedEvent:
    return AgentEvent(
        device_id=device_id,
        agent=AgentInfo(agent_id="did:integrity:shadow", name=f"unregistered-{variant}", type="llm_tool"),
        context=AgentContext(model_endpoint="http://localhost:11434"),
        activity=AgentActivity(type="inference", risk_level="medium"),
        source="simulated",
        synthetic=True,
    )


MALICIOUS: tuple[Scenario, ...] = (
    Scenario("reverse_shell", _reverse_shell),
    Scenario("ransomware", _ransomware),
    Scenario("exfiltration", _exfiltration),
    Scenario("mcp_prompt_injection", _mcp_prompt_injection),
    Scenario("shadow_agent", _shadow_agent),
)


@dataclass
class HerdDevice:
    device_id: str
    keypair: Keypair
    reporter_id: str
    ctx: EvaluationContext


def _device(index: int, tenant_id: str) -> HerdDevice:
    device_id = f"herd-dev-{index}"
    keypair = Keypair.generate()
    reporter = pseudonymize_identifier(f"did:integrity:{device_id}", TENANT_KEY)
    return HerdDevice(device_id, keypair, reporter, EvaluationContext(tenant_id=tenant_id, device_role="workstation", device_id=device_id))


def _build_compiler(slm_backend: str) -> DescriptorCompiler:
    backend = DescriptorSlmBackend() if slm_backend == "descriptor" else SimulatedDescriptorBackend()
    return DescriptorCompiler(backend, salt_id="herd-salt", k_min=5)


def _antibody(compiled, device: HerdDevice, tenant_id: str, nonce: str) -> Antibody:
    record = Antibody(
        descriptor=compiled.descriptor,
        label="malicious",
        evidence_sources=("tier1",),
        decision=DecisionSummary(action="contain", rule_id="herd-scenario", tier="tier1"),
        reporter_id=device.reporter_id,
        tenant_ref=tenant_id,
        consent_scope="tenant_shared",
        created_at=NOW,
        nonce=nonce,
    )
    return sign_antibody(record, device.keypair)


def run_herd(
    *,
    tenant_id: str = "tenant-1",
    devices: int = 4,
    infected: int = 3,
    slm_backend: str = "simulated",
    cache_root: str | None = None,
    seed: int = 7,
) -> dict[str, Any]:
    """Run the synthetic herd loop and return a metrics report."""
    if infected < 3:
        raise ValueError("infected must be >= 3 for the corroboration quorum")
    if infected > devices:
        raise ValueError("infected cannot exceed devices")

    conn = sqlite3.connect(":memory:")
    conn.row_factory = sqlite3.Row
    mesh_store = MeshStore(conn)
    mesh_store.init_schema()
    signer = Keypair.generate()
    plane = MeshControlPlane(mesh_store, signer_keypair=signer)
    compiler = _build_compiler(slm_backend)

    pool = [_device(index, tenant_id) for index in range(devices)]
    for device in pool:
        plane.trusted_reporter_keys[device.reporter_id] = base64.b64encode(device.keypair.public_bytes()).decode("ascii")

    attempted = accepted = 0
    nonce_counter = 0
    descriptor_hashes: dict[str, set[str]] = {scenario.name: set() for scenario in MALICIOUS}
    first_immune_at: int | None = None

    for scenario in MALICIOUS:
        for device in pool[:infected]:
            compiled = compiler.compile(scenario.build(device.device_id, 0), device.ctx)
            if compiled is None:
                continue
            attempted += 1
            descriptor_hashes[scenario.name].add(compiled.descriptor.descriptor_hash())
            nonce_counter += 1
            try:
                result = plane.contribute(
                    tenant_id=tenant_id,
                    antibody=_antibody(compiled, device, tenant_id, f"herd-{nonce_counter}"),
                )
                accepted += int(result["stored"])
            except MeshError:
                continue
            if first_immune_at is None:
                summary = plane.corroboration(tenant_id=tenant_id, descriptor_hash=compiled.descriptor.descriptor_hash())
                if summary["eligible"]:
                    first_immune_at = accepted

    # A compromised-but-trusted reporter alone must never reach quorum.
    attacker = _device(99, tenant_id)
    plane.trusted_reporter_keys[attacker.reporter_id] = base64.b64encode(attacker.keypair.public_bytes()).decode("ascii")
    poison_compiled = compiler.compile(
        ProcessActivity(
            device_id=attacker.device_id,
            process=ProcessInfo(pid=9000, name="poison", exe_path="/usr/bin/sh", cmdline="inject --into network"),
            activity=Activity(type="process_exec"),
            source="simulated",
            synthetic=True,
        ),
        attacker.ctx,
    )
    poison_summary: dict[str, Any] = {"eligible": True, "reporter_count": 0}
    if poison_compiled is not None:
        try:
            plane.contribute(
                tenant_id=tenant_id,
                antibody=_antibody(poison_compiled, attacker, tenant_id, "herd-poison-1"),
            )
            poison_summary = plane.corroboration(tenant_id=tenant_id, descriptor_hash=poison_compiled.descriptor.descriptor_hash())
        except MeshError:
            poison_summary = {"eligible": False, "reporter_count": 0}

    promoted = 0
    for candidate in plane.candidates(tenant_id=tenant_id):
        if candidate.eligible:
            plane.promote(tenant_id=tenant_id, descriptor_hash=candidate.descriptor_hash, approved_by="herd-operator")
            promoted += 1
    bundle = plane.compile_bundle(tenant_id=tenant_id)
    bundle_verified = bundle is not None and verify_bundle_signature(bundle, plane.trusted_bundle_keys())

    cache_dir = cache_root or tempfile.mkdtemp(prefix="shield-herd-")
    active = None
    if bundle is not None:
        cache = BundleCache(cache_dir, tenant_id=tenant_id)
        cache.install(bundle, trusted_keys=plane.trusted_bundle_keys())
        active = cache.current()

    fresh = _device(50, tenant_id)
    detected = 0
    for scenario in MALICIOUS:
        compiled = compiler.compile(scenario.build(fresh.device_id, 1), fresh.ctx)
        if compiled is not None and active is not None and match_descriptor(compiled.descriptor, active) is not None:
            detected += 1

    benign_events = DevModeSensor(fresh.device_id, interval_sec=0, seed=seed).one_of_each()
    false_positives = 0
    for event in benign_events:
        compiled = compiler.compile(event, fresh.ctx)
        if compiled is not None and active is not None and match_descriptor(compiled.descriptor, active) is not None:
            false_positives += 1

    provider = SimulatedProvider(hosts=[Host("simulated", fresh.device_id, fresh.device_id, "linux")])
    intent = ResponseIntent(
        tenant_id=tenant_id,
        request_id="herd-contain-1",
        actor_type="human",
        actor_id="herd-operator",
        vendor="simulated",
        host_id=fresh.device_id,
        action="contain_host",
        justification="herd scenario detected on a fresh device",
    )
    authorization = ExecutionAuthorization(
        intent_hash=intent.intent_hash(),
        decision={"action": "allow", "intent_hash": intent.intent_hash()},
        consumed_at=NOW,
    )
    edr_result = provider.execute(intent, authorization)

    stabilities = [
        (1.0 / len(hashes)) if hashes else 0.0
        for hashes in descriptor_hashes.values()
    ]
    return {
        "synthetic": True,
        "tenant_id": tenant_id,
        "devices": devices,
        "infected_devices": infected,
        "scenarios": len(MALICIOUS),
        "attempted_contributions": attempted,
        "accepted_contributions": accepted,
        "contribution_rate": round(accepted / attempted, 4) if attempted else 0.0,
        "descriptor_stability": round(sum(stabilities) / len(stabilities), 4),
        "time_to_immunity_events": first_immune_at,
        "promoted_rules": promoted,
        "bundle_id": bundle.bundle_id if bundle is not None else None,
        "bundle_verified": bundle_verified,
        "fresh_device_detected": detected,
        "fresh_device_missed": len(MALICIOUS) - detected,
        "detection_lift": detected,
        "benign_tested": len(benign_events),
        "benign_false_positives": false_positives,
        "false_positive_rate": round(false_positives / len(benign_events), 4) if benign_events else 0.0,
        "poisoning_rejected": int(poison_summary["eligible"] is False),
        "edr_contained": bool(edr_result.status == "succeeded" and edr_result.simulated),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant-id", default="tenant-1")
    parser.add_argument("--devices", type=int, default=4)
    parser.add_argument("--infected", type=int, default=3)
    parser.add_argument("--slm-backend", choices=("simulated", "descriptor"), default="simulated")
    parser.add_argument("--cache-root", default=None)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--json", action="store_true", help="print the metrics report as JSON")
    args = parser.parse_args(argv)

    report = run_herd(
        tenant_id=args.tenant_id,
        devices=args.devices,
        infected=args.infected,
        slm_backend=args.slm_backend,
        cache_root=args.cache_root,
        seed=args.seed,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        for key, value in report.items():
            print(f"{key}: {value}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
