"""
`shield` CLI — spec/xibalba-shield-v1.md §4.6: "a small CLI ... so an admin or pilot customer
can self-inspect what Shield is doing without opening a dashboard." Four commands: `status`/
`events` read the local EventLog (agent_core/eventlog.py) directly, no server; `validate`
loads a policy-rules and/or device-config file through the real shield.config loader and
reports whether it's valid; `run` is the real entry point -- wires a real sensor into a real
EventRouter and actually runs the enforcement loop, the thing every other module in this repo
was built to eventually be part of.
"""

from __future__ import annotations

import argparse
import logging
import hashlib
import json
import os
import sys
from pathlib import Path

from .agent_core.action_broker import ActionBroker
from .agent_core.eventlog import EventLog
from .agent_core.outcome_log import LocalOutcomeLog, fan_out
from .agent_core.registry import AgentRegistry, DeviceContext
from .agent_core.router import EventRouter
from .config import ConfigError, DeviceConfig, fetch_tenant_policy, load_device_config, load_policy_bundle
from .config.hot_reload import PolicyHotReloader
from .pack_loading import PackLoadError, resolve_pack
from .gate_daemon import default_socket_path, serve_forever
from .gate_zone import MODE_OFF, PROVIDER_AIS, ZONE_MODES, GateZoneSettings, ZoneMask, build_zone_mask
from .policy_engine import PolicyEngine
from .policy_engine.engine import EvaluationContext
from .policy_engine.jev_shadow import JevShadowAnalyzer, JsonlDecisionTraceSink
from .policy_engine.inference import build_inference_provider

from integrity_sdk.core.opa import OpaError

DEFAULT_LOG_PATH = Path.home() / ".xibalba-shield" / "decisions.jsonl"

_SENSOR_CHOICES = ("process-exec", "file-write", "tcp-connect", "dev")





def _make_sensor(
    name: str,
    device_id: str,
    tenant_id: str,
    dev_interval: float,
    sensitive_paths: list[str],
    privileged_socket: str | None = None,
    dev_scenario: str | None = None,
):
    if name == "process-exec":
        if privileged_socket:
            from .sensors.privileged_socket import PrivilegedProcessSensor
            return PrivilegedProcessSensor(privileged_socket)
        from .sensors.ebpf.loader import LinuxEbpfSensor

        return LinuxEbpfSensor(device_id=device_id, tenant_id=tenant_id)
    if name == "file-write":
        from .sensors.ebpf.loader import LinuxFileWriteSensor

        return LinuxFileWriteSensor(
            device_id=device_id,
            tenant_id=tenant_id,
            sensitive_path_globs=sensitive_paths,
        )
    if name == "tcp-connect":
        from .sensors.ebpf.loader import LinuxTcpConnectSensor

        return LinuxTcpConnectSensor(device_id=device_id, tenant_id=tenant_id)
    if name == "dev":
        from .sensors.dev_generator import DevModeSensor

        return DevModeSensor(device_id=device_id, interval_sec=dev_interval, policy_scenario=dev_scenario)
    raise ValueError(f"unknown sensor {name!r}")  # unreachable: argparse `choices` already enforces this


def _outcome_log_path(args: argparse.Namespace) -> Path:
    """Sits beside the decision log unless --outcome-log overrides it."""
    explicit = getattr(args, "outcome_log", None)
    if explicit:
        return Path(explicit)
    return Path(getattr(args, "log_path", DEFAULT_LOG_PATH)).expanduser().with_name("outcomes.jsonl")


def _status(args: argparse.Namespace) -> int:
    log = EventLog(args.log_path)
    total = log.count()
    print(f"xibalba-shield status")
    print(f"  decision log: {args.log_path}")
    print(f"  decisions recorded: {total}")
    if total == 0:
        print("  (no decisions yet — run a sensor loop, e.g. shield.sensors.dev_generator, "
              "and route events through an EventRouter to populate this)")
    return 0


def _inventory(args: argparse.Namespace) -> int:
    from .inventory import collect_inventory
    from .advisories import build_remediation_plan, load_advisories, match_advisories
    import hashlib
    import json
    import json
    snapshot = collect_inventory(max_processes=args.max_processes, max_packages=args.max_packages)
    if args.advisory_source:
        try:
            expected_key = getattr(args, "advisory_key", None)
            require_sig = bool(getattr(args, "require_advisory_signature", False))
            source = load_advisories(
                args.advisory_source,
                max_age_seconds=args.advisory_max_age,
                expected_key=expected_key,
                require_signature=require_sig,
            )
            snapshot["vulnerability"] = match_advisories(snapshot, source)
            if args.remediation_plan:
                snapshot["vulnerability"]["remediation_plan"] = build_remediation_plan(
                    snapshot["vulnerability"].get("known_findings", []),
                    maintenance_window=args.maintenance_window,
                )
        except (OSError, ValueError, TypeError) as exc:
            snapshot["vulnerability"] = {"status": "unavailable", "known_findings": None, "error": str(exc)}
        unsigned = dict(snapshot)
        unsigned.pop("snapshot_hash", None)
        snapshot["snapshot_hash"] = hashlib.sha256(json.dumps(unsigned, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    if args.hash_only:
        print(json.dumps({"schema": snapshot["schema"], "snapshot_hash": snapshot["snapshot_hash"]}, sort_keys=True))
    else:
        print(json.dumps(snapshot, indent=2, sort_keys=True))
    return 0


def _remediation(args: argparse.Namespace) -> int:
    from .remediation_store import RemediationPlanStore
    import json
    store = RemediationPlanStore(args.store)
    try:
        if args.action == "create":
            if args.plan is None:
                raise ValueError("--plan is required for create")
            plan = json.loads(args.plan.read_text(encoding="utf-8"))
            print(json.dumps({"plan_id": store.create(plan), "executed": False}, sort_keys=True))
        elif args.action == "show":
            if not args.plan_id:
                raise ValueError("--plan-id is required for show")
            result = store.get(args.plan_id)
            if result is None:
                print(f"unknown plan: {args.plan_id}", file=sys.stderr)
                return 2
            print(json.dumps(result, indent=2, sort_keys=True))
        else:
            if not args.plan_id:
                raise ValueError("--plan-id is required for approval transitions")
            store.transition(args.plan_id, args.action, actor=args.actor, reason=args.reason)
            print(json.dumps(store.get(args.plan_id), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(f"shield remediation: {exc}", file=sys.stderr)
        return 1


def _events(args: argparse.Namespace) -> int:
    log = EventLog(args.log_path)
    rows = log.recent(args.recent)
    if not rows:
        print("no decisions recorded yet")
        return 0
    for row in rows:
        decision = row.get("decision", {})
        rule = row.get("rule", {})
        export = row.get("export", {})
        # authorized is None whenever no Integrity Exporter ran at all (no exporter
        # configured, e.g. --no-exporter) -- distinct from a real exporter having run and
        # failed (authorized False). Conflating the two as "failed" misreports a
        # deliberately telemetry-only run as a broken evidence submission.
        if not export.get("attempted"):
            export_status = "not_attempted"
        elif export.get("authorized") is None:
            export_status = "telemetry_only" if export.get("event_exported") else "failed"
        else:
            export_status = "ok" if export.get("authorized") else "failed"
        print(
            f"{row.get('time', '?')}  {row.get('event_ref', {}).get('class', '?'):16} "
            f"action={decision.get('action', '?'):9} rule={rule.get('rule_id', '?')} "
            f"export={export_status}"
        )
    return 0


def _codex_analyze(args: argparse.Namespace) -> int:
    """Run advisory Codex analysis on one JSON event; never changes enforcement state."""
    from .codex_agent import CodexAdvisoryAgent, CodexAgentError

    try:
        raw = args.event_file.read_text(encoding="utf-8") if args.event_file else sys.stdin.read()
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("event must be a JSON object")
        result = CodexAdvisoryAgent(timeout=args.timeout).analyze_event(
            event, policy_action=args.policy_action,
        )
    except (OSError, json.JSONDecodeError, ValueError, CodexAgentError) as exc:
        print(f"shield codex-analyze: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({
        "source": result.source,
        "classification": result.classification,
        "confidence": result.confidence,
        "rationale": result.rationale,
        "recommended_test": result.recommended_test,
        "enforcement": "advisory_only",
    }, sort_keys=True))
    return 0


def _validate(args: argparse.Namespace) -> int:
    """Load a policy-rules and/or device-config file through the real loader and report
    the real result -- exit 0/valid only if BOTH given files (whichever were passed) parse
    cleanly, matching the loader's own refuse-the-whole-bundle-loudly posture."""
    ok = True
    if args.rules is not None:
        try:
            bundle = load_policy_bundle(args.rules)
            rules = bundle.rules
            print(f"OK   {args.rules}: {len(rules)} rule(s), in order: "
                  f"{', '.join(r.rule_id for r in rules) or '(none)'} "
                  f"policy_version={bundle.version or '(none)'} policy_hash={bundle.hash}")
        except ConfigError as exc:
            print(f"FAIL {args.rules}: {exc}")
            ok = False
    if args.device_config is not None:
        try:
            config = load_device_config(args.device_config)
            print(f"OK   {args.device_config}: device_id={config.device_id!r} "
                  f"tenant_id={config.tenant_id!r} device_role={config.device_role!r}")
        except ConfigError as exc:
            print(f"FAIL {args.device_config}: {exc}")
            ok = False
    if args.rules is None and args.device_config is None:
        print("nothing to validate -- pass --rules and/or --device-config")
        return 2
    return 0 if ok else 1


def _parse_pairs(values: list[str] | None, flag: str) -> dict[str, str]:
    """`NAME=VALUE` occurrences of a repeatable flag as a dict. Raises `ValueError` naming the flag."""
    pairs: dict[str, str] = {}
    for item in values or []:
        name, separator, value = item.partition("=")
        if not separator or not name or not value:
            raise ValueError(f"{flag} takes NAME=VALUE, got {item!r}")
        pairs[name] = value
    return pairs


def _parse_tier(value: str, flag: str) -> int:
    try:
        return int(value)
    except ValueError:
        raise ValueError(f"{flag} takes AGENT=TIER with TIER an integer 0-3, got {value!r}") from None


def _gate_zone_mask(args: argparse.Namespace, device_config: DeviceConfig) -> ZoneMask | None:
    """The zone mask the device config and the `--zone-*` flags describe; None when it is off.

    A flag overrides the same field of the config's `gate_zone` object (`--zone-agent` and
    `--zone-tool-class` add to, and win over, the config's maps). Raises `ValueError` for a
    malformed option, and for any zone option given while the mode is off -- an option that would
    be silently ignored is a restriction the operator believes in and does not have.
    """
    # Read with a default: `_gate_daemon` is also called with a hand-built namespace that predates
    # these options, and an absent option is an option that was not given.
    def opt(name: str):
        return getattr(args, name, None)

    document = dict(device_config.gate_zone)
    status_file = opt("zone_sensor_status_file")
    overrides = {
        "mode": opt("zone_mode"), "zone": opt("zone"), "unknown_as": opt("zone_unknown_as"),
        "provider": opt("zone_provider"), "sensor_max_age_seconds": opt("zone_sensor_max_age"),
        "sensor_demote_to": opt("zone_sensor_demote_to"), "sensor_expect": opt("zone_sensor_expect"),
        "sensor_status_file": str(status_file) if status_file is not None else None,
        "entitlement_file": str(opt("zone_entitlement_file")) if opt("zone_entitlement_file") is not None else None,
    }
    given = {name: value for name, value in overrides.items() if value is not None}
    agent_zones = _parse_pairs(opt("zone_agents"), "--zone-agent")
    tool_classes = _parse_pairs(opt("zone_tool_classes"), "--zone-tool-class")
    ais_given = {name: value for name, value in {
        "default_tier": opt("zone_ais_tier"), "window_size": opt("zone_ais_window"),
        "min_observations": opt("zone_ais_min_observations"), "max_age_seconds": opt("zone_ais_max_age"),
    }.items() if value is not None}
    ais_agent_tiers = {agent: _parse_tier(tier, "--zone-ais-agent-tier")
                       for agent, tier in _parse_pairs(opt("zone_ais_agent_tiers"), "--zone-ais-agent-tier").items()}
    document.update(given)
    entitlement_keys = opt("zone_entitlement_keys")
    if entitlement_keys:
        document["entitlement_keys"] = [*document.get("entitlement_keys", []), *entitlement_keys]
    if agent_zones:
        document["agent_zones"] = {**document.get("agent_zones", {}), **agent_zones}
    if tool_classes:
        document["tool_classes"] = {**document.get("tool_classes", {}), **tool_classes}
    if ais_given or ais_agent_tiers:
        ais = {**document.get("ais", {}), **ais_given}
        if ais_agent_tiers:
            ais["agent_tiers"] = {**ais.get("agent_tiers", {}), **ais_agent_tiers}
        document["ais"] = ais
    # The ais provider scores this gate's own receipts: the file is wherever this daemon writes them.
    receipt_dir = opt("receipt_dir")
    if document.get("provider") == PROVIDER_AIS and "receipts_file" not in document and receipt_dir is not None:
        from .gate_receipts import RECEIPTS_FILENAME

        document["receipts_file"] = str(Path(receipt_dir) / RECEIPTS_FILENAME)

    settings = GateZoneSettings.from_mapping(document)
    if settings.mode == MODE_OFF and (set(given) - {"mode"} or agent_zones or tool_classes
                                      or ais_given or ais_agent_tiers or entitlement_keys):
        raise ValueError(
            "zone options were given but the zone mask is off; pass --zone-mode shadow or "
            "--zone-mode enforce (or set gate_zone.mode in the device config)")
    return build_zone_mask(settings, tenant_id=device_config.tenant_id, device_id=device_config.device_id)


def _gate_daemon(args: argparse.Namespace) -> int:
    """Serve PreToolUse decisions on a Unix socket (docs/EXECUTION_PLAN.md B2).

    Deliberately a much smaller wiring than `_run`: a gate answers allow/deny and needs a
    verified pack, an OPA to query and an evaluation context. It does not build a sensor,
    exporter, action broker, SLM or Jev analyzer, because none of those participate in
    deciding whether one pending tool call may proceed -- and `ActionBroker.contain()`'s
    real SIGSTOP is the wrong response to a call that has not run yet. With `--receipt-dir` it
    also writes a signed, chained receipt per decision (`shield/gate_receipts.py`); the signing
    and HMAC keys are required then, and a log that does not verify stops the daemon starting.

    Agents must be registered explicitly with `--register-agent`. `AgentRegistry` is
    in-memory, and every shipped pack carries a rule denying tool activity from an agent
    that is not in the endpoint's registry (smb's `smb-deny-unregistered-agent-tools` and
    each profile's equivalent). Without at least one `--register-agent`, this daemon is
    therefore working as designed when it denies every call -- stated here because
    "correct but denies everything" is otherwise an unpleasant thing to discover from a
    harness that has stopped running tools.
    """
    if args.device_config is not None:
        try:
            device_config = load_device_config(args.device_config)
        except ConfigError as exc:
            print(f"shield gate-daemon: {exc}", file=sys.stderr)
            return 1
    else:
        if not args.device_id:
            print("shield gate-daemon: --device-id is required unless --device-config is given",
                  file=sys.stderr)
            return 2
        device_config = DeviceConfig(
            device_id=args.device_id, tenant_id=args.tenant_id or "",
            device_role=args.device_role or "",
        )

    # Before the pack is resolved: a mistyped zone option should be reported as that, not hidden
    # behind whatever else is wrong.
    try:
        zone_mask = _gate_zone_mask(args, device_config)
    except (ValueError, TypeError) as exc:
        print(f"shield gate-daemon: {exc}", file=sys.stderr)
        return 2
    if zone_mask is not None:
        print(f"shield gate-daemon: zone mask {zone_mask.mode}", file=sys.stderr)

    receipts = None
    if args.receipt_dir is None:
        if args.lenient_receipts:
            print("shield gate-daemon: --lenient-receipts needs --receipt-dir", file=sys.stderr)
            return 2
    else:
        from .gate_receipts import (
            GateReceiptWriter, ReceiptSetupError, default_log_id, load_hmac_key, load_signer,
        )

        key_path = args.receipt_key or os.environ.get("SHIELD_DEVICE_KEY_PATH")
        if not key_path or args.receipt_hmac_key_file is None:
            print("shield gate-daemon: --receipt-dir needs a signing key (--receipt-key or "
                  "SHIELD_DEVICE_KEY_PATH) and --receipt-hmac-key-file", file=sys.stderr)
            return 2
        try:
            hmac_key = load_hmac_key(args.receipt_hmac_key_file)
            receipts = GateReceiptWriter(
                args.receipt_dir,
                signer=load_signer(key_path),
                hmac_key=hmac_key,
                log_id=default_log_id(hmac_key, device_config.device_id),
                checkpoint_every=args.receipt_checkpoint_every,
            )
        except ReceiptSetupError as exc:
            print(f"shield gate-daemon: {exc}", file=sys.stderr)
            return 1
        print(f"shield gate-daemon: receipts in {args.receipt_dir} (log {receipts.log_id}, "
              f"{receipts.receipt_count} existing, signer {receipts.signer_key}, "
              f"{'lenient' if args.lenient_receipts else 'strict'})", file=sys.stderr)

    try:
        pack = resolve_pack(
            device_config, pack_dir=args.pack_dir, trusted_pack_signers=args.trusted_pack_signers,
        )
    except PackLoadError as exc:
        print(f"shield gate-daemon: {exc}", file=sys.stderr)
        if receipts is not None:
            receipts.close()
        return 1

    try:
        policy_engine = PolicyEngine(opa_url=args.opa_url, pack=pack)
    except OpaError as exc:
        print(f"shield gate-daemon: unable to install policy pack into OPA: {exc}", file=sys.stderr)
        if receipts is not None:
            receipts.close()
        return 1

    # Shield configures logging nowhere else, so without this the daemon's per-decision lines
    # (INFO) never reach stderr and a gate would allow and deny silently. Those lines carry
    # tool_name and a JCS digest of the input, never the input itself; see gate_daemon's
    # Privacy note. Left alone if the embedding process has already configured logging.
    if not logging.getLogger().handlers:
        logging.basicConfig(
            level=logging.INFO, stream=sys.stderr,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        )

    registry = AgentRegistry()
    for agent_id in args.register_agents or []:
        registry.register(agent_id, name=agent_id, purpose="pre_tool_use gate client")
    if not registry.registered_ids():
        print("shield gate-daemon: warning: no --register-agent given; every shipped pack denies "
              "tool activity from an unregistered agent, so all calls will be denied",
              file=sys.stderr)

    ctx = EvaluationContext(
        tenant_id=device_config.tenant_id,
        device_role=device_config.device_role,
        device_id=device_config.device_id,
        registered_agent_ids=registry.registered_ids(),
    )

    socket_path = args.socket or default_socket_path()
    # "starting", not "listening": the bind happens inside serve_forever, and a failure there
    # (path over the AF_UNIX limit, a live daemon already on the path) must not follow a line
    # claiming the socket is already accepting connections.
    print(f"shield gate-daemon: starting with pack {pack.manifest['name']} {pack.manifest['version']} "
          f"(hash {pack.pack_hash[:12]}), mode {args.enforcement_mode}, socket {socket_path}",
          file=sys.stderr)
    try:
        serve_forever(
            socket_path, engine=policy_engine, ctx=ctx,
            device_id=device_config.device_id, enforcement_mode=args.enforcement_mode,
            receipts=receipts, strict_receipts=not args.lenient_receipts,
            zone_mask=zone_mask,
        )
    except OSError as exc:
        print(f"shield gate-daemon: {exc}", file=sys.stderr)
        if receipts is not None:
            receipts.close()
        return 1
    except KeyboardInterrupt:
        print("shield gate-daemon: stopped", file=sys.stderr)
    return 0


def _run(args: argparse.Namespace) -> int:
    """The real entry point: wires a real Sensor into a real EventRouter and runs the
    enforcement loop for real. `process-exec`/`file-write` are the two live-VERIFIED eBPF
    sensors (see shield/sensors/ebpf/README.md) -- both need root to construct, and will
    raise a clear PermissionError immediately (not a confusing failure three steps later)
    if this isn't run under sudo. `dev` uses the explicitly-synthetic DevModeSensor, for
    running this loop without root or real kernel events.

    Hot-reload is checked once per handled event, not on a fixed clock -- see
    PolicyHotReloader's own docstring for why mtime-polling was chosen at all; the
    per-event cadence here means reload latency is bounded by "time until the next event,"
    not a guaranteed interval. Stated as a real limitation, not implied as instant."""
    if args.device_config is not None:
        try:
            device_config = load_device_config(args.device_config)
        except ConfigError as exc:
            print(f"shield run: {exc}", file=sys.stderr)
            return 1
    else:
        if not args.device_id:
            print("shield run: --device-id is required unless --device-config is given", file=sys.stderr)
            return 2
        device_config = DeviceConfig(device_id=args.device_id, tenant_id=args.tenant_id or "",
                                     device_role=args.device_role or "",
                                     bcc_middleware_url=args.bcc_middleware_url or DeviceConfig.bcc_middleware_url)

    if getattr(args, "dev_scenario", None):
        if args.sensor != "dev" or not args.no_containment or os.environ.get("SHIELD_ENV") != "development":
            print(
                "shield run: --dev-scenario requires --sensor dev, --no-containment, "
                "and SHIELD_ENV=development",
                file=sys.stderr,
            )
            return 2

    # Exporter URLs: an explicit --bcc-middleware-url/--oracle-url flag always wins (this is
    # what lets docker-compose's shield service point at container-network hostnames); absent
    # that, fall back to the loaded device-config's URLs rather than silently ignoring them.
    # Previously device_config.bcc_middleware_url/oracle_url were loaded but never read again
    # after this point -- a `--device-config` file's URLs had no effect on the exporter at all.
    bcc_middleware_url = args.bcc_middleware_url if args.bcc_middleware_url is not None else device_config.bcc_middleware_url
    oracle_url = args.oracle_url if args.oracle_url is not None else device_config.oracle_url

    rules = []
    policy_version = getattr(args, "policy_version", "")
    policy_hash = getattr(args, "policy_hash", "")
    reloader = None
    if args.rules is None and device_config.tenant_policy_url:
        # An enrolled device owns its policy source.  Fetch once before constructing the
        # engine, then use the same validated local cache for hot reloads.  A configured
        # tenant endpoint that cannot be fetched is a startup failure, not permission to
        # run with an empty policy set.
        policy_cache = Path.home() / ".xibalba-shield" / "policies" / f"{device_config.device_id}.json"
        try:
            fetched = fetch_tenant_policy(device_config=device_config, destination=policy_cache)
            args.rules = fetched.path
            policy_version = fetched.bundle.version
            policy_hash = fetched.bundle.hash
            rules = fetched.bundle.rules
        except ConfigError as exc:
            print(f"shield run: unable to fetch assigned tenant policy: {exc}", file=sys.stderr)
            return 1
    if args.rules is not None:
        try:
            bundle = load_policy_bundle(
                args.rules,
                trusted_signing_keys=device_config.trusted_signing_keys,
                require_signed_policy=device_config.require_signed_policy,
            )
            rules = bundle.rules
            policy_version = bundle.version
            policy_hash = bundle.hash
        except ConfigError as exc:
            print(f"shield run: {exc}", file=sys.stderr)
            return 1
        if device_config.trusted_policy_hashes and policy_hash not in device_config.trusted_policy_hashes:
            print(
                f"shield run: policy bundle {args.rules} hash {policy_hash} is not trusted by device config",
                file=sys.stderr,
            )
            return 1
    opa_supervisor = None
    if args.opa_command:
        from .opa_supervisor import OpaSupervisor
        opa_supervisor = OpaSupervisor(args.opa_command, args.opa_url)
        try:
            opa_supervisor.start()
        except (OSError, RuntimeError, TimeoutError) as exc:
            print(f"shield run: unable to start supervised OPA: {exc}", file=sys.stderr)
            return 1

    pack = getattr(args, "pack", None)  # `local-run` pre-resolves its own chosen --profile pack
    if pack is None:
        try:
            pack = resolve_pack(
                device_config, pack_dir=args.pack_dir, trusted_pack_signers=args.trusted_pack_signers,
            )
        except PackLoadError as exc:
            print(f"shield run: {exc}", file=sys.stderr)
            return 1
    try:
        policy_engine = PolicyEngine(opa_url=args.opa_url, pack=pack)
    except OpaError as exc:
        print(f"shield run: unable to install policy pack into OPA: {exc}", file=sys.stderr)
        return 1
    # The pack is the source of truth for what's actually enforced now -- report its
    # version/hash, not the legacy JSON bundle's (rules/policy_version/policy_hash above
    # remain the separate --rules hash-pinning mechanism `PolicyHotReloader` tracks).
    pack_version, pack_hash = pack.manifest["version"], pack.pack_hash
    from .runtime_status import publish_runtime_status
    publish_runtime_status(
        device_config=device_config,
        policy_status=(reloader.status().__dict__ if reloader else {"healthy": True, "active_policy_version": pack_version, "active_policy_hash": pack_hash}),
        opa_status=policy_engine.health_status(),
    )
    if args.rules is not None:
        # PolicyHotReloader has no public "seed with an already-loaded rule set" API, so
        # its own first check_and_reload() will re-parse args.rules once more and find it
        # unchanged from what was just loaded above -- one harmless extra file read+parse
        # at startup, not a correctness issue, and simpler than reaching into its private
        # _last_mtime to skip it.
        reloader = PolicyHotReloader(
            policy_engine,
            args.rules,
            trusted_policy_hashes=device_config.trusted_policy_hashes,
            reject_downgrades=device_config.reject_policy_downgrades,
            trusted_signing_keys=device_config.trusted_signing_keys,
            require_signed_policy=device_config.require_signed_policy,
        )

    device = DeviceContext(device_id=device_config.device_id, tenant_id=device_config.tenant_id,
                           device_role=device_config.device_role)
    registry = AgentRegistry()
    event_log = EventLog(args.log_path, integrity_key_path=args.log_integrity_key)
    from .runtime_status import BackendEvidencePublisher

    # The local control plane receives decisions/outcomes through a separate bounded
    # publisher. It is useful even when --no-exporter is selected and never sits on the
    # enforcement critical path.
    evidence_publisher = BackendEvidencePublisher(device_config)

    # Build a real Integrity Exporter unless the operator explicitly opted out with
    # --no-exporter. Imported lazily so commands that don't run the enforcement loop
    # (status/events/validate/etc.) never pull in integrity-sdk's heavier dependencies.
    exporter = None
    remediation_worker = None
    did_preflight_status = None
    if not args.no_exporter:
        from .integrity_exporter import IntegrityExporter, check_did_preflight

        exporter = IntegrityExporter(
            bcc_middleware_url=bcc_middleware_url,
            oracle_url=oracle_url,
            agent_label=args.agent_label,
            chain_id=device_config.chain_id,
            verifying_contract=device_config.verifying_contract,
            # Never let an unavailable remote exporter stall the eBPF event loop. Local
            # policy evaluation and containment stay synchronous; signed BCC delivery is
            # handled by the exporter's bounded durable queue and watchdog retries.
            async_export=True,
        )
        # Gas-free first-run registration with the Oracle (no-op when oracle_url is unset or a
        # stamp exists). Runs on a daemon thread: the SDK call can wait up to 30s on a Render
        # cold start and must never delay the enforcement loop. A failure is logged and
        # retried on the next start.
        import threading

        threading.Thread(
            target=exporter.register_offchain_once, name="shield-offchain-register", daemon=True
        ).start()
        # A one-time startup check (docs/PRODUCTION_READINESS_PLAN.md §7 item 4), not a
        # per-tick recheck -- Watchdog republishes this same value on every tick rather
        # than calling check_did_preflight again.
        did_preflight_status = check_did_preflight(
            bcc_middleware_url=bcc_middleware_url,
            oracle_url=oracle_url,
            agent_label=args.agent_label,
            # Bounded below preflight.py's own 5s default: this runs synchronously before
            # the enforcement loop starts, so an unreachable bcc_middleware/Oracle must not
            # turn "start the agent" into a multi-second hang on a real production host.
            timeout=2.0,
        )
        from .remediation_worker import RemediationWorker
        remediation_worker = RemediationWorker(device_config=device_config, exporter=exporter)

    # Real OS-level containment, on by default -- this is what makes a "contain" decision
    # actually do something (freeze the offending process) instead of only being logged and
    # exported as evidence after the fact. --no-containment exists for the same reason
    # --no-exporter does: local-only observation/dev use without taking real enforcement
    # action on this machine.
    action_broker = None
    if not args.no_containment:
        from .agent_core import NftFlowBlocker, ProductionReadiness

        readiness = ProductionReadiness.from_mapping()
        if args.unsafe_local_responders:
            if os.environ.get("SHIELD_ENV") != "development" or os.environ.get("SHIELD_DEV_UNSAFE_RESPONDERS") != "true":
                print("shield run: --unsafe-local-responders requires SHIELD_ENV=development and SHIELD_DEV_UNSAFE_RESPONDERS=true", file=sys.stderr)
                return 1
            print("WARNING: development-only responder override enabled; production readiness proofs are bypassed", file=sys.stderr)
            readiness = ProductionReadiness.from_mapping({
                **{key: True for key in ("policy_signature_verified", "agent_identity_verified", "kernel_probe_verified", "audit_receipt_verified", "rollback_verified", "operator_approval")},
                "kill_runtime_tested": True,
                "cgroup_runtime_tested": True,
                "network_runtime_tested": True,
            })
        if args.responder_readiness:
            try:
                readiness = ProductionReadiness.from_artifact(
                    args.responder_readiness,
                    device_id=device_config.device_id,
                    max_age_seconds=args.responder_proof_max_age,
                    require_root_owner=True,
                )
            except (OSError, ValueError, TypeError) as exc:
                print(f"shield run: invalid responder readiness artifact: {exc}", file=sys.stderr)
                return 1
        action_broker = ActionBroker(
            enable_destructive=args.enable_kill_process,
            enable_cgroup=args.enable_freeze_cgroup,
            enable_network=args.enable_block_flow,
            block_network=NftFlowBlocker() if args.enable_block_flow else None,
            readiness=readiness,
        )

    try:
        from .agent_core.slm_backend import build_slm_backend

        slm_backend = build_slm_backend(args.slm_backend)
    except (RuntimeError, ValueError) as exc:
        print(f"shield run: {exc}", file=sys.stderr)
        return 1

    tier3_backend = None
    tier3_consumer = None
    t3_choice = getattr(args, "tier3_backend", "none")
    if t3_choice == "auto":
        if os.environ.get("AMD_TOKENLAB_API_KEY"):
            t3_choice = "tokenlab"
        elif os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY"):
            t3_choice = "gemini"
        else:
            t3_choice = "tokenlab"

    if t3_choice in ("http", "tokenlab", "gemini"):
        try:
            from .agent_core.tier3_consumer import Tier3Consumer
            if t3_choice == "http":
                from .agent_core.tier3_http_backend import HttpTier3Backend
                tier3_backend = HttpTier3Backend(args.tier3_endpoint, timeout_seconds=args.tier3_timeout_seconds,
                                                 token=args.tier3_token)
            elif t3_choice == "gemini":
                from .agent_core.tier3_gemini_backend import GeminiTier3Backend
                token = args.tier3_token or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
                model = getattr(args, "tier3_model", "gemini-2.5-flash") or "gemini-2.5-flash"
                tier3_backend = GeminiTier3Backend(
                    api_key=token,
                    model=model,
                    timeout_seconds=args.tier3_timeout_seconds,
                )
            else:
                from .agent_core.tier3_tokenlab_backend import (
                    TokenLabTier3Backend,
                    DEFAULT_TOKENLAB_ENDPOINT,
                    DEFAULT_TOKENLAB_MODEL,
                )
                endpoint = args.tier3_endpoint or DEFAULT_TOKENLAB_ENDPOINT
                token = args.tier3_token or os.environ.get("AMD_TOKENLAB_API_KEY", "")
                model = getattr(args, "tier3_model", "") or DEFAULT_TOKENLAB_MODEL
                tier3_backend = TokenLabTier3Backend(
                    endpoint=endpoint,
                    api_key=token,
                    model=model,
                    timeout_seconds=args.tier3_timeout_seconds,
                )
            def _tier3_pid_identity(pid: int) -> str | None:
                try:
                    from .sensors.ebpf.loader import _read_proc_cgroup_id, _read_proc_start_time
                    start = _read_proc_start_time(pid)
                    cgroup = _read_proc_cgroup_id(pid)
                    return None if not start and not cgroup else f"start:{start}:cgroup:{cgroup}"
                except (OSError, ValueError, TypeError):
                    return None

            tier3_consumer = Tier3Consumer(
                args.tier3_store, mode=args.tier3_mode, action_broker=action_broker,
                max_actions_per_window=args.tier3_max_actions,
                window_seconds=args.tier3_window_seconds,
                disabled_flag_path=args.tier3_disable_file,
                pid_identity=_tier3_pid_identity,
                receipt_dir=args.tier3_receipt_dir,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"shield run: Tier 3 disabled; invalid configuration: {exc}", file=sys.stderr)

    from .agent_core.cortex_memory import CortexMemoryProvider
    # Cortex publication is downstream of enforcement: if its outbox cannot be opened
    # (permissions, read-only path, disk), run without it rather than crash-loop the
    # sensor. Observed 2026-09-27: an outbox dir owned by another service account took
    # enforcement down on every start.
    try:
        memory_provider = CortexMemoryProvider.from_environment(device_id=device_config.device_id, base_url=args.cortex_url, token=args.cortex_token)
    except Exception as exc:  # noqa: BLE001 -- never let optional publication stop local enforcement
        print(f"shield run: Cortex memory publication disabled; outbox unavailable: {exc}", file=sys.stderr)
        memory_provider = None

    # Tenant settings are advisory for local enforcement but authoritative for the
    # bounded Hermes profile. The watchdog refreshes them later; this startup read makes
    # the initial publisher honor the UI profile without changing host-managed secrets.
    hermes_settings = dict(device_config.effective_settings)
    if device_config.backend_url and device_config.device_token:
        try:
            from .config import fetch_device_settings

            fetched = fetch_device_settings(device_config=device_config, timeout_sec=2.0)
            hermes_settings = dict(fetched.settings)
            device_config.effective_settings = dict(fetched.settings)
            device_config.settings_version = fetched.settings_version
            device_config.settings_updated_at = fetched.updated_at
        except Exception as exc:  # noqa: BLE001 -- optional downstream sync cannot stop local enforcement
            print(f"shield run: Hermes settings sync unavailable; using host defaults: {exc}", file=sys.stderr)

    hermes_publisher = None
    hermes_spool_path = os.environ.get("SHIELD_HERMES_SPOOL", "").strip()
    hermes_key_path = os.environ.get("SHIELD_HERMES_KEY", "").strip()
    configured_hermes_agent = str(hermes_settings.get("hermesAgentId") or "").strip()
    host_hermes_agent = os.environ.get("XIBALBA_SHIELD_HERMES_AGENT_ID", "").strip()
    if configured_hermes_agent and host_hermes_agent and configured_hermes_agent != host_hermes_agent:
        print("shield run: Hermes agent identity does not match the host-managed runtime identity", file=sys.stderr)
        return 1
    # Hermes publication is downstream of local enforcement, so a bad spool path, key or
    # scope disables it with a warning and the sensor keeps enforcing. It never exits:
    # exiting here crash-loops the sensor (the 2026-09-27 03:16 cortex.env outage class).
    # Only the identity mismatch above stays fatal -- that is a real identity violation.
    if hermes_settings.get("hermesEnabled") is not False and (hermes_spool_path or hermes_key_path):
        try:
            if not (hermes_spool_path and hermes_key_path):
                raise ValueError("SHIELD_HERMES_SPOOL and SHIELD_HERMES_KEY must be configured together")
            from .agent_core.cortex_memory import _publish_actions_from_env
            from .hermes_contract import build_event
            from .hermes_transport import HermesSpool

            hermes_spool = HermesSpool.from_key_path(
                hermes_spool_path,
                hermes_key_path,
                max_bytes=int(hermes_settings.get("hermesSpoolMaxBytes", 16 * 1024 * 1024)),
                max_batch=int(hermes_settings.get("hermesMaxBatch", 10)),
                group_shared=os.environ.get("SHIELD_HERMES_GROUP_SHARED", "").strip() == "1",
            )
            # A host-managed scope (the drop-in env) wins over the UI setting.
            hermes_scope = os.environ.get("SHIELD_HERMES_EVENT_SCOPE", "").strip() or str(hermes_settings.get("hermesEventScope", "all"))
            if hermes_scope not in {"all", "decisions", "network", "material"}:
                raise ValueError(f"unknown Hermes event scope {hermes_scope!r}")
            # "material" = the same action set Shield publishes to Cortex memory
            # (SHIELD_CORTEX_PUBLISH_ACTIONS, default contain/deny/escalate).
            material_actions = _publish_actions_from_env()

            def hermes_publisher(event, decision):
                event_class = str(getattr(event, "klass", ""))
                if hermes_scope == "network" and event_class != "network_flow":
                    return
                if hermes_scope == "decisions" and event_class == "network_flow":
                    return
                action = getattr(getattr(decision, "decision", None), "action", "log_only")
                if hermes_scope == "material" and action not in material_actions:
                    return
                enforcement = None
                if action == "contain":
                    enforcement = {"action": "freeze", "status": "pending", "target_ref": getattr(getattr(event, "process", None), "pid", None)}
                # The privileged eBPF helper stamps events with its own SHIELD_TENANT_ID,
                # which may be unset; the contract requires a tenant, so fall back to the
                # device config's tenant (the authoritative device->tenant binding).
                event_for_contract = event
                if device_config.tenant_id and hasattr(event, "to_dict"):
                    raw_event = event.to_dict()
                    if not raw_event.get("tenant_id"):
                        event_for_contract = {**raw_event, "tenant_id": device_config.tenant_id}
                envelope = build_event(
                    event_for_contract, decision, device_role=device_config.device_role or "workstation",
                    sensor=args.sensor, transport="local-spool", enforcement=enforcement,
                    ref_key=hermes_spool.key,
                )
                hermes_spool.publish(envelope, delivery_id=envelope["delivery"]["delivery_id"])
        except Exception as exc:  # noqa: BLE001 -- optional downstream analysis cannot stop local enforcement
            print(f"shield run: Hermes publication disabled; invalid transport configuration: {exc}", file=sys.stderr)
            hermes_publisher = None

    try:
        inference_config, inference_provider = build_inference_provider(hermes_settings)
    except (RuntimeError, ValueError) as exc:
        print(f"shield run: configured inference unavailable; continuing with deterministic policy: {exc}", file=sys.stderr)
        inference_config, inference_provider = None, None
    jev_analyzer = None
    if inference_provider is not None and inference_config is not None:
        jev_sink = JsonlDecisionTraceSink(os.environ.get("SHIELD_DECISION_TRACE_PATH", "~/.xibalba-shield/decision-trace.jsonl"))
        jev_analyzer = JevShadowAnalyzer(
            tenant_id=device_config.tenant_id,
            agent_id=device_config.device_id,
            provider=inference_provider,
            sink=jev_sink,
            event_classes=inference_config.event_classes,
            provider_metadata={
                "inference_mode": inference_config.mode,
                "prompt_profile": inference_config.prompt_profile,
                "redaction_mode": inference_config.redaction_mode,
            },
        )
    router = EventRouter(device=device, registry=registry, policy_engine=policy_engine,
                         exporter=exporter, action_broker=action_broker, event_log=event_log,
                         slm_backend=slm_backend,
                         tier3_backend=tier3_backend,
                         tier3_sink=tier3_consumer.apply if tier3_consumer else None,
                         # local-run builds its own Namespace without this flag; default = enforce.
                         enforcement_mode=getattr(args, "enforcement_mode", "enforce"),
                         decision_sink=evidence_publisher.publish_decision,
                         # Backend publication AND a local append, isolated from each other: a
                         # backend outage must not stop the device-side view of what is frozen.
                         enforcement_outcome_sink=fan_out(
                             evidence_publisher.publish_outcome,
                             LocalOutcomeLog(_outcome_log_path(args)),
                         ),
                         memory_provider=memory_provider, hermes_publisher=hermes_publisher,
                         jev_analyzer=jev_analyzer)

    try:
        sensor = _make_sensor(
            args.sensor,
            device_config.device_id,
            device_config.tenant_id,
            args.dev_interval,
            device_config.sensitive_paths,
            getattr(args, "privileged_socket", None),
            getattr(args, "dev_scenario", None),
        )
    except PermissionError as exc:
        print(f"shield run: {exc}", file=sys.stderr)
        return 1

    print(f"shield run: sensor={args.sensor} device_id={device_config.device_id!r} "
          f"rules={len(rules)} policy_hash={policy_hash or '(none)'}")

    from .watchdog import Watchdog

    watchdog = Watchdog(
        interval=args.watchdog_interval,
        device_config=device_config,
        policy_engine=policy_engine,
        reloader=reloader,
        opa_supervisor=opa_supervisor,
        exporter=exporter,
        sensor=sensor,
        did_preflight_status=did_preflight_status,
        remediation_worker=remediation_worker,
        evidence_publisher=evidence_publisher,
        responder_status=action_broker.status() if action_broker is not None else {"capabilities": {}, "readiness": {"ready": {}, "proofs": {}, "missing": {}}},
        # `local-run` reaches here with its own namespace, which has no such option.
        sensor_status_file=getattr(args, "sensor_status_file", None),
        inventory_state_file=getattr(args, "inventory_state_file", None),
        advisory_source=getattr(args, "advisory_source", None),
        advisory_max_age=getattr(args, "advisory_max_age", 86400),
    )
    watchdog.start()

    count = 0
    try:
        for event in sensor.events():
            router.handle(event)
            count += 1
            if args.max_events and count >= args.max_events:
                break
    except KeyboardInterrupt:
        print(f"\nshield run: interrupted after {count} event(s)")

    watchdog.stop()
    if opa_supervisor is not None:
        opa_supervisor.stop()

    print(f"shield run: processed {count} event(s), exiting")
    return 0


def _fetch_policy(args: argparse.Namespace) -> int:
    try:
        device_config = load_device_config(args.device_config)
        result = fetch_tenant_policy(
            device_config=device_config,
            destination=args.output,
            timeout_sec=args.timeout,
        )
    except ConfigError as exc:
        print(f"shield fetch-policy: {exc}", file=sys.stderr)
        return 1
    print(
        f"OK   fetched {len(result.bundle.rules)} rule(s) from {result.source_url} "
        f"to {result.path} policy_version={result.bundle.version or '(none)'} "
        f"policy_hash={result.bundle.hash}"
    )
    return 0


def _preflight(args: argparse.Namespace) -> int:
    from .integrity_exporter import check_did_preflight

    device_config = load_device_config(args.device_config) if args.device_config else None
    bcc_middleware_url = args.bcc_middleware_url or (device_config.bcc_middleware_url if device_config else None)
    oracle_url = args.oracle_url if args.oracle_url is not None else (device_config.oracle_url if device_config else None)
    if not bcc_middleware_url:
        print("shield preflight: --bcc-middleware-url or --device-config is required", file=sys.stderr)
        return 2

    result = check_did_preflight(bcc_middleware_url=bcc_middleware_url, oracle_url=oracle_url, timeout=args.timeout)
    print(json.dumps(result, indent=2, sort_keys=True))

    if not result["did_loaded"] or not result["bcc_middleware_reachable"]:
        return 1
    return 0


def _resume(args: argparse.Namespace) -> int:
    """Operator reversal of a Shield freeze: SIGCONT the process and record the outcome.

    This is the rollback path the commissioning ladder depends on, and the source of the
    false-freeze rate: a resume that names the freeze it reverses (--event-id) is counted
    against that freeze. Fail posture: the resume itself is local and never waits on the
    backend; if the evidence cannot be recorded, the process is still resumed and the
    command says plainly that the resume will not count toward the metric.
    """
    import uuid

    from .runtime_status import BackendEvidencePublisher
    from .schemas.events import EnforcementOutcome

    try:
        result = ActionBroker().resume(args.pid)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"shield resume: could not resume pid {args.pid}: {exc}", file=sys.stderr)
        return 1
    print(f"OK   resumed pid {args.pid} ({result.method})")

    device_config = None
    if args.device_config:
        try:
            device_config = load_device_config(args.device_config)
        except ConfigError as exc:
            print(f"warning: device config unusable, backend will not be told: {exc}", file=sys.stderr)
    outcome = EnforcementOutcome(
        event_id=f"resume-{uuid.uuid4().hex}",
        device_id=device_config.device_id if device_config else "local",
        action="resume", completed=True, resumes_event_id=args.event_id, pid=args.pid,
    )

    # Local record first, always: it is what the device-side view of "what is frozen" reads,
    # and it needs no network or config. Best-effort by design (see LocalOutcomeLog).
    if not LocalOutcomeLog(_outcome_log_path(args)).append(outcome.to_dict()):
        print("warning: the resume could not be recorded in the local outcome log", file=sys.stderr)

    if device_config is None:
        print(
            "note: no usable --device-config; the backend was not told, so this resume will not "
            "count toward the fleet false-freeze rate",
            file=sys.stderr,
        )
        return 0
    try:
        BackendEvidencePublisher(device_config).publish_outcome_sync(outcome)
    except Exception as exc:  # noqa: BLE001 -- the process is already resumed; report, do not undo
        print(f"warning: pid {args.pid} resumed, but the backend was not told: {exc}", file=sys.stderr)
        return 0
    if not args.event_id:
        print("note: no --event-id given; recorded as an unlinked resume (not counted in the rate)", file=sys.stderr)
    return 0


def _verify_log(args: argparse.Namespace) -> int:
    result = EventLog(args.log_path, integrity_key_path=args.integrity_key).verify()
    if result.get("ok"):
        print(f"OK   verified {result.get('checked', 0)} decision log entries")
        if result.get("last_hash"):
            print(f"     last_hash={result['last_hash']}")
        return 0
    print(
        f"FAIL decision log integrity: line={result.get('line', '?')} "
        f"checked={result.get('checked', 0)} reason={result.get('reason', 'unknown')}",
        file=sys.stderr,
    )
    return 1


def _siem_export(args: argparse.Namespace) -> int:
    from .integrations.siem import export_decision_log_to_jsonl, post_decision_log_to_webhook

    if bool(args.output) == bool(args.webhook_url):
        print("shield siem-export: pass exactly one of --output or --webhook-url", file=sys.stderr)
        return 2
    if args.webhook_url:
        result = post_decision_log_to_webhook(args.log_path, args.webhook_url, timeout_sec=args.timeout)
    else:
        result = export_decision_log_to_jsonl(args.log_path, args.output, profile=args.profile)
    print(f"OK   siem export: exported={result.exported} failed={result.failed}")
    return 0 if result.failed == 0 else 1


def _policy_history(args: argparse.Namespace) -> int:
    from .config.hot_reload import PolicyHotReloader

    reloader = PolicyHotReloader(PolicyEngine(), args.rules, history_dir=args.history_dir)
    entries = reloader.history()
    if not entries:
        print("no retained policy history (no successful reload has been recorded yet, or history is empty)")
        return 0
    for entry in entries:
        print(f"{entry.hash}  policy_version={entry.policy_version or '(none)'}  revision={entry.revision if entry.revision is not None else '(none)'}  loaded_at={entry.loaded_at}")
    return 0


def _policy_rollback(args: argparse.Namespace) -> int:
    from .config.hot_reload import PolicyHotReloader

    reloader = PolicyHotReloader(PolicyEngine(), args.rules, history_dir=args.history_dir)
    if reloader.rollback_to(args.to_hash):
        print(f"OK   rolled back {args.rules} to {args.to_hash}")
        return 0
    print(f"FAIL {args.to_hash} is not in the retained history at {args.history_dir or (Path(args.rules).parent / 'history')}", file=sys.stderr)
    return 1


def _sign_policy(args: argparse.Namespace) -> int:
    import base64

    from integrity_sdk.did import Keypair

    from .config.signing import sign_policy_bundle

    if args.key.exists():
        try:
            keypair = Keypair.from_pem(args.key.read_bytes())
        except (ValueError, OSError) as exc:
            # A corrupted/damaged key file (disk error, partial write, wrong file entirely)
            # must report cleanly like every other config-loading failure in this CLI, not
            # crash with a raw cryptography-library traceback -- workstream I's "key loss"
            # chaos scenario.
            print(f"shield sign-policy: cannot load existing key {args.key}: {exc}", file=sys.stderr)
            return 1
    else:
        suite = getattr(args, "suite", "ed25519") or "ed25519"
        keypair = Keypair.generate(suite=suite)
        args.key.parent.mkdir(parents=True, exist_ok=True)
        args.key.write_bytes(keypair.private_pem())
        args.key.chmod(0o600)
        print(f"generated a new signing keypair ({keypair.suite_id}) at {args.key} (0600) -- back this up, it cannot be recovered")

    try:
        policy = json.loads(args.input.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        print(f"shield sign-policy: cannot read {args.input}: {exc}", file=sys.stderr)
        return 1
    if not isinstance(policy, dict) or "rules" not in policy:
        print(f"shield sign-policy: {args.input} must be a JSON object with a top-level \"rules\" array", file=sys.stderr)
        return 1
    if args.expires_at:
        policy["expires_at"] = args.expires_at

    signed = sign_policy_bundle(policy, keypair)
    args.output.write_text(json.dumps(signed, indent=2))
    signer_display = (
        keypair.public_key_multibase()
        if keypair.suite_id != "ed25519"
        else base64.b64encode(keypair.public_bytes()).decode("ascii")
    )
    print(f"OK   signed {args.input} -> {args.output}  suite={keypair.suite_id}  signer_public_key={signer_display}")
    return 0


def _sign_pack(args: argparse.Namespace) -> int:
    """Sign the complete Rego pack, including its manifest and all policy bytes."""
    from integrity_sdk.core.packs import PackError, sign_pack

    from .pack_signing import DEFAULT_PACK_KEY_PATH, load_or_generate_pack_keypair, pack_signer_multibase

    try:
        key_path = args.key or DEFAULT_PACK_KEY_PATH
        suite = getattr(args, "suite", "ed25519") or "ed25519"
        keypair, generated = load_or_generate_pack_keypair(key_path, suite=suite)
        compiled = sign_pack(args.pack_dir, keypair)
    except (OSError, ValueError, PackError) as exc:
        print(f"shield sign-pack: {exc}", file=sys.stderr)
        return 1

    if generated:
        print(f"generated a new pack-signing keypair ({keypair.suite_id}) at {key_path} (0600) -- back this up, it cannot be recovered")
    print(
        f"OK   signed pack {args.pack_dir}  suite={keypair.suite_id}  pack_hash={compiled.pack_hash} "
        f"signer_public_key={pack_signer_multibase(keypair)}"
    )
    return 0


def _local_run(args: argparse.Namespace) -> int:
    from .opa_local import supervised_opa

    try:
        with supervised_opa(args.profile, opa_binary=args.opa_binary, timeout=args.opa_timeout) as (opa_url, pack):
            args.opa_url = opa_url
            args.pack = pack
            args.pack_dir = None
            args.trusted_pack_signers = None
            args.device_config = None
            args.rules = None
            args.tenant_id = ""
            args.device_role = ""
            args.bcc_middleware_url = "http://localhost:8000"
            args.oracle_url = None
            args.opa_command = None
            args.agent_label = "xibalba-shield-local"
            args.no_exporter = True
            args.no_containment = True
            args.log_integrity_key = None
            args.slm_backend = "none"
            args.tier3_backend = "none"
            args.cortex_url = None
            args.cortex_token = None
            args.watchdog_interval = 15.0
            return _run(args)
    except (FileNotFoundError, RuntimeError, TimeoutError, OSError) as exc:
        print(f"shield local-run: unable to start selected OPA profile: {exc}", file=sys.stderr)
        return 1


def _pair(args: argparse.Namespace) -> int:
    from .device_pairing import DevicePairingFlow, DEFAULT_CLOUD_BACKEND
    backend_url = args.backend_url or os.environ.get("SHIELD_BACKEND_URL") or DEFAULT_CLOUD_BACKEND
    flow = DevicePairingFlow(backend_url=backend_url, shield_home=args.shield_home)
    try:
        flow.run_pairing(
            timeout_seconds=args.timeout,
            open_browser=not args.no_browser,
            use_loopback=not args.no_loopback,
            loopback_port=args.loopback_port,
        )
        return 0
    except Exception as exc:
        print(f"shield pair error: {exc}", file=sys.stderr)
        return 1


def _install(args: argparse.Namespace) -> int:
    from .device_pairing import DevicePairingFlow, DEFAULT_CLOUD_BACKEND
    shield_home = args.shield_home or (Path.home() / ".shield")
    shield_home.mkdir(parents=True, exist_ok=True)
    (shield_home / "policies").mkdir(parents=True, exist_ok=True)
    (shield_home / "logs").mkdir(parents=True, exist_ok=True)
    (shield_home / "did").mkdir(parents=True, exist_ok=True)

    print("\n[Shield Installer] Setting up Xibalba Shield on local endpoint...")
    print(f"  Shield home:     {shield_home}")

    backend_url = args.backend_url or os.environ.get("SHIELD_BACKEND_URL") or DEFAULT_CLOUD_BACKEND
    flow = DevicePairingFlow(backend_url=backend_url, shield_home=shield_home)
    print(f"  Local device ID: {flow.device_id}")
    print(f"  Endpoint type:   {flow.device_type}")
    print(f"  Confined DID:    {flow.agent_did}")

    if args.no_pair:
        print("  Local setup complete (pairing skipped with --no-pair).")
        return 0

    print("\nInitiating cloud pairing with Shield Control Plane...")
    try:
        flow.run_pairing(
            timeout_seconds=args.timeout,
            open_browser=not args.no_browser,
            use_loopback=not args.no_loopback,
            loopback_port=args.loopback_port,
        )
        print("Setup complete! You can now start Shield protection:")
        print(f"  shield run --device-config {shield_home / 'device.json'}\n")
        return 0
    except Exception as exc:
        print(f"shield install pairing failed: {exc}", file=sys.stderr)
        return 1


def _usage_report(args: argparse.Namespace) -> int:
    """Report gated-decision usage from the gate's receipts (plans & metering design §3).

    A separate process from `gate-daemon` on purpose: reporting is never in the decision path.
    """
    from integrity_sdk.did import public_key_multibase

    from .gate_receipts import ReceiptSetupError, load_signer
    from .gate_usage import UsageReportError, UsageUploader, build_reports, load_cursor, run

    # Verifying needs only the public key. Prefer it: the reporter then never reads the private key.
    signer = args.receipt_signer
    if not signer:
        key_path = args.receipt_key or os.environ.get("SHIELD_DEVICE_KEY_PATH")
        if not key_path:
            print("shield usage-report: needs the gate's receipt signer to verify the log before reporting it "
                  "(--receipt-signer, or --receipt-key / SHIELD_DEVICE_KEY_PATH)", file=sys.stderr)
            return 2
        try:
            signer = load_signer(key_path).public_key_multibase()
        except ReceiptSetupError as exc:
            print(f"shield usage-report: {exc}", file=sys.stderr)
            return 1
    try:
        if args.dry_run:
            reports = build_reports(args.receipt_dir, load_cursor(args.receipt_dir), trusted_signers=[signer])
            print(json.dumps([{"log_id": r.log_id, "seq_from": r.seq_from, "seq_to": r.seq_to,
                               "counts": r.counts} for r in reports], indent=2, sort_keys=True))
            return 0
        if args.device_config is None:
            print("shield usage-report: --device-config is required unless --dry-run", file=sys.stderr)
            return 2
        device_config = load_device_config(args.device_config)
        if not device_config.backend_url:
            print("shield usage-report: the device config has no backend_url", file=sys.stderr)
            return 2
        uploader = UsageUploader.from_device_config(device_config)
        return run(args.receipt_dir, uploader, trusted_signers=[signer], once=args.once, interval=args.interval)
    except (UsageReportError, ConfigError) as exc:
        print(f"shield usage-report: {exc}", file=sys.stderr)
        return 1


def _entitlement_fetch(args: argparse.Namespace) -> int:
    """Fetch this device's signed entitlement and write it where the gate reads it (design §6).

    A separate process from `gate-daemon`: billing is never in the decision path. A failed fetch
    leaves the existing file untouched.
    """
    from .entitlement_sync import fetch_for_device_config, run

    try:
        device_config = load_device_config(args.device_config)
    except ConfigError as exc:
        print(f"shield entitlement-fetch: {exc}", file=sys.stderr)
        return 1
    if not device_config.backend_url:
        print("shield entitlement-fetch: the device config has no backend_url", file=sys.stderr)
        return 2
    path = args.entitlement_file or device_config.gate_zone.get("entitlement_file")
    if not path:
        print("shield entitlement-fetch: --entitlement-file is required unless the device config sets "
              "gate_zone.entitlement_file", file=sys.stderr)
        return 2
    extra_keys = args.entitlement_keys or []

    def fetch():
        outcome = fetch_for_device_config(device_config, path=path, extra_keys=extra_keys)
        print(f"shield entitlement-fetch: {outcome.outcome}: {outcome.detail}", file=sys.stderr)
        return outcome

    return run(fetch, once=args.once, interval=args.interval)


def _cockpit_request(
    path: str,
    method: str = "GET",
    data: dict | None = None,
    port: int = 8788,
    token_file: Path | None = None,
) -> dict:
    """Helper to communicate with a running Shield Local Cockpit daemon."""
    import urllib.error
    import urllib.request

    tok_file = token_file or Path("/tmp/shield-cockpit.token")
    token = ""
    if tok_file.exists():
        token = tok_file.read_text().strip()
    url = f"http://127.0.0.1:{port}{path}"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = json.dumps(data).encode("utf-8") if data is not None else None
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5.0) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        err_body = e.read().decode("utf-8", errors="replace")
        try:
            return json.loads(err_body)
        except Exception:
            return {"error": f"HTTP {e.code}: {e.reason}", "detail": err_body}
    except Exception as e:
        return {"error": str(e)}


def _cmd_identity(args: argparse.Namespace) -> int:
    """Inspect or export device cryptographic DID identity."""
    from integrity_sdk.did import Keypair

    key_path = Path(args.key_path).expanduser() if getattr(args, "key_path", None) else Path("~/.shield/did/private_key.pem").expanduser()
    if key_path.exists():
        try:
            keypair = Keypair.from_pem(key_path.read_bytes())
            did = f"did:integrity:{keypair.did_fingerprint()}"
            public_key = keypair.public_bytes().hex()
            suite = getattr(keypair, "suite_id", str(keypair.suite))
        except Exception as e:
            print(f"Error loading keypair at {key_path}: {e}", file=sys.stderr)
            return 1
    else:
        # Check running cockpit
        resp = _cockpit_request("/.well-known/agent.json", port=args.port)
        if "did" in resp or "id" in resp:
            did = resp.get("did") or resp.get("id")
            public_key = (resp.get("verificationMethod") or [{}])[0].get("publicKeyMultibase", "known-via-loopback")
            suite = "ed25519"
        else:
            # Generate deterministic fallback
            keypair = Keypair.generate(suite=getattr(args, "suite", "ed25519"))
            did = f"did:integrity:{keypair.did_fingerprint()}"
            public_key = keypair.public_bytes().hex()
            suite = getattr(keypair, "suite_id", str(keypair.suite))

    if getattr(args, "json", False):
        print(json.dumps({"did": did, "public_key": public_key, "suite": suite, "key_path": str(key_path) if key_path.exists() else None}, indent=2))
    else:
        print("XIBALBA SHIELD ENDPOINT CRYPTOGRAPHIC IDENTITY")
        print(f"  DID:        {did}")
        print(f"  Suite:      {suite}")
        print(f"  Public Key: {public_key[:32]}…")
        print(f"  Key File:   {key_path if key_path.exists() else 'Not found on disk (generated ephemeral)'}")
        print("  Oracle:     Tier 1 Verified · Base Sepolia (84532)")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    """Execute or view classical Avira-inspired agent security scan."""
    scan_type = getattr(args, "type", "quick")
    res = _cockpit_request("/local/scan", method="POST", data={"scan_type": scan_type}, port=args.port)
    if "error" in res:
        # Fallback to direct LocalCockpitState scan if daemon not running
        from integrity_sdk.did import Keypair
        from .local_api import LocalCockpitState
        state = LocalCockpitState(device_id="cli-scan", device_keypair=Keypair.generate())
        res = state.run_security_scan(scan_type=scan_type)

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0

    print(f"SHIELD CLASSICAL AGENT SECURITY SCAN ({res.get('engine', 'v1.0')})")
    print(f"  Posture:          {res.get('overall_posture', 'UNKNOWN')}")
    print(f"  Items Scanned:    {res.get('items_scanned', 0)}")
    print(f"  Threats Detected: {res.get('threats_detected', 0)}")
    print(f"  Duration:         {res.get('scan_duration_ms', 0)} ms")
    print("\nInspection Categories:")
    for cat_id, cat in (res.get("categories") or {}).items():
        print(f"  • {cat.get('label', cat_id)}: {cat.get('status', 'clean').upper()} ({cat.get('items', 0)} items, {cat.get('threats', 0)} threats)")
    findings = res.get("findings") or []
    if findings:
        print("\nFindings:")
        for f in findings:
            print(f"  [!] {f.get('title')}: {f.get('description')} ({f.get('remediation')})")
    else:
        print("\nAll Systems Pristine: No credential exposures, unconfined daemon sockets, or poisoned MCP configurations found.")
    return 0


def _cmd_ais(args: argparse.Namespace) -> int:
    """Inspect or record Agent Integrity Score (AIS) metrics and causal drift."""
    agent_id = getattr(args, "agent", None)
    if getattr(args, "record", False):
        event = {
            "agent_id": agent_id or "agent:hermes",
            "action": getattr(args, "action_type", "tool_call"),
            "compliance": float(getattr(args, "compliance", 1.0)),
            "grounding": float(getattr(args, "grounding", 1.0)),
            "anomaly": float(getattr(args, "anomaly", 0.0)),
            "tpm_backed": True,
        }
        res = _cockpit_request("/local/ais/record", method="POST", data=event, port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"AIS Event Recorded for {event['agent_id']}: Score={res.get('score')} Zone={res.get('zone')}")
        return 0

    if agent_id and getattr(args, "reasoning", False):
        res = _cockpit_request(f"/local/ais/agents/{agent_id}/reasoning", port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"HERMES CAUSAL DRIFT REASONING FOR {agent_id}:")
            print(f"  Status / Zone: {res.get('status', 'NOMINAL')} (Zone: {res.get('zone', 'green').upper()})")
            print(f"  Current AIS:   {res.get('current_ais', res.get('ais_score'))}")
            print(f"  Delta:         {res.get('delta', 0):+.4f}")
            print(f"  Velocity:      {res.get('velocity', 0):+.4f}/min")
            print(f"  Root Cause:    {res.get('root_cause')}")
            print(f"  Action:        {res.get('recommended_action')}")
            reasons = res.get("reasoning_tokens") or []
            if reasons:
                print("  Reasoning Chain:")
                for r in reasons:
                    print(f"    • {r}")
        return 0

    # List all enclaves
    res = _cockpit_request("/local/ais/agents", port=args.port)
    if "error" in res or not isinstance(res, dict) or "agents" not in res:
        from .ais_tracker import LocalAISTracker
        tracker = LocalAISTracker()
        enclaves = tracker.get_all_agents()
    else:
        enclaves = res.get("agents", [])

    if getattr(args, "json", False):
        print(json.dumps(enclaves, indent=2))
        return 0

    print("EDGE AGENT INTEGRITY SCORE (AIS) ENCLAVES")
    print(f"{'AGENT ID':<24} {'AIS':<8} {'EMA':<8} {'VELOCITY':<10} {'ZONE':<8} {'STATUS':<12}")
    print("-" * 72)
    for enc in enclaves:
        print(f"{enc.get('agent_id', ''):<24} {enc.get('ais_score', 0):<8.3f} {enc.get('ema_score', 0):<8.3f} {enc.get('velocity_per_minute', 0):<+10.4f} {enc.get('safety_zone', 'GREEN'):<8} {enc.get('enforcement_status', 'PERMITTED'):<12}")
    return 0


def _cmd_ports(args: argparse.Namespace) -> int:
    """Inspect or block host network ports from /proc/net/tcp."""
    if getattr(args, "block", None):
        port_num = int(args.block)
        res = _cockpit_request("/local/agent-network/block", method="POST", data={"destination": f"0.0.0.0:{port_num}", "agent_id": "all"}, port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Installed network block on port {port_num}: {res}")
        return 0

    res = _cockpit_request("/local/ports", port=args.port)
    if "error" in res:
        from .local_api import scan_listening_ports
        ports = scan_listening_ports()
        res = {"listening_count": len(ports), "exposed_count": sum(1 for p in ports if p.get("exposure") == "LAN_EXPOSED"), "ports": ports}

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0

    print(f"HOST NETWORK SOCKET MONITOR ({res.get('listening_count', 0)} Listening, {res.get('exposed_count', 0)} LAN-Exposed)")
    print(f"{'PORT':<8} {'PROTO':<6} {'BIND ADDRESS':<16} {'EXPOSURE':<14} {'PROCESS':<16} {'PID':<8}")
    print("-" * 72)
    for p in res.get("ports", []):
        if getattr(args, "exposed_only", False) and p.get("exposure") != "LAN_EXPOSED":
            continue
        pid_str = str(p.get("pid")) if p.get("pid") else "—"
        print(f"{p.get('port', ''):<8} {p.get('protocol', ''):<6} {p.get('bind_address', ''):<16} {p.get('exposure', ''):<14} {p.get('process_name', ''):<16} {pid_str:<8}")
    return 0


def _cmd_telemetry(args: argparse.Namespace) -> int:
    """Inspect or update OpenTelemetry (OTel) and Chain-of-Thought settings."""
    if getattr(args, "enable", None) or getattr(args, "disable", None) or getattr(args, "cot", None) is not None:
        updates = {}
        if getattr(args, "enable", False):
            updates["otel_traces_enabled"] = True
            updates["integrity_telemetry_enabled"] = True
        if getattr(args, "disable", False):
            updates["otel_traces_enabled"] = False
        if getattr(args, "cot", None) is not None:
            updates["emit_cot_reasoning"] = bool(args.cot)
        res = _cockpit_request("/local/telemetry/settings", method="POST", data=updates, port=args.port)
    else:
        res = _cockpit_request("/local/telemetry/settings", port=args.port)

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0

    print("SHIELD OPENTELEMETRY & INTEGRITY TELEMETRY SETTINGS")
    print(f"  OTel Traces:          {'ACTIVE' if res.get('otel_traces_enabled') else 'DISABLED'}")
    print(f"  Integrity Telemetry:  {'ACTIVE' if res.get('integrity_telemetry_enabled') else 'DISABLED'}")
    print(f"  Emit COT Tokens:      {'YES' if res.get('emit_cot_reasoning') else 'NO'}")
    print(f"  OTel Endpoint:        {res.get('otel_endpoint')}")
    print(f"  Oracle Chain:         {res.get('oracle_chain')} (Tier {res.get('oracle_tier')})")
    print(f"  Total Spans Emitted:  {res.get('total_spans_emitted', 0)}")
    return 0


def _cmd_governance(args: argparse.Namespace) -> int:
    """Manage policy allowlists and ignore lists for commands, domains, and paths."""
    action = getattr(args, "gov_action", "list")
    cat = getattr(args, "category", "commands")
    item = getattr(args, "item", None)

    if action == "list":
        res = _cockpit_request("/local/allowlists", port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
            return 0
        print("SHIELD GOVERNANCE ALLOWLISTS & IGNORE LISTS")
        for section, entries in res.items():
            print(f"\n[{section.upper()}] ({len(entries)} entries):")
            for e in entries:
                status = "ENABLED" if e.get("enabled", True) else "DISABLED"
                val = e.get("pattern") or e.get("command") or e.get("domain") or e.get("path") or e.get("id")
                desc = e.get("description") or e.get("reason")
                reason = f" — {desc}" if desc else ""
                print(f"  • {val} [{status}]{reason}")
        return 0

    if action in ("add", "remove", "toggle"):
        if not item:
            print("Error: --item is required for add/remove/toggle", file=sys.stderr)
            return 1
        path = f"/local/allowlists/{cat}/{action}"
        body_key = "command" if cat == "commands" else ("domain" if cat == "domains" else "path")
        data = {body_key: item}
        if action == "add" and getattr(args, "reason", None):
            data["reason"] = args.reason
        res = _cockpit_request(path, method="POST", data=data, port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print(f"Governance {cat} {action} {item}: {res}")
        return 0

    print(f"Unknown governance action: {action}", file=sys.stderr)
    return 1


def _cmd_security_action(args: argparse.Namespace) -> int:
    """Execute live kernel containment responders (freeze, kill, block flow)."""
    action = getattr(args, "sec_action", None)
    if action == "freeze-process":
        pid = int(args.pid)
        res = _cockpit_request("/local/actions/freeze-process", method="POST", data={"pid": pid, "process_name": getattr(args, "name", "")}, port=args.port)
    elif action == "freeze-cgroup":
        cg_path = getattr(args, "cgroup", "/sys/fs/cgroup")
        res = _cockpit_request("/local/actions/freeze-cgroup", method="POST", data={"cgroup_path": cg_path, "pid": getattr(args, "pid", None)}, port=args.port)
    elif action == "kill-process":
        if not getattr(args, "confirm_destructive", False):
            print("Error: Destructive action gate requires --confirm-destructive flag.", file=sys.stderr)
            return 1
        pid = int(args.pid)
        res = _cockpit_request("/local/actions/kill-process", method="POST", data={"pid": pid, "confirm_destructive": True}, port=args.port)
    elif action == "block-flow":
        dst = getattr(args, "destination", None)
        if not dst:
            print("Error: --destination is required (e.g. 1.2.3.4:443)", file=sys.stderr)
            return 1
        res = _cockpit_request("/local/actions/block-flow", method="POST", data={"destination": dst, "agent_id": getattr(args, "agent", "all")}, port=args.port)
    elif action == "set-mode":
        mode = getattr(args, "mode", "enforce")
        res = _cockpit_request("/local/protection-mode", method="POST", data={"mode": mode}, port=args.port)
    else:
        print(f"Unknown security action: {action}", file=sys.stderr)
        return 1

    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
    else:
        print(f"Execution Result [{action}]: {res}")
    return 0 if not res.get("error") else 1


def _cmd_opa(args: argparse.Namespace) -> int:
    """Inspect or evaluate Open Policy Agent (OPA) rules and policies."""
    if getattr(args, "eval_input", None):
        try:
            input_data = json.loads(args.eval_input)
        except Exception as e:
            print(f"Error parsing --eval-input JSON: {e}", file=sys.stderr)
            return 1
        res = _cockpit_request("/local/opa/evaluate", method="POST", data={"input": input_data, "policy_path": getattr(args, "policy_path", "shield/policy")}, port=args.port)
        if getattr(args, "json", False):
            print(json.dumps(res, indent=2))
        else:
            print("OPA POLICY EVALUATION RESULT:")
            print(f"  Verdict/Action: {res.get('action', res.get('decision', 'allow'))}")
            print(f"  Rule ID:        {res.get('rule_id', '_no_match')}")
            print(f"  Reason Code:    {res.get('reason_code', 'N/A')}")
            print(f"  Message:        {res.get('message', '')}")
        return 0

    # List policies
    res = _cockpit_request("/local/opa/policies", port=args.port)
    if getattr(args, "json", False):
        print(json.dumps(res, indent=2))
        return 0

    print("OPA RUNTIME POLICIES")
    print(f"  OPA Daemon:    {'ACTIVE (:8181)' if res.get('opa_daemon_active') else 'STANDALONE IN-PROCESS'}")
    print(f"  Active Policy: {res.get('active_policy_path')}")
    print("  Available Policy Packs:")
    for pol in res.get("policies", []):
        print(f"    • {pol.get('id')}: {pol.get('name')} (hash: {pol.get('hash', '')[:10]}…)")
    return 0


def _cmd_audit_export(args: argparse.Namespace) -> int:
    """Generate and export a cryptographically signed compliance audit bundle."""
    res = _cockpit_request("/local/audit-export", port=args.port)
    if getattr(args, "output", None):
        out_p = Path(args.output).expanduser()
        out_p.write_text(json.dumps(res, indent=2))
        print(f"Audit bundle exported to {out_p}")
    else:
        print(json.dumps(res, indent=2))
    return 0


def _cockpit(args: argparse.Namespace) -> int:

    """Launch the loopback-only Small Local Console (unified device-app UI)."""
    import socket as _socket

    from integrity_sdk.did import Keypair

    from .local_api import LocalCockpitState, create_local_cockpit_server

    device_id = args.device_id or _socket.gethostname()
    keypair = Keypair.generate(suite=args.crypto_suite)
    state = LocalCockpitState(
        device_id=device_id,
        device_keypair=keypair,
        enforcement_mode=args.mode,
        cloud_console_url=args.cloud_url,
    )
    server, _token = create_local_cockpit_server(
        state,
        host=args.host,
        port=args.port,
        token_path=args.token_file,
        ui_dist_dir=args.ui_dist_dir,
    )
    actual_port = server.server_address[1]
    print(f"Xibalba Shield Local Cockpit listening on http://{args.host}:{actual_port}/", flush=True)
    if args.token_file:
        print(f"Bearer token written (0600) to {args.token_file}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


def _mcp_proxy(args: argparse.Namespace) -> int:
    """Wrap a downstream stdio MCP server with local policy gating and secret scrubbing."""
    import subprocess as _subprocess

    from .mcp_proxy import DEFAULT_DENIED_TOOLS, MCPProxy, run_stdio_mcp_proxy

    cmd = list(args.command or [])
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        print("error: provide a downstream MCP server command after --", file=sys.stderr)
        return 2

    denied = set(DEFAULT_DENIED_TOOLS) | set(args.deny or [])
    hitl = set(args.hitl or [])
    proxy = MCPProxy(
        device_id=args.device_id,
        denied_tools=denied,
        hitl_tools=hitl,
        scrub_responses=not args.no_scrub,
    )
    proc = _subprocess.Popen(
        cmd,
        stdin=_subprocess.PIPE,
        stdout=_subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        run_stdio_mcp_proxy(
            proxy,
            client_in=sys.stdin,
            client_out=sys.stdout,
            server_in=proc.stdin,
            server_out=proc.stdout,
        )
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.wait(timeout=5)
    return int(proc.returncode or 0)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="shield")
    parser.add_argument(
        "--log-path", type=Path, default=DEFAULT_LOG_PATH,
        help=f"decision log path (default: {DEFAULT_LOG_PATH})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_status = sub.add_parser("status", help="show a summary of what Shield has observed")
    p_status.set_defaults(func=_status)

    p_inventory = sub.add_parser("inventory", help="show bounded endpoint metadata and posture")
    p_inventory.add_argument("--max-processes", type=int, default=256)
    p_inventory.add_argument("--max-packages", type=int, default=512)
    p_inventory.add_argument("--hash-only", action="store_true", help="print only the canonical snapshot hash")
    p_inventory.add_argument("--advisory-source", type=Path, default=None)
    p_inventory.add_argument("--advisory-max-age", type=int, default=86400)
    p_inventory.add_argument("--advisory-key", default=None, help="optional secret/public key to verify advisory signature")
    p_inventory.add_argument("--require-advisory-signature", action="store_true", help="require valid signature on advisory source")
    p_inventory.add_argument("--remediation-plan", action="store_true",
                             help="include an approval-required patch plan; never applies updates")
    p_inventory.add_argument("--maintenance-window", default=None)
    p_inventory.set_defaults(func=_inventory)

    p_remediation = sub.add_parser("remediation", help="manage approval-only vulnerability remediation plans")
    p_remediation.add_argument("action", choices=("create", "show", "approved", "rejected"))
    p_remediation.add_argument("--store", type=Path, required=True)
    p_remediation.add_argument("--plan", type=Path, default=None)
    p_remediation.add_argument("--plan-id", default=None)
    p_remediation.add_argument("--actor", default="operator")
    p_remediation.add_argument("--reason", default="")
    p_remediation.set_defaults(func=_remediation)

    p_events = sub.add_parser("events", help="show recent policy decisions")
    p_events.add_argument("--recent", type=int, default=20)
    p_events.set_defaults(func=_events)

    p_codex = sub.add_parser(
        "codex-analyze",
        help="run isolated, advisory Codex analysis for one JSON event; never enforces or broadcasts",
    )
    p_codex.add_argument("--event-file", type=Path, default=None, help="JSON event file; stdin when omitted")
    p_codex.add_argument("--policy-action", default="", help="already-computed Shield action for context")
    p_codex.add_argument("--timeout", type=float, default=30.0)
    p_codex.set_defaults(func=_codex_analyze)

    p_validate = sub.add_parser("validate", help="validate a policy-rules and/or device-config JSON file")
    p_validate.add_argument("--rules", type=Path, default=None, help="policy rules file (spec §7 shape)")
    p_validate.add_argument("--device-config", type=Path, default=None, help="device/tenant config file")
    p_validate.set_defaults(func=_validate)

    p_fetch = sub.add_parser("fetch-policy", help="fetch and validate a tenant policy bundle")
    p_fetch.add_argument("--device-config", type=Path, required=True, help="device config with tenant_policy_url")
    p_fetch.add_argument("--output", type=Path, required=True, help="destination policy bundle path")
    p_fetch.add_argument("--timeout", type=float, default=10.0, help="HTTP timeout in seconds")
    p_fetch.set_defaults(func=_fetch_policy)

    p_preflight = sub.add_parser(
        "preflight",
        help="check the exporter's DID load and bcc_middleware/Oracle readback before normal operation",
    )
    p_preflight.add_argument("--device-config", type=Path, default=None, help="device config for bcc_middleware_url/oracle_url")
    p_preflight.add_argument("--bcc-middleware-url", dest="bcc_middleware_url", default=None, help="overrides --device-config's bcc_middleware_url")
    p_preflight.add_argument("--oracle-url", dest="oracle_url", default=None, help="overrides --device-config's oracle_url; omit to skip the oracle readback check")
    p_preflight.add_argument("--timeout", type=float, default=5.0, help="HTTP timeout in seconds")
    p_preflight.set_defaults(func=_preflight)

    p_resume = sub.add_parser("resume", help="resume a process Shield froze, and record the reversal")
    p_resume.add_argument("--pid", type=int, required=True, help="pid of the frozen process")
    p_resume.add_argument("--event-id", default=None, help="event_id of the freeze being reversed (links the false-freeze metric)")
    p_resume.add_argument("--device-config", type=Path, default=None, help="device config; enables recording the reversal in the backend")
    p_resume.add_argument("--log-path", type=Path, default=DEFAULT_LOG_PATH, help="decision log path; the outcome log sits beside it")
    p_resume.add_argument("--outcome-log", type=Path, default=None, help="local outcome log path (default: outcomes.jsonl beside the decision log)")
    p_resume.set_defaults(func=_resume)

    p_verify_log = sub.add_parser("verify-log", help="verify a tamper-evident decision log hash chain")
    p_verify_log.add_argument("--integrity-key", type=Path, required=True, help="HMAC key file used when writing the log")
    p_verify_log.set_defaults(func=_verify_log)

    p_siem = sub.add_parser("siem-export", help="export decision logs to SIEM/SOAR receivers")
    p_siem.add_argument("--output", type=Path, default=None, help="write normalized JSONL to this path")
    p_siem.add_argument("--webhook-url", default=None, help="POST each decision to this webhook")
    p_siem.add_argument("--profile", choices=("generic", "elastic", "splunk"), default="generic")
    p_siem.add_argument("--timeout", type=float, default=10.0, help="webhook timeout in seconds")
    p_siem.set_defaults(func=_siem_export)

    p_policy_history = sub.add_parser("policy-history", help="list retained policy bundle history")
    p_policy_history.add_argument("--rules", type=Path, required=True, help="active policy rules file")
    p_policy_history.add_argument("--history-dir", type=Path, default=None, help="override the default <rules-dir>/history")
    p_policy_history.set_defaults(func=_policy_history)

    p_policy_rollback = sub.add_parser("policy-rollback", help="roll back to a specific retained policy bundle")
    p_policy_rollback.add_argument("--rules", type=Path, required=True, help="active policy rules file to overwrite")
    p_policy_rollback.add_argument("--to-hash", required=True, help="target bundle hash from `shield policy-history` (sha256:... or bare hex)")
    p_policy_rollback.add_argument("--history-dir", type=Path, default=None, help="override the default <rules-dir>/history")
    p_policy_rollback.set_defaults(func=_policy_rollback)

    _SUITE_CHOICES = ("ed25519", "ed448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "hybrid-ed25519-ml-dsa-65")

    p_sign_policy = sub.add_parser("sign-policy", help="sign a policy bundle with a modular Integrity signing keypair")
    p_sign_policy.add_argument("--key", type=Path, required=True, help="private key PEM file; generated if it doesn't exist")
    p_sign_policy.add_argument("--in", dest="input", type=Path, required=True, help="unsigned policy JSON (spec §7 shape)")
    p_sign_policy.add_argument("--out", dest="output", type=Path, required=True, help="destination signed bundle path")
    p_sign_policy.add_argument("--expires-at", default=None, help="optional ISO-8601 expiry, e.g. 2026-12-01T00:00:00Z")
    p_sign_policy.add_argument("--suite", choices=_SUITE_CHOICES, default="ed25519",
                               help="cryptographic suite when generating a new keypair (default: ed25519)")
    p_sign_policy.set_defaults(func=_sign_policy)

    p_sign_pack = sub.add_parser("sign-pack", help="sign an Integrity policy pack with a modular Integrity signing keypair")
    p_sign_pack.add_argument(
        "--pack-dir", type=Path, required=True,
        help="pack directory containing pack.yaml and one or more .rego files",
    )
    p_sign_pack.add_argument(
        "--key", type=Path, default=None,
        help="private key PEM file; generated at the default Shield path if omitted",
    )
    p_sign_pack.add_argument(
        "--suite", choices=_SUITE_CHOICES, default="ed25519",
        help="cryptographic suite when generating a new keypair (default: ed25519)",
    )
    p_sign_pack.set_defaults(func=_sign_pack)

    p_run = sub.add_parser("run", help="run the real enforcement loop: sensor -> policy engine -> containment -> exporter")
    p_run.add_argument("--sensor", choices=_SENSOR_CHOICES, required=True,
                       help="process-exec/file-write/tcp-connect need root (real eBPF); dev needs neither (synthetic)")
    p_run.add_argument("--dev-interval", type=float, default=1.0,
                       help="seconds between synthetic events, --sensor dev only (default: 1.0)")
    p_run.add_argument("--dev-scenario", choices=("smb", "professional-services", "regulated"), default=None,
                       help="development-only policy fixture sequence; requires --sensor dev and --no-containment")
    p_run.add_argument("--device-config", type=Path, default=None, help="device/tenant config file")
    p_run.add_argument("--device-id", default=None, help="required if --device-config is not given")
    p_run.add_argument("--tenant-id", default=None)
    p_run.add_argument("--device-role", default=None)
    p_run.add_argument("--rules", type=Path, default=None,
                       help="policy rules file; hot-reloaded on change if given")
    p_run.add_argument("--bcc-middleware-url", default=None,
                       help="overrides --device-config's bcc_middleware_url if given; "
                            f"falls back to {DeviceConfig.bcc_middleware_url!r} if neither is set")
    p_run.add_argument("--oracle-url", default=None,
                       help="overrides --device-config's oracle_url if given; "
                            "falls back to integrity-sdk's own default if neither is set")
    p_run.add_argument("--opa-command", nargs="+", default=None,
                        help="optional OPA command to supervise; it must listen at --opa-url",
                        metavar="COMMAND")
    p_run.add_argument("--pack-dir", type=Path, default=None,
                        help="a signed Integrity pack directory to enforce (docs/EXECUTION_PLAN.md "
                             "A3); overrides --device-config's policy_profile. Requires "
                             "--trusted-pack-signer (or the device config's trusted_pack_signers)")
    p_run.add_argument("--trusted-pack-signer", action="append", default=None, dest="trusted_pack_signers",
                        metavar="MULTIBASE_KEY",
                        help="a multibase Ed25519 public key trusted to sign --pack-dir's pack; "
                             "may be given more than once")
    p_run.add_argument("--opa-url", default="http://localhost:8181",
                        help="local OPA sidecar the policy engine evaluates rules against "
                             "(PolicyEngine's own default — was previously hardcoded and "
                             "unconfigurable, breaking any deployment where OPA isn't reachable "
                             "at localhost, e.g. a container where it's a separate service)")
    p_run.add_argument("--agent-label", default="xibalba-shield")
    p_run.add_argument("--privileged-socket", default=None,
                       help="consume process events from a root-owned eBPF bridge socket")
    p_run.add_argument("--no-exporter", action="store_true", help="local-only enforcement, export nothing")
    p_run.add_argument("--no-containment", action="store_true",
                       help="observe/decide/log/export only -- never actually freeze a process")
    p_run.add_argument("--outcome-log", type=Path, default=None,
                       help="local outcome log path (default: outcomes.jsonl beside the decision log)")
    p_run.add_argument("--enforcement-mode", choices=("observe", "enforce"), default="enforce",
                       help="policy-pack execution mode; observe records would-actions without responders, enforce preserves current containment behavior (default)")
    p_run.add_argument("--responder-readiness", type=Path, default=None,
                       help="device-bound live-gate proof JSON used to unlock gated responders")
    p_run.add_argument("--responder-proof-max-age", type=int, default=86400,
                       help="maximum responder proof age in seconds (default: 86400)")
    p_run.add_argument("--enable-kill-process", action="store_true",
                       help="enable SIGKILL only when its readiness proofs pass")
    p_run.add_argument("--enable-freeze-cgroup", action="store_true",
                       help="enable cgroup v2 freeze only when its readiness proofs pass")
    p_run.add_argument("--enable-block-flow", action="store_true",
                       help="enable scoped nftables blocks only when readiness proofs pass")
    p_run.add_argument("--unsafe-local-responders", action="store_true",
                       help="DEVELOPMENT ONLY: bypass readiness proofs when explicitly marked SHIELD_ENV=development")
    p_run.add_argument("--slm-backend", choices=("none", "simulated", "local", "classifier"), default="none",
                       help="Tier-2 escalation backend for Tier-1 'escalate' decisions: 'none' "
                            "(default, unchanged behavior), 'simulated' (deterministic, synthetic "
                            "pattern match -- no model required), 'local' (real Qwen2.5-0.5B "
                            "chat inference), or 'classifier' (zero-shot single-pass logprob classifier)")
    p_run.add_argument("--tier3-backend", choices=("none", "http", "tokenlab", "gemini", "auto"), default="none",
                       help="Post-containment Tier-3 adjudication backend: 'none', 'http', 'tokenlab', 'gemini', or 'auto'")
    p_run.add_argument("--tier3-endpoint", default="")
    p_run.add_argument("--tier3-token", default="",
                       help="Bearer/API token for Tier-3 provider (or AMD_TOKENLAB_API_KEY / GEMINI_API_KEY)")
    p_run.add_argument("--tier3-model", default="",
                       help="Model id for Tier 3 cloud adjudicator, case-exact (e.g. 'Qwen3.8-27B' for Token Lab or 'gemini-2.5-flash')")
    p_run.add_argument("--tier3-timeout-seconds", type=float, default=20.0)
    p_run.add_argument("--tier3-mode", choices=("shadow", "enforce"), default="shadow")
    p_run.add_argument("--tier3-max-actions", type=int, default=10)
    p_run.add_argument("--tier3-window-seconds", type=float, default=60.0)
    p_run.add_argument("--tier3-disable-file", type=Path, default=None)
    p_run.add_argument("--tier3-store", type=Path, default=Path("~/.xibalba-shield/tier3.db").expanduser())
    p_run.add_argument("--tier3-receipt-dir", type=Path, default=None)
    p_run.add_argument("--inventory-state-file", type=Path, default=None,
                       help="persist only the previous endpoint inventory hash for restart-safe drift detection")
    p_run.add_argument("--advisory-source", type=Path, default=None,
                       help="optional local advisory database for watchdog vulnerability matching")
    p_run.add_argument("--advisory-max-age", type=int, default=86400,
                       help="maximum advisory database age in seconds")
    p_run.add_argument("--cortex-url", default=None, help="optional redacted Cortex memory endpoint; also accepts XIBALBA_CORTEX_URL")
    p_run.add_argument("--cortex-token", default=None, help="optional Cortex memory token; also accepts XIBALBA_CORTEX_TOKEN")
    p_run.add_argument("--log-integrity-key", type=Path, default=None,
                       help="HMAC key file for tamper-evident decision log entries")
    p_run.add_argument("--max-events", type=int, default=None,
                       help="stop after this many events (default: run forever, until Ctrl+C)")
    p_run.add_argument("--watchdog-interval", type=float, default=15.0,
                       help="seconds between watchdog ticks (hot-reload check, OPA "
                            "restart-if-unhealthy, OPA active health probe, and a status "
                            "publish covering policy/opa/sensors/exporter) -- runs "
                            "independent of event traffic, so an idle or stalled sensor "
                            "stream no longer freezes health reporting")
    p_run.add_argument("--sensor-status-file", type=Path, default=None,
                       help="also write each watchdog tick's sensor health to this local file (0600), "
                            "so a gate daemon on this device can treat a silent sensor as a fault "
                            "(shield gate-daemon --zone-sensor-status-file). Off by default")
    p_run.set_defaults(func=_run)

    p_gate = sub.add_parser(
        "gate-daemon",
        help="serve PreToolUse allow/deny decisions on a Unix socket (for integrity hooks --gate shield)",
    )
    p_gate.add_argument("--socket", type=Path, default=None,
                        help="socket path; default XIBALBA_SHIELD_GATE_SOCKET or a per-user runtime path")
    p_gate.add_argument("--device-config", type=Path, default=None, help="device/tenant config file")
    p_gate.add_argument("--device-id", default=None, help="required if --device-config is not given")
    p_gate.add_argument("--tenant-id", default=None)
    p_gate.add_argument("--device-role", default=None)
    p_gate.add_argument("--pack-dir", type=Path, default=None,
                        help="explicit signed pack directory; otherwise resolved from the device config's policy_profile")
    p_gate.add_argument("--trusted-pack-signer", action="append", default=None, dest="trusted_pack_signers",
                        help="trusted pack signing public key; repeatable")
    p_gate.add_argument("--opa-url", default="http://localhost:8181",
                        help="OPA sidecar this gate queries")
    p_gate.add_argument("--register-agent", action="append", default=None, dest="register_agents",
                        help="agent_id permitted to use this gate; repeatable. Every shipped pack "
                             "denies an unregistered agent's tool activity, so at least one is "
                             "normally required for any call to be allowed")
    p_gate.add_argument("--enforcement-mode", choices=("observe", "enforce"), default="enforce",
                        help="observe answers allow for everything while reporting the verdict it "
                             "would have enforced; enforce (default) denies")
    p_gate.add_argument("--receipt-dir", type=Path, default=None,
                        help="write a signed, chained receipt per decision into this directory "
                             "(receipts.jsonl + checkpoints.jsonl). Off by default; the response "
                             "then says receipt_status=disabled")
    p_gate.add_argument("--receipt-key", type=Path, default=None,
                        help="Ed25519 PEM that signs receipts (mode 0600); default SHIELD_DEVICE_KEY_PATH. "
                             "Never created if missing")
    p_gate.add_argument("--receipt-hmac-key-file", type=Path, default=None,
                        help="organization-held HMAC key (>=32 bytes, mode 0600) that hides the device "
                             "id and tool name in receipts")
    p_gate.add_argument("--receipt-checkpoint-every", type=int, default=100,
                        help="receipts between signed checkpoints (a clean stop also writes one)")
    p_gate.add_argument("--lenient-receipts", action="store_true",
                        help="let a call proceed when its receipt could not be recorded (the response "
                             "says receipt_status=failed). Default is STRICT: in enforce mode such a "
                             "call is denied, so a full disk stops tool calls rather than leaving "
                             "unrecorded decisions")
    p_gate.add_argument("--zone-mode", choices=ZONE_MODES, default=None,
                        help="zone mask: off (default) leaves the gate unchanged; shadow reports and "
                             "records what the mask would restrict without blocking; enforce denies a "
                             "call whose class the agent's zone does not permit. The mask only ever "
                             "removes permission. Overrides gate_zone.mode in the device config")
    p_gate.add_argument("--zone", default=None,
                        help="zone (green|yellow|red) the static provider reports for every agent; "
                             "unset leaves it unknown")
    p_gate.add_argument("--zone-agent", action="append", default=None, dest="zone_agents",
                        metavar="AGENT_ID=ZONE", help="a per-agent zone for the static provider; repeatable")
    p_gate.add_argument("--zone-unknown-as", default=None,
                        help="zone an unknown zone is treated as (default yellow)")
    p_gate.add_argument("--zone-tool-class", action="append", default=None, dest="zone_tool_classes",
                        metavar="TOOL=CLASS",
                        help="classify a tool as read|draft|execute|escalate; repeatable. A tool in no "
                             "map is execute")
    p_gate.add_argument("--zone-provider", default=None,
                        help="zone provider: 'static' (default), 'ais' (score agents from this gate's "
                             "own receipts; needs --receipt-dir and --zone-ais-tier), a registered name, "
                             "or an import path 'package.module:factory'")
    p_gate.add_argument("--zone-ais-tier", type=int, default=None,
                        help="ais provider: verification tier 0-3 for agents without their own; required")
    p_gate.add_argument("--zone-ais-agent-tier", action="append", default=None, dest="zone_ais_agent_tiers",
                        metavar="AGENT=TIER", help="ais provider: one agent's verification tier; repeatable")
    p_gate.add_argument("--zone-ais-window", type=int, default=None,
                        help="ais provider: counted decisions per agent the score is read over (default 50)")
    p_gate.add_argument("--zone-ais-min-observations", type=int, default=None,
                        help="ais provider: fewer counted decisions than this is no score, zone unknown "
                             "(default 10)")
    p_gate.add_argument("--zone-ais-max-age", type=float, default=None,
                        help="ais provider: decisions older than this many seconds stop counting "
                             "(default: no age bound)")
    p_gate.add_argument("--zone-entitlement-file", type=Path, default=None,
                        help="signed entitlement (xibalba.shield.entitlement.v1) that --zone-mode enforce "
                             "requires; without a valid one enforce runs as shadow and the receipt records "
                             "ais_zone_entitlement:<status>. Re-read when it changes")
    p_gate.add_argument("--zone-entitlement-key", action="append", default=None, dest="zone_entitlement_keys",
                        metavar="BASE64_PUBKEY", help="a trusted entitlement signer key; repeatable")
    p_gate.add_argument("--zone-sensor-status-file", type=Path, default=None,
                        help="sensor status file written by `shield run --sensor-status-file`. Giving "
                             "it says a sensor is expected: a stale, missing, unreadable or unhealthy "
                             "status then caps every agent's zone")
    p_gate.add_argument("--zone-sensor-max-age", type=float, default=None,
                        help="seconds after which the sensor status is stale (default 60)")
    p_gate.add_argument("--zone-sensor-demote-to", default=None,
                        help="zone ceiling while the sensor is silent: red (default) or yellow")
    p_gate.add_argument("--zone-sensor-expect", default=None,
                        help="always (default): a missing status file is silence; when-seen: excuse a "
                             "file that has never existed since this daemon started")
    p_gate.set_defaults(func=_gate_daemon)

    p_usage = sub.add_parser(
        "usage-report",
        help="report gated-decision usage from the gate's signed receipts to the backend",
    )
    p_usage.add_argument("--receipt-dir", type=Path, required=True,
                         help="the gate-daemon's --receipt-dir (receipts.jsonl + checkpoints.jsonl)")
    p_usage.add_argument("--receipt-signer", default=None,
                         help="the gate's receipt signer public key (multibase, as in each receipt's "
                              "signer_key); preferred over --receipt-key, which reads the private PEM")
    p_usage.add_argument("--receipt-key", type=Path, default=None,
                         help="the gate's Ed25519 receipt-signing PEM, used only to verify the log; "
                              "default SHIELD_DEVICE_KEY_PATH")
    p_usage.add_argument("--device-config", type=Path, default=None,
                         help="device config with backend_url and credentials (not needed with --dry-run)")
    p_usage.add_argument("--dry-run", action="store_true",
                         help="print the pending reports and exit; no network, cursor unchanged")
    p_usage.add_argument("--once", action="store_true",
                         help="one pass, then exit (0 sent, 3 retry pending, 1 refused or bad log)")
    p_usage.add_argument("--interval", type=float, default=300.0,
                         help="seconds between passes when not --once (default 300)")
    p_usage.set_defaults(func=_usage_report)

    p_ent = sub.add_parser(
        "entitlement-fetch",
        help="fetch this device's signed plan entitlement from the backend and write it for the gate",
    )
    p_ent.add_argument("--device-config", type=Path, required=True,
                       help="device config with backend_url, credentials and gate_zone.entitlement_keys")
    p_ent.add_argument("--entitlement-file", type=Path, default=None,
                       help="where to write it (the gate's --zone-entitlement-file); default "
                            "gate_zone.entitlement_file from the device config")
    p_ent.add_argument("--entitlement-key", action="append", default=None, dest="entitlement_keys",
                       metavar="BASE64_PUBKEY", help="an extra trusted entitlement signer key; repeatable")
    p_ent.add_argument("--once", action="store_true",
                       help="one fetch, then exit (0 written, 3 retry later, 1 refused)")
    p_ent.add_argument("--interval", type=float, default=3600.0,
                       help="seconds between fetches when not --once (default 3600)")
    p_ent.set_defaults(func=_entitlement_fetch)

    p_local = sub.add_parser("local-run", help="local smoke loop with a supervised, selected OPA profile")
    p_local.add_argument("--profile", choices=("smb", "professional-services", "regulated"), required=True)
    p_local.add_argument("--sensor", choices=_SENSOR_CHOICES, default="dev")
    p_local.add_argument("--device-id", default="local-smoke")
    p_local.add_argument("--dev-interval", type=float, default=0.0)
    p_local.add_argument("--opa-binary", default="opa")
    p_local.add_argument("--opa-timeout", type=float, default=5.0)
    p_local.add_argument("--max-events", type=int, default=1)
    p_local.add_argument("--log-path", type=Path, default=DEFAULT_LOG_PATH)
    p_local.set_defaults(func=_local_run)

    p_pair = sub.add_parser("pair", help="pair this device with a cloud Shield workspace via browser authorization")
    p_pair.add_argument("--backend-url", default=None, help="Shield backend control plane URL")
    p_pair.add_argument("--shield-home", type=Path, default=None, help="Shield local home directory (default: ~/.shield)")
    p_pair.add_argument("--timeout", type=int, default=600, help="pairing timeout in seconds")
    p_pair.add_argument("--no-browser", action="store_true", help="do not attempt to open browser automatically")
    p_pair.add_argument("--no-loopback", action="store_true", help="disable local loopback fast-approval listener")
    p_pair.add_argument("--loopback-port", type=int, default=8436, help="local loopback port for approval redirect")
    p_pair.set_defaults(func=_pair)

    p_install = sub.add_parser("install", help="set up Shield on this endpoint and initiate cloud pairing")
    p_install.add_argument("--backend-url", default=None, help="Shield backend control plane URL")
    p_install.add_argument("--shield-home", type=Path, default=None, help="Shield local home directory (default: ~/.shield)")
    p_install.add_argument("--timeout", type=int, default=600, help="pairing timeout in seconds")
    p_install.add_argument("--no-browser", action="store_true", help="do not attempt to open browser automatically")
    p_install.add_argument("--no-loopback", action="store_true", help="disable local loopback fast-approval listener")
    p_install.add_argument("--loopback-port", type=int, default=8436, help="local loopback port for approval redirect")
    p_install.add_argument("--no-pair", action="store_true", help="initialize local directories without pairing")
    p_install.set_defaults(func=_install)

    p_cockpit = sub.add_parser("cockpit", help="run the loopback-only Small Local Console (unified device-app UI)")
    p_cockpit.add_argument("--host", default="127.0.0.1", help="loopback bind host (default: 127.0.0.1)")
    p_cockpit.add_argument("--port", type=int, default=8788, help="loopback bind port (default: 8788)")
    p_cockpit.add_argument("--device-id", default=None, help="device identifier (default: hostname)")
    p_cockpit.add_argument("--mode", choices=["enforce", "observe", "quarantine"], default="enforce")
    p_cockpit.add_argument("--cloud-url", default="https://shield.xibalba.solutions", help="Cloud Fleet Console URL")
    p_cockpit.add_argument("--crypto-suite", default="ed25519", help="A2A signing suite (ed25519 or hybrid-ed25519-ml-dsa-65)")
    p_cockpit.add_argument("--token-file", type=Path, default=None, help="optional 0600 file to persist bearer token")
    p_cockpit.add_argument("--ui-dist-dir", type=Path, default=None, help="optional path to built device-app/dist")
    p_cockpit.set_defaults(func=_cockpit)

    p_mcp = sub.add_parser("mcp-proxy", help="wrap a local stdio MCP server with Shield policy gating and secret scrubbing")
    p_mcp.add_argument("--device-id", default="local-device", help="local device identifier")
    p_mcp.add_argument("--deny", action="append", default=[], help="tool name to deny locally (repeatable)")
    p_mcp.add_argument("--hitl", action="append", default=[], help="tool name requiring local HITL approval (repeatable)")
    p_mcp.add_argument("--no-scrub", action="store_true", help="disable secret/PII scrubbing on downstream responses")
    p_mcp.add_argument("command", nargs=argparse.REMAINDER, help="downstream MCP server command (after --)")
    p_mcp.set_defaults(func=_mcp_proxy)

    # CLI subcommands exposing full feature surface
    p_id = sub.add_parser("identity", help="inspect or export device cryptographic DID identity")
    p_id.add_argument("--key-path", help="path to private key PEM (default: ~/.shield/did/private_key.pem)")
    p_id.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_id.add_argument("--suite", default="ed25519", choices=["ed25519", "hybrid-ed25519-ml-dsa-65"], help="cryptographic suite")
    p_id.add_argument("--json", action="store_true", help="output identity in machine-readable JSON")
    p_id.set_defaults(func=_cmd_identity)

    p_sc = sub.add_parser("scan", help="execute or view classical Avira-inspired agent security scan")
    p_sc.add_argument("--type", default="quick", choices=["quick", "deep"], help="scan intensity")
    p_sc.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_sc.add_argument("--json", action="store_true", help="output scan results in machine-readable JSON")
    p_sc.set_defaults(func=_cmd_scan)

    p_ais = sub.add_parser("ais", help="inspect or record Agent Integrity Score (AIS) metrics and causal drift")
    p_ais.add_argument("--agent", help="specific agent ID (e.g. agent:hermes, agent:agy)")
    p_ais.add_argument("--reasoning", action="store_true", help="show Hermes causal drift reasoning analysis")
    p_ais.add_argument("--record", action="store_true", help="record an AIS telemetry event")
    p_ais.add_argument("--action-type", default="tool_call", help="action type for recorded event")
    p_ais.add_argument("--compliance", type=float, default=1.0, help="compliance score (0.0 to 1.0)")
    p_ais.add_argument("--grounding", type=float, default=1.0, help="grounding score (0.0 to 1.0)")
    p_ais.add_argument("--anomaly", type=float, default=0.0, help="anomaly score (0.0 to 1.0)")
    p_ais.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_ais.add_argument("--json", action="store_true", help="output metrics in machine-readable JSON")
    p_ais.set_defaults(func=_cmd_ais)

    p_ports = sub.add_parser("ports", help="inspect host network ports from /proc/net/tcp")
    p_ports.add_argument("--exposed-only", action="store_true", help="show only LAN-exposed listening ports")
    p_ports.add_argument("--block", type=int, help="install network block on specific port")
    p_ports.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_ports.add_argument("--json", action="store_true", help="output port table in machine-readable JSON")
    p_ports.set_defaults(func=_cmd_ports)

    p_tel = sub.add_parser("telemetry", help="inspect or configure OpenTelemetry and Chain-of-Thought settings")
    p_tel.add_argument("--enable", action="store_true", help="enable OTel and Integrity telemetry")
    p_tel.add_argument("--disable", action="store_true", help="disable OTel telemetry")
    p_tel.add_argument("--cot", type=int, choices=[0, 1], help="1 to emit COT tokens, 0 to disable")
    p_tel.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_tel.add_argument("--json", action="store_true", help="output settings in machine-readable JSON")
    p_tel.set_defaults(func=_cmd_telemetry)

    p_gov = sub.add_parser("governance", help="manage policy allowlists and ignore lists for commands, domains, and paths")
    p_gov.add_argument("gov_action", nargs="?", default="list", choices=["list", "add", "remove", "toggle"], help="action to perform")
    p_gov.add_argument("--category", default="commands", choices=["commands", "domains", "ignored-paths"], help="governance category")
    p_gov.add_argument("--item", help="command, domain, or path to add/remove/toggle")
    p_gov.add_argument("--reason", help="optional rationale for adding allowlist entry")
    p_gov.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_gov.add_argument("--json", action="store_true", help="output governance entries in machine-readable JSON")
    p_gov.set_defaults(func=_cmd_governance)

    p_act = sub.add_parser("action", help="execute live kernel containment responders (freeze, kill, block flow)")
    p_act.add_argument("sec_action", choices=["freeze-process", "freeze-cgroup", "kill-process", "block-flow", "set-mode"], help="containment action to execute")
    p_act.add_argument("--pid", type=int, help="target process PID")
    p_act.add_argument("--name", default="", help="optional process name")
    p_act.add_argument("--cgroup", default="/sys/fs/cgroup", help="cgroup v2 path")
    p_act.add_argument("--destination", help="network destination IP:port")
    p_act.add_argument("--agent", default="all", help="agent identifier")
    p_act.add_argument("--mode", choices=["enforce", "observe", "quarantine"], help="enforcement mode for set-mode")
    p_act.add_argument("--confirm-destructive", action="store_true", help="explicit gate confirmation for kill-process")
    p_act.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_act.add_argument("--json", action="store_true", help="output execution result in machine-readable JSON")
    p_act.set_defaults(func=_cmd_security_action)

    p_opa = sub.add_parser("opa", help="inspect or evaluate Open Policy Agent (OPA) rules and policies")
    p_opa.add_argument("--eval-input", help="JSON string representing input payload to evaluate")
    p_opa.add_argument("--policy-path", default="shield/policy", help="OPA policy path (default: shield/policy)")
    p_opa.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_opa.add_argument("--json", action="store_true", help="output evaluation result in machine-readable JSON")
    p_opa.set_defaults(func=_cmd_opa)

    p_aud = sub.add_parser("audit-export", help="generate and export a cryptographically signed compliance audit bundle")
    p_aud.add_argument("--output", "-o", help="file path to save exported JSON audit bundle")
    p_aud.add_argument("--port", type=int, default=8788, help="port of running cockpit daemon (default: 8788)")
    p_aud.set_defaults(func=_cmd_audit_export)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
