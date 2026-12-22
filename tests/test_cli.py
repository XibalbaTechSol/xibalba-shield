"""
Tests for `shield validate` and `shield run` (shield/cli.py) -- exercises the real argparse
wiring, the real shield.config loader, and (for `run`) the real EventRouter/PolicyEngine/
EventLog end to end, not just each piece in isolation. Real temp files, real `main()`
invocation, real captured stdout/exit code and log contents. Every `run` invocation passes
`--max-events` and `--sensor dev` -- the only sensor that needs neither root nor a real
kernel event to produce real, policy-evaluated `PolicyDecision`s.
"""

from __future__ import annotations

import json
import shutil
from types import SimpleNamespace

from integrity_sdk.core.packs import load_pack
from integrity_sdk.did import Keypair, public_key_multibase

from shield.agent_core.eventlog import EventLog
from shield.config import load_policy_bundle
from shield.cli import main
from shield.opa_local import load_signed_profile_pack


def test_local_run_reports_missing_opa_without_traceback(tmp_path, capsys):
    result = main([
        "local-run",
        "--profile", "smb",
        "--opa-binary", "/does/not/exist",
        "--log-path", str(tmp_path / "decisions.jsonl"),
    ])

    captured = capsys.readouterr()
    assert result == 1
    assert "unable to start selected OPA profile" in captured.err
    assert "Traceback" not in captured.err


def test_local_run_reaches_enforcement_loop(tmp_path, monkeypatch, capsys):
    from contextlib import contextmanager

    @contextmanager
    def fake_supervised_opa(*_args, **_kwargs):
        yield "http://localhost:18181", load_signed_profile_pack("smb")

    monkeypatch.setattr("shield.opa_local.supervised_opa", fake_supervised_opa)

    result = main([
        "local-run",
        "--profile", "smb",
        "--max-events", "1",
        "--dev-interval", "0",
        "--log-path", str(tmp_path / "decisions.jsonl"),
    ])

    captured = capsys.readouterr()
    assert result == 0
    assert "processed 1 event(s)" in captured.out
    assert "Traceback" not in captured.err


import pytest
from unittest.mock import patch
from shield.schemas.events import Activity, ProcessActivity, ProcessInfo
from tests.pack_test_support import install_fake_opa

@pytest.fixture(autouse=True)
def mock_opa(monkeypatch):
    return install_fake_opa(monkeypatch)


def _write(path, obj):
    path.write_text(json.dumps(obj))
    return path


def test_validate_valid_rules_file_exits_zero(tmp_path, capsys):
    rules_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []}]
    })

    code = main(["validate", "--rules", str(rules_path)])

    assert code == 0
    out = capsys.readouterr().out
    assert "OK" in out and "1 rule(s)" in out and "a" in out


def test_validate_invalid_rules_file_exits_one_and_names_the_problem(tmp_path, capsys):
    rules_path = _write(tmp_path / "rules.json", {"rules": "not-a-list"})

    code = main(["validate", "--rules", str(rules_path)])

    assert code == 1
    out = capsys.readouterr().out
    assert "FAIL" in out and "must be an array" in out


def test_validate_valid_device_config_exits_zero(tmp_path, capsys):
    config_path = _write(tmp_path / "device.json", {"device_id": "dev-1", "tenant_id": "t"})

    code = main(["validate", "--device-config", str(config_path)])

    assert code == 0
    out = capsys.readouterr().out
    assert "OK" in out and "dev-1" in out


def test_validate_both_files_one_bad_one_good_exits_one(tmp_path, capsys):
    rules_path = _write(tmp_path / "rules.json", {"rules": []})
    config_path = _write(tmp_path / "device.json", {"not_device_id": "oops"})

    code = main(["validate", "--rules", str(rules_path), "--device-config", str(config_path)])

    assert code == 1
    out = capsys.readouterr().out
    assert "OK" in out  # the rules file
    assert "FAIL" in out  # the device config


def test_validate_with_no_files_passed_exits_two():
    code = main(["validate"])
    assert code == 2


# ---- run ----

def test_run_dev_sensor_processes_real_events_end_to_end(tmp_path, capsys):
    log_path = tmp_path / "decisions.jsonl"

    code = main([
        "--log-path", str(log_path),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "5", "--dev-interval", "0",
    ])

    assert code == 0
    out = capsys.readouterr().out
    assert "processed 5 event(s)" in out

    log = EventLog(log_path)
    assert log.count() == 5
    rows = log.recent(5)
    # Zero-config run must have a usable signed fallback pack; it must not deny every
    # event merely because the operator did not select a profile.
    assert all(row["decision"]["action"] in {"log_only", "allow", "deny", "contain", "escalate"} for row in rows)
    assert not all(row["decision"]["action"] == "deny" for row in rows)


def test_run_fetches_assigned_policy_when_device_config_has_policy_url(tmp_path, monkeypatch, capsys):
    rules_path = _write(tmp_path / "assigned.json", {
        "policy_version": "assigned-v1",
        "rules": [{"rule_id": "assigned-rule", "name": "Assigned", "version": "1.0.0", "conditions": [], "actions": []}],
    })
    bundle = load_policy_bundle(rules_path)
    monkeypatch.setattr(
        "shield.cli.fetch_tenant_policy",
        lambda **_kwargs: SimpleNamespace(path=rules_path, bundle=bundle),
    )
    config_path = _write(tmp_path / "device.json", {
        "device_id": "assigned-device", "tenant_id": "tenant-1", "tenant_policy_url": "http://backend/policy",
    })

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-config", str(config_path),
        "--max-events", "1", "--dev-interval", "0", "--no-exporter", "--no-containment",
    ])

    assert code == 0
    assert "rules=1" in capsys.readouterr().out


def test_events_prints_export_status(tmp_path, capsys):
    """With --no-exporter (no bcc_middleware dependency, deterministic for a unit test),
    only the OTel span attempts export -- no Integrity Exporter ran at all, so the CLI
    must print "telemetry_only", not "ok" (no real commitment was submitted) and not
    "failed" (nothing actually failed -- it was never configured to run). A real "ok" or
    "failed" requires a real bcc_middleware and is covered by
    tests/test_integrity_exporter.py (skipif-guarded) and tests/test_agent_core.py's
    router-level stub-exporter tests instead."""
    log_path = tmp_path / "decisions.jsonl"
    code = main([
        "--log-path", str(log_path),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0", "--no-exporter",
    ])
    assert code == 0
    capsys.readouterr()

    code = main(["--log-path", str(log_path), "events", "--recent", "1"])

    assert code == 0
    assert "export=telemetry_only" in capsys.readouterr().out


def test_verify_log_command_detects_tamper_evident_log(tmp_path, capsys):
    log_path = tmp_path / "decisions.jsonl"
    key_path = tmp_path / "log.key"
    key_path.write_bytes(b"test-secret")

    code = main([
        "--log-path", str(log_path),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0",
        "--log-integrity-key", str(key_path),
    ])
    assert code == 0
    capsys.readouterr()

    code = main(["--log-path", str(log_path), "verify-log", "--integrity-key", str(key_path)])

    assert code == 0
    assert "verified 1 decision log entries" in capsys.readouterr().out


def test_preflight_command_reports_real_did_preflight_json(tmp_path, monkeypatch, capsys):
    """CLI-wiring test: `preflight.py` itself has direct HTTP-level coverage
    (tests/test_preflight.py) -- this just confirms `shield preflight` calls it with the
    right URLs and reports its result as exit-code-carrying JSON."""
    captured_kwargs = {}

    def fake_check_did_preflight(*, bcc_middleware_url, oracle_url, timeout):
        captured_kwargs.update(bcc_middleware_url=bcc_middleware_url, oracle_url=oracle_url, timeout=timeout)
        return {
            "did": "did:test:agent", "did_loaded": True,
            "bcc_middleware_reachable": True,
            "oracle_configured": True, "oracle_reachable": True, "oracle_registered": False,
        }

    monkeypatch.setattr("shield.integrity_exporter.check_did_preflight", fake_check_did_preflight)

    code = main([
        "preflight",
        "--bcc-middleware-url", "http://bcc.example",
        "--oracle-url", "http://oracle.example",
    ])

    assert code == 0
    assert captured_kwargs == {
        "bcc_middleware_url": "http://bcc.example", "oracle_url": "http://oracle.example", "timeout": 5.0,
    }
    out = json.loads(capsys.readouterr().out)
    assert out["did"] == "did:test:agent"
    assert out["oracle_registered"] is False


def test_preflight_command_fails_without_bcc_middleware_url(tmp_path, capsys):
    code = main(["preflight"])

    assert code == 2
    assert "--bcc-middleware-url or --device-config is required" in capsys.readouterr().err


def test_siem_export_command_requires_one_destination(tmp_path, capsys):
    code = main(["--log-path", str(tmp_path / "decisions.jsonl"), "siem-export"])

    assert code == 2
    assert "exactly one" in capsys.readouterr().err


def test_siem_export_command_writes_jsonl(tmp_path, capsys):
    log_path = tmp_path / "decisions.jsonl"
    output_path = tmp_path / "siem.jsonl"

    code = main([
        "--log-path", str(log_path),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0",
    ])
    assert code == 0
    capsys.readouterr()

    code = main(["--log-path", str(log_path), "siem-export", "--output", str(output_path)])

    assert code == 0
    assert "exported=1" in capsys.readouterr().out
    assert json.loads(output_path.read_text())["event.module"] == "xibalba-shield"


def test_run_applies_real_policy_rules_from_a_file(tmp_path, capsys, mock_opa):
    mock_opa.return_value = {"action": "deny", "rule_id": "deny-network", "decision": "deny", "reason_code": "TEST_DENY_NETWORK"}
    log_path = tmp_path / "decisions.jsonl"
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({
        "policy_version": "pilot-test",
        "rules": [{
            "rule_id": "deny-network", "name": "x", "version": "1.0.0",
            "conditions": [{"type": "flow", "match": {"dst_port": [443]}}],
            "actions": [{"type": "deny", "message": "blocked"}],
        }]
    }))

    code = main([
        "--log-path", str(log_path),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--rules", str(rules_path), "--max-events", "20", "--dev-interval", "0",
    ])

    assert code == 0
    log = EventLog(log_path)
    rows = log.recent(20)
    network_rows = [r for r in rows if r["event_ref"]["class"] == "network_flow"]
    assert network_rows, "DevModeSensor should have produced at least one network_flow in 20 events"
    assert all(r["decision"]["action"] == "deny" for r in network_rows)
    assert all(r["rule"]["rule_id"] == "deny-network" for r in network_rows)
    assert all(r["policy"]["version"] == "1.0.0" for r in network_rows)
    assert all(r["policy"]["hash"].startswith("sha256:") for r in network_rows)


def test_run_wires_simulated_slm_backend_for_escalations(tmp_path, capsys, mock_opa):
    mock_opa.return_value = {
            "action": "escalate",
            "message": "Tier 1 needs semantic review",
            "rule_id": "needs-tier2",
            "name": "Needs Tier 2",
            "version": "1.0.0",
            "decision": "deny",
            "reason_code": "TEST_ESCALATE_NEEDS_TIER2",
        }
    log_path = tmp_path / "decisions.jsonl"
    event = ProcessActivity(
        device_id="test-dev",
        process=ProcessInfo(
            pid=4242,
            name="nc",
            exe_path="/usr/bin/nc",
            cmdline="nc -lvnp 9999",
        ),
        activity=Activity(type="launch"),
    )

    with patch("shield.sensors.dev_generator.DevModeSensor.events", return_value=iter([event])):
        code = main([
            "--log-path", str(log_path),
            "run", "--sensor", "dev", "--device-id", "test-dev",
            "--max-events", "1", "--dev-interval", "0",
            "--no-exporter", "--no-containment", "--slm-backend", "simulated",
        ])

    assert code == 0
    capsys.readouterr()
    row = EventLog(log_path).recent(1)[0]
    assert row["decision"]["action"] == "contain"
    assert row["decision"]["tier"] == "tier2"
    assert row["rule"]["rule_id"] == "_simulated_slm"
    assert "SIMULATED SLM" in row["decision"]["reason"]


def test_run_wires_classifier_slm_backend_into_event_router(tmp_path, monkeypatch, capsys):
    """Passing `--slm-backend classifier` wires the LogprobClassifierSlmBackend into EventRouter."""
    from unittest.mock import patch
    from shield.agent_core.slm_backend import LogprobClassifierSlmBackend

    captured_kwargs = {}
    real_event_router = __import__("shield.cli", fromlist=["EventRouter"]).EventRouter

    def spying_event_router(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return real_event_router(*args, **kwargs)

    monkeypatch.setattr("shield.cli.EventRouter", spying_event_router)

    # Mock LogprobClassifierSlmBackend instantiation so test does not depend on model weight presence
    with patch("shield.agent_core.slm_backend.LogprobClassifierSlmBackend.__init__", return_value=None):
        code = main([
            "--log-path", str(tmp_path / "decisions.jsonl"),
            "run", "--sensor", "dev", "--device-id", "test-dev",
            "--max-events", "1", "--dev-interval", "0",
            "--no-exporter", "--no-containment", "--slm-backend", "classifier",
        ])

    assert code == 0
    capsys.readouterr()
    assert isinstance(captured_kwargs.get("slm_backend"), LogprobClassifierSlmBackend)


def test_run_wires_tokenlab_tier3_backend_into_event_router(tmp_path, monkeypatch, capsys):
    """Passing `--tier3-backend tokenlab` wires TokenLabTier3Backend into EventRouter."""
    from shield.agent_core.tier3_tokenlab_backend import TokenLabTier3Backend

    captured_kwargs = {}
    real_event_router = __import__("shield.cli", fromlist=["EventRouter"]).EventRouter

    def spying_event_router(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return real_event_router(*args, **kwargs)

    monkeypatch.setattr("shield.cli.EventRouter", spying_event_router)

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0",
        "--no-exporter", "--no-containment",
        "--tier3-backend", "tokenlab",
        "--tier3-token", "test-tl-token",
        "--tier3-model", "Qwen3.8-27B",
        "--tier3-store", str(tmp_path / "t3.db"),
    ])

    assert code == 0
    capsys.readouterr()
    t3 = captured_kwargs.get("tier3_backend")
    assert isinstance(t3, TokenLabTier3Backend)
    assert t3.api_key == "test-tl-token"
    assert t3.model == "Qwen3.8-27B"


def test_run_tokenlab_tier3_falls_back_to_the_catalog_default_model(tmp_path, monkeypatch, capsys):
    """Omitting `--tier3-model` must use the shared catalog constant, not a duplicated literal."""
    from shield.agent_core.tier3_tokenlab_backend import DEFAULT_TOKENLAB_MODEL

    captured_kwargs = {}
    real_event_router = __import__("shield.cli", fromlist=["EventRouter"]).EventRouter

    def spying_event_router(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return real_event_router(*args, **kwargs)

    monkeypatch.setattr("shield.cli.EventRouter", spying_event_router)

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0",
        "--no-exporter", "--no-containment",
        "--tier3-backend", "tokenlab",
        "--tier3-token", "test-tl-token",
        "--tier3-store", str(tmp_path / "t3.db"),
    ])

    assert code == 0
    capsys.readouterr()
    t3 = captured_kwargs.get("tier3_backend")
    assert t3 is not None
    assert t3.model == DEFAULT_TOKENLAB_MODEL == "Qwen3.8-27B"



def test_run_wires_device_config_policy_profile_into_the_policy_engine(tmp_path, monkeypatch, capsys):
    """A configured profile selects its verified signed pack, including its event defaults."""
    captured_kwargs = {}
    real_policy_engine = __import__("shield.cli", fromlist=["PolicyEngine"]).PolicyEngine

    def spying_policy_engine(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return real_policy_engine(*args, **kwargs)

    monkeypatch.setattr("shield.cli.PolicyEngine", spying_policy_engine)
    monkeypatch.setattr("shield.cli.resolve_pack", lambda *args, **kwargs: load_signed_profile_pack("regulated"))
    config_path = _write(tmp_path / "device.json", {"device_id": "test-dev", "policy_profile": "regulated"})

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-config", str(config_path),
        "--max-events", "1", "--dev-interval", "0", "--no-exporter", "--no-containment",
    ])

    assert code == 0
    assert captured_kwargs["pack"].manifest["name"] == "regulated"
    assert captured_kwargs["pack"].event_defaults["agent_event"] == "deny"


def test_run_defaults_to_log_only_event_defaults_without_a_policy_profile(tmp_path, monkeypatch, capsys):
    captured_kwargs = {}
    real_policy_engine = __import__("shield.cli", fromlist=["PolicyEngine"]).PolicyEngine

    def spying_policy_engine(*args, **kwargs):
        captured_kwargs.update(kwargs)
        return real_policy_engine(*args, **kwargs)

    monkeypatch.setattr("shield.cli.PolicyEngine", spying_policy_engine)

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0", "--no-exporter", "--no-containment",
    ])

    assert code == 0
    assert captured_kwargs["pack"].manifest["name"] == "smb"
    assert captured_kwargs["pack"].event_defaults["agent_event"] == "log_only"


def test_run_requires_device_id_without_device_config(tmp_path, capsys):
    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--max-events", "1",
    ])

    assert code == 2
    assert "--device-id is required" in capsys.readouterr().err


def test_run_invalid_rules_file_exits_one_and_names_the_problem(tmp_path, capsys):
    rules_path = tmp_path / "rules.json"
    rules_path.write_text("{not valid json")

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--rules", str(rules_path), "--max-events", "1",
    ])

    assert code == 1
    assert "not valid JSON" in capsys.readouterr().err


def test_run_rejects_policy_hash_not_trusted_by_device_config(tmp_path, capsys):
    rules_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "conditions": [{"type": "process", "match": {"name": ["bash"]}}],
                   "actions": [{"type": "allow"}]}],
    })
    config_path = _write(tmp_path / "device.json", {
        "device_id": "test-dev",
        "trusted_policy_hashes": ["sha256:not-this-file"],
    })

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-config", str(config_path),
        "--rules", str(rules_path), "--max-events", "1", "--dev-interval", "0",
    ])

    assert code == 1
    assert "not trusted" in capsys.readouterr().err


def test_run_accepts_policy_hash_trusted_by_device_config(tmp_path, capsys):
    rules_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "conditions": [{"type": "process", "match": {"name": ["bash"]}}],
                   "actions": [{"type": "allow"}]}],
    })
    policy_hash = load_policy_bundle(rules_path).hash
    config_path = _write(tmp_path / "device.json", {
        "device_id": "test-dev",
        "trusted_policy_hashes": [policy_hash],
    })

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-config", str(config_path),
        "--rules", str(rules_path), "--max-events", "1", "--dev-interval", "0",
    ])

    assert code == 0


def test_run_process_exec_sensor_without_root_fails_cleanly(tmp_path, capsys):
    """Confirms the CLI surfaces LinuxEbpfSensor's PermissionError as a clean exit(1)
    message, not an uncaught traceback -- this test itself is not expected to run as root."""
    import os

    if os.geteuid() == 0:
        import pytest

        pytest.skip("running as root -- this test asserts the non-root failure path specifically")

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "process-exec", "--device-id", "test-dev",
    ])

    assert code == 1
    assert "requires root" in capsys.readouterr().err


def test_run_tcp_connect_sensor_without_root_fails_cleanly(tmp_path, capsys):
    import os

    if os.geteuid() == 0:
        import pytest

        pytest.skip("running as root -- this test asserts the non-root failure path specifically")

    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "tcp-connect", "--device-id", "test-dev",
    ])

    assert code == 1
    assert "requires root" in capsys.readouterr().err


def test_codex_analyze_is_advisory_only(tmp_path, monkeypatch, capsys):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"class": "process_activity", "token": "hidden"}))
    monkeypatch.setattr(
        "shield.codex_agent.CodexAdvisoryAgent.analyze_event",
        lambda self, event, policy_action="": type(
            "Analysis", (), {
                "source": "codex-cli-advisory", "classification": "unknown",
                "confidence": 0.2, "rationale": "review", "recommended_test": "inspect",
            }
        )(),
    )

    code = main(["codex-analyze", "--event-file", str(event), "--policy-action", "escalate"])

    assert code == 0
    output = json.loads(capsys.readouterr().out)
    assert output["enforcement"] == "advisory_only"
    assert output["classification"] == "unknown"


def test_sign_pack_generates_key_and_signs_all_pack_bytes(tmp_path, capsys):
    pack_dir = tmp_path / "smb"
    shutil.copytree("shield/policies/packs/smb", pack_dir)
    key_path = tmp_path / "pack-key.pem"

    code = main(["sign-pack", "--pack-dir", str(pack_dir), "--key", str(key_path)])

    assert code == 0
    assert key_path.exists()
    out = capsys.readouterr().out
    assert "OK   signed pack" in out
    keypair = Keypair.from_pem(key_path.read_bytes())
    loaded = load_pack(pack_dir, trusted_signers=[public_key_multibase(keypair.public_bytes())])
    assert loaded.manifest["name"] == "smb"
    assert loaded.pack_hash.startswith("sha256:")


def test_sign_policy_generates_a_keypair_and_signs_a_bundle(tmp_path, capsys):
    key_path = tmp_path / "signing_key.pem"
    input_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []}]
    })
    output_path = tmp_path / "signed.json"

    code = main(["sign-policy", "--key", str(key_path), "--in", str(input_path), "--out", str(output_path)])

    assert code == 0
    assert key_path.exists()
    out = capsys.readouterr().out
    assert "generated a new signing keypair" in out
    assert "OK" in out and "signer_public_key=" in out

    signed = json.loads(output_path.read_text())
    assert "signature" in signed and "signer_public_key" in signed
    bundle = load_policy_bundle(output_path)
    assert bundle.signed is True


def test_sign_policy_reuses_an_existing_key(tmp_path, capsys):
    key_path = tmp_path / "signing_key.pem"
    input_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []}]
    })

    main(["sign-policy", "--key", str(key_path), "--in", str(input_path), "--out", str(tmp_path / "signed1.json")])
    first_pubkey = json.loads((tmp_path / "signed1.json").read_text())["signer_public_key"]
    capsys.readouterr()

    code = main(["sign-policy", "--key", str(key_path), "--in", str(input_path), "--out", str(tmp_path / "signed2.json")])

    assert code == 0
    out = capsys.readouterr().out
    assert "generated a new signing keypair" not in out  # reused, not regenerated
    second_pubkey = json.loads((tmp_path / "signed2.json").read_text())["signer_public_key"]
    assert second_pubkey == first_pubkey


def test_sign_policy_with_expires_at_produces_an_expiring_bundle(tmp_path):
    key_path = tmp_path / "signing_key.pem"
    input_path = _write(tmp_path / "rules.json", {
        "rules": [{"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []}]
    })
    output_path = tmp_path / "signed.json"

    main(["sign-policy", "--key", str(key_path), "--in", str(input_path), "--out", str(output_path), "--expires-at", "2026-12-01T00:00:00Z"])

    bundle = load_policy_bundle(output_path)
    assert bundle.expires_at == "2026-12-01T00:00:00Z"


def test_policy_history_reports_empty_before_any_reload(tmp_path, capsys):
    rules_path = tmp_path / "rules.json"

    code = main(["policy-history", "--rules", str(rules_path)])

    assert code == 0
    assert "no retained policy history" in capsys.readouterr().out


def test_policy_history_and_rollback_end_to_end(tmp_path, capsys):
    from shield.config import PolicyHotReloader
    from shield.policy_engine import PolicyEngine

    rules_path = tmp_path / "rules.json"
    _write(rules_path, {"policy_version": "v-1", "policy_revision": 1, "rules": [
        {"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []}
    ]})
    reloader = PolicyHotReloader(PolicyEngine(), rules_path)
    assert reloader.check_and_reload() is True
    first_hash = load_policy_bundle(rules_path).hash

    import os
    first_mtime = rules_path.stat().st_mtime
    _write(rules_path, {"policy_version": "v-2", "policy_revision": 2, "rules": [
        {"rule_id": "a", "name": "A", "version": "1.0.0", "conditions": [], "actions": []},
        {"rule_id": "b", "name": "B", "version": "1.0.0", "conditions": [], "actions": []},
    ]})
    # Bump AFTER the write: the write resets mtime to "now", which can equal the first
    # write's mtime on a coarse-timestamp filesystem (Windows CI), and the reloader's
    # mtime shortcut then skips the reload. Same order as test_hot_reload._bump_mtime.
    os.utime(rules_path, (first_mtime + 5, first_mtime + 5))
    assert reloader.check_and_reload() is True

    code = main(["policy-history", "--rules", str(rules_path)])
    assert code == 0
    out = capsys.readouterr().out
    assert "v-2" in out and "v-1" in out

    code = main(["policy-rollback", "--rules", str(rules_path), "--to-hash", first_hash])
    assert code == 0
    out = capsys.readouterr().out
    assert "OK" in out and first_hash in out
    assert load_policy_bundle(rules_path).version == "v-1"


def test_policy_rollback_to_unknown_hash_fails_cleanly(tmp_path, capsys):
    rules_path = tmp_path / "rules.json"
    _write(rules_path, {"rules": []})

    code = main(["policy-rollback", "--rules", str(rules_path), "--to-hash", "sha256:" + "0" * 64])

    assert code == 1
    assert "FAIL" in capsys.readouterr().err


# ---- Hermes publication is optional: bad config disables it, never the sensor ----

def test_run_keeps_enforcing_when_hermes_spool_config_is_invalid(tmp_path, monkeypatch, capsys):
    # A key file that is too short makes HermesSpool refuse to open. Before C5 this made
    # `shield run` exit 1, which crash-loops the systemd sensor (the 03:16 outage class).
    key = tmp_path / "hermes.key"
    key.write_bytes(b"short")
    monkeypatch.setenv("SHIELD_HERMES_SPOOL", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_HERMES_KEY", str(key))
    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev", "--max-events", "2", "--dev-interval", "0",
    ])
    captured = capsys.readouterr()
    assert code == 0
    assert "processed 2 event(s)" in captured.out
    assert "Hermes publication disabled" in captured.err


def test_run_keeps_enforcing_when_only_one_hermes_variable_is_set(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("SHIELD_HERMES_SPOOL", str(tmp_path / "spool"))
    monkeypatch.delenv("SHIELD_HERMES_KEY", raising=False)
    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev", "--max-events", "1", "--dev-interval", "0",
    ])
    assert code == 0
    assert "configured together" in capsys.readouterr().err


def test_run_rejects_unknown_hermes_scope_without_stopping(tmp_path, monkeypatch, capsys):
    key = tmp_path / "hermes.key"
    key.write_bytes(b"k" * 32)
    monkeypatch.setenv("SHIELD_HERMES_SPOOL", str(tmp_path / "spool"))
    monkeypatch.setenv("SHIELD_HERMES_KEY", str(key))
    monkeypatch.setenv("SHIELD_HERMES_EVENT_SCOPE", "everything")
    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev", "--max-events", "1", "--dev-interval", "0",
    ])
    assert code == 0
    assert "unknown Hermes event scope" in capsys.readouterr().err


def test_material_scope_spools_only_material_decisions(tmp_path, monkeypatch):
    # Dev sensor + no rules = every decision is "allow". Scope "all" spools them (the
    # positive control); scope "material" (contain/deny/escalate) must spool none.
    key = tmp_path / "hermes.key"
    key.write_bytes(b"k" * 32)
    monkeypatch.setenv("SHIELD_HERMES_KEY", str(key))
    spooled = {}
    for scope in ("all", "material"):
        spool = tmp_path / f"spool-{scope}"
        monkeypatch.setenv("SHIELD_HERMES_SPOOL", str(spool))
        monkeypatch.setenv("SHIELD_HERMES_EVENT_SCOPE", scope)
        code = main([
            "--log-path", str(tmp_path / f"decisions-{scope}.jsonl"),
            "run", "--sensor", "dev", "--device-id", "test-dev", "--tenant-id", "tenant-1",
            "--max-events", "3", "--dev-interval", "0",
        ])
        assert code == 0
        spooled[scope] = len(list((spool / "pending").glob("*.json")))
    assert spooled["all"] == 3
    assert spooled["material"] == 0


def test_run_dev_sensor_forces_exporter_off(tmp_path, capsys):
    """Synthetic dev sensor must never export/register with the Oracle by
    default (anonymous-DID minting, 2026-12-20..22)."""
    code = main([
        "--log-path", str(tmp_path / "decisions.jsonl"),
        "run", "--sensor", "dev", "--device-id", "test-dev",
        "--max-events", "1", "--dev-interval", "0",
    ])
    assert code == 0
    captured = capsys.readouterr()
    assert "exporter disabled" in captured.err
