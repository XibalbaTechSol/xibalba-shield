"""
Tests for comprehensive Shield CLI subcommands:
- identity
- scan
- ais
- ports
- telemetry
- governance
- action
- opa
- audit-export
"""

import json
from pathlib import Path
from integrity_sdk.did import Keypair
from shield.cli import main


def test_cli_identity_ephemeral(capsys):
    ret = main(["identity", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["did"].startswith("did:integrity:")
    assert data["suite"] in ("ed25519", "hybrid-ed25519-ml-dsa-65")


def test_cli_identity_keyfile(tmp_path, capsys):
    kp = Keypair.generate()
    key_file = tmp_path / "private_key.pem"
    key_file.write_bytes(kp.private_pem())

    ret = main(["identity", "--key-path", str(key_file)])
    assert ret == 0
    captured = capsys.readouterr()
    assert f"did:integrity:{kp.did_fingerprint()}" in captured.out


def test_cli_scan(capsys):
    ret = main(["scan", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["overall_posture"] in ("SECURE", "WARNING")
    assert "categories" in data


def test_cli_ais_list(capsys):
    ret = main(["ais", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert isinstance(data, list)
    assert any(a["agent_id"] == "agent:hermes" for a in data)


def test_cli_ais_reasoning(capsys):
    ret = main(["ais", "--agent", "agent:agy", "--reasoning", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["agent_id"] == "agent:agy"
    assert "zone" in data


def test_cli_ports(capsys):
    ret = main(["ports", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "ports" in data
    assert "listening_count" in data


def test_cli_telemetry(capsys):
    ret = main(["telemetry", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "otel_traces_enabled" in data
    assert "oracle_chain" in data


def test_cli_governance_list(capsys):
    ret = main(["governance", "list", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "commands" in data
    assert "domains" in data


def test_cli_opa_policies(capsys):
    ret = main(["opa", "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert "policies" in data


def test_cli_opa_evaluate(capsys):
    payload = json.dumps({"event": {"process": {"exe_path": "/ai/shadow-agent/tool"}}})
    ret = main(["opa", "--eval-input", payload, "--json"])
    assert ret == 0
    captured = capsys.readouterr()
    data = json.loads(captured.out)
    assert data["action"] == "contain" or data.get("allow") is False or data.get("decision") == "deny"


def test_cli_audit_export(tmp_path):
    out_file = tmp_path / "audit_bundle.json"
    ret = main(["audit-export", "-o", str(out_file)])
    assert ret == 0
    assert out_file.exists()
    bundle = json.loads(out_file.read_text())
    assert "bundle" in bundle or "device_did" in bundle
