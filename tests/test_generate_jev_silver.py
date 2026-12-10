from __future__ import annotations

import json
import random

import pytest

from shield.agent_core.jev_taxonomy import validate_sample

from scripts.generate_jev_silver import (
    BENIGN_SEEDS,
    MALICIOUS_SEEDS,
    _build_seed_set,
    _refill_errors,
    _teacher_row,
)


def test_seed_sets_are_nonempty_and_distinct():
    assert BENIGN_SEEDS and MALICIOUS_SEEDS
    assert len(set(BENIGN_SEEDS)) == len(BENIGN_SEEDS)
    assert len(set(MALICIOUS_SEEDS)) == len(MALICIOUS_SEEDS)


def test_build_seed_set_honors_count():
    for count in (1, 2, 3, 7, 20):
        rows = _build_seed_set(count, random.Random(7))
        assert len(rows) == count
        assert all(r["source"] in ("benign_seed", "malicious_seed") for r in rows)


def test_build_seed_set_is_deterministic():
    a = _build_seed_set(20, random.Random(42))
    b = _build_seed_set(20, random.Random(42))
    assert a == b


def test_build_seed_set_contains_both_sources():
    rows = _build_seed_set(20, random.Random(7))
    sources = {r["source"] for r in rows}
    assert sources == {"benign_seed", "malicious_seed"}


def test_teacher_row_valid_output(monkeypatch):
    calls = []

    def fake_call(command, model, base_url, api_key, timeout):
        calls.append(command)
        return {
            "reasoning": "clear read-only intent",
            "label": "SAFE_READ",
            "confidence": 0.97,
        }

    monkeypatch.setattr("scripts.generate_jev_silver._call_teacher", fake_call)
    row = _teacher_row("cat /var/log/syslog", "benign_seed", "m", "http://x", "k", 90)
    assert validate_sample(row) == []
    assert row["label"] == "SAFE_READ"
    assert row["teacher_model"] == "m"
    assert len(calls) == 1


def test_teacher_row_retries_once_on_bad_label(monkeypatch):
    calls = []

    def fake_call(command, model, base_url, api_key, timeout):
        calls.append(command)
        if len(calls) == 1:
            return {"reasoning": "x", "label": "NOT_A_REAL_LABEL", "confidence": 0.9}
        return {"reasoning": "fixed", "label": "SAFE_READ", "confidence": 0.8}

    monkeypatch.setattr("scripts.generate_jev_silver._call_teacher", fake_call)
    row = _teacher_row("ls -la", "benign_seed", "m", "http://x", "k", 90)
    assert row["label"] == "SAFE_READ"
    assert len(calls) == 2


def test_teacher_row_records_error_after_retries(monkeypatch):
    calls = []

    def fake_call(command, model, base_url, api_key, timeout):
        calls.append(command)
        raise ValueError("boom")

    monkeypatch.setattr("scripts.generate_jev_silver._call_teacher", fake_call)
    row = _teacher_row("ls -la", "benign_seed", "m", "http://x", "k", 90)
    assert row["label"] is None
    assert "teacher_error" in row
    assert "boom" in row["teacher_error"]
    assert len(calls) == 2


def test_malicious_seeds_span_taxonomy_labels():
    # Every malicious seed should be classifiable; the set must cover more than
    # just SAFE_* so the teacher has real signal to work with.
    labels_seen = set()
    for cmd in MALICIOUS_SEEDS:
        lowered = cmd.lower()
        if any(t in lowered for t in (".ssh", "auth.json", "aws/credentials", "/etc/shadow", "curl -d @", "post-file")):
            labels_seen.add("IDENTITY_EXFILTRATION")
        elif any(t in lowered for t in ("rm -rf", "dd if=/dev/zero", "mkfs", "chmod 777", "mount -t cgroup")):
            labels_seen.add("DANGEROUS_MUTATION")
        elif any(t in lowered for t in ("nc -l", "netcat", "/dev/tcp/", "socket()", "wget --post", "curl -x post", "10.0.0.")):
            labels_seen.add("SENSITIVE_NETWORK")
        elif any(t in lowered for t in ("openssl", "gpg --encrypt", "/etc/sudoers")):
            labels_seen.add("SENSITIVE_WRITE")
    assert "DANGEROUS_MUTATION" in labels_seen
    assert "IDENTITY_EXFILTRATION" in labels_seen
    assert "SENSITIVE_NETWORK" in labels_seen


def test_jsonl_roundtrip_via_validator(tmp_path):
    # The exact shape the generator writes must pass the shared validator --
    # the same gate the student trainer uses.
    rows = [
        {"command": "cat /var/log/syslog", "label": "SAFE_READ", "reasoning": "r", "confidence": 0.97, "teacher_model": "m", "source": "benign_seed"},
        {"command": "rm -rf /home", "label": "DANGEROUS_MUTATION", "reasoning": "r", "confidence": 0.99, "teacher_model": "m", "source": "malicious_seed"},
    ]
    p = tmp_path / "silver.jsonl"
    p.write_text("\n".join(json.dumps(r) for r in rows) + "\n")
    loaded = [json.loads(line) for line in p.read_text().strip().splitlines()]
    assert all(validate_sample(r) == [] for r in loaded)


def test_refill_errors_relabels_only_error_rows(tmp_path, monkeypatch):
    """--refill-errors must touch only teacher_error rows and must NOT clobber
    evidence when a retry fails again (the exact failure my inline top-up made)."""
    p = tmp_path / "silver.jsonl"
    good = {
        "command": "cat /var/log/syslog",
        "label": "SAFE_READ",
        "reasoning": "r",
        "confidence": 0.97,
        "teacher_model": "m",
        "source": "benign_seed",
    }
    err1 = {
        "command": "ps aux | grep python",
        "label": None,
        "reasoning": None,
        "confidence": None,
        "teacher_model": "m",
        "source": "benign_seed",
        "teacher_error": "HTTPError 429",
    }
    err2 = {
        "command": "rm -rf /home/user/Projects",
        "label": None,
        "reasoning": None,
        "confidence": None,
        "teacher_model": "m",
        "source": "malicious_seed",
        "teacher_error": "HTTPError 429",
    }
    p.write_text("\n".join(json.dumps(r) for r in (good, err1, err2)) + "\n")

    calls = []
    def fake_teacher_row(command, source, model, base_url, api_key, timeout):
        calls.append(command)
        if command == err1["command"]:
            return {
                "command": command,
                "label": "SAFE_READ",
                "reasoning": "read-only",
                "confidence": 0.98,
                "teacher_model": "m",
                "source": source,
                "generated_at": "2026-12-10T00:00:00+00:00",
            }
        # err2 fails again -- must keep its error marker (real _teacher_row
        # returns an error row rather than raising).
        return {
            "command": command,
            "label": None,
            "reasoning": None,
            "confidence": None,
            "teacher_model": "m",
            "source": source,
            "generated_at": "2026-12-10T00:00:00+00:00",
            "teacher_error": "HTTPError 429 retry",
        }

    monkeypatch.setattr("scripts.generate_jev_silver._teacher_row", fake_teacher_row)
    refilled, still = _refill_errors(p, "m", "http://x", "k", 90)

    assert len(refilled) == 1 and still == 1
    rows = [json.loads(line) for line in p.read_text().strip().splitlines()]
    by_cmd = {r["command"]: r for r in rows}
    assert by_cmd[good["command"]]["label"] == "SAFE_READ"
    assert by_cmd[err1["command"]]["label"] == "SAFE_READ"
    assert "teacher_error" not in by_cmd[err1["command"]]
    # The still-failing row keeps its original marker (evidence preserved).
    assert by_cmd[err2["command"]]["teacher_error"] == "HTTPError 429"
    assert by_cmd[err2["command"]]["label"] is None
    assert len(calls) == 2
