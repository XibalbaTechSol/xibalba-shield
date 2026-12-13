"""Expanded dataset, splits/leakage, gates, LoRA dry-run, serve contract."""
import json

from shield.hybrid.dataset import (build_dataset, evaluate, export_jsonl,
                                   label_counts, leakage_check, stratified_split)
from shield.hybrid.local_agent import HeuristicSlmClassifier
from shield.hybrid.serve_slm import SlmService
from shield.hybrid.train_lora import environment_report, validate_jsonl
from shield.hybrid.training import ACCEPTANCE_GATES, check_gates
from shield.hybrid.types import HybridLabel


def test_expanded_dataset_size_balance_dedup():
    data = build_dataset()
    assert len(data) >= 2000
    counts = label_counts(data)
    assert set(counts) == {label.value for label in HybridLabel}
    assert min(counts.values()) >= 100
    keys = [e.dedup_key() for e in data]
    assert len(keys) == len(set(keys))


def test_stratified_split_no_leakage():
    train, val, test = stratified_split(build_dataset())
    assert len(train) > len(val) and len(test) > 200
    report = leakage_check({"train": train, "val": val, "test": test})
    assert report["ok"] and all(v == 0 for v in report["signature_overlaps"].values())
    for split in (train, val, test):
        assert set(label_counts(split)) == {label.value for label in HybridLabel}


def test_evaluate_calibration_and_gates():
    _, _, test = stratified_split(build_dataset())
    report = evaluate(HeuristicSlmClassifier(), test)
    assert 0.0 <= report["calibration"]["ece"] <= 1.0
    assert report["confusion"]
    gates = check_gates(report)
    assert gates["gates"] == ACCEPTANCE_GATES
    assert gates["passed"] is False  # heuristic must not pass replacement gates
    assert gates["checks"]["latency_p95"] is True


def test_lora_dry_run_validation(tmp_path):
    train, val, _ = stratified_split(build_dataset())
    export_jsonl(train, tmp_path / "train.jsonl")
    export_jsonl(val, tmp_path / "val.jsonl")
    for name in ("train", "val"):
        result = validate_jsonl(tmp_path / f"{name}.jsonl")
        assert result["ok"], result["errors"]
        assert result["rows"] > 100
    env = environment_report()
    assert "trainable_here" in env  # honest either way; no fake training


def test_serve_slm_fails_closed_without_model():
    service = SlmService("nonexistent/model")
    result = service.classify({"kind": "command", "text": "ls"})
    assert result["label"] == "UNKNOWN" and result["confidence"] == 0.0
    json.dumps(result)
