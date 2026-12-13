"""Dataset export + baseline evaluation + fine-tuning entrypoint.

Dry-run by default: builds the expanded dataset, stratified
train/val/test splits with leakage check, exports chat JSONL, evaluates
the heuristic baseline on the held-out test split, and validates the
LoRA training config. `--train` runs train_lora (GPU host required;
fails honestly where prerequisites are missing).

Acceptance gates for replacing the heuristic with a fine-tuned SLM are
in ACCEPTANCE_GATES; check_gates() scores any evaluate() report.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .dataset import (build_dataset, evaluate, export_jsonl, label_counts,
                      leakage_check, stratified_split)
from .local_agent import HeuristicSlmClassifier

# A fine-tuned model replaces the heuristic only if ALL gates pass on the
# held-out test split AND shadow-mode production data (see wiki).
ACCEPTANCE_GATES: dict[str, Any] = {
    "macro_f1_min": 0.90,
    "accuracy_min": 0.92,
    "per_label_recall_min": {          # contain-class labels: recall is safety
        "MALICIOUS_COMMAND": 0.98,
        "MALICIOUS_AGENT_ACTION": 0.95,
        "COMPROMISED_FILE": 0.95,
        "IDENTITY_EXFILTRATION": 0.98,
        "DANGEROUS_MUTATION": 0.98,
    },
    "benign_precision_min": 0.95,      # false blocks destroy pilot trust
    "ece_max": 0.05,                   # confidence must mean something
    "latency_p95_ms_max": 250.0,       # local path budget on device CPU
    "unknown_rate_max": 0.10,          # escalation load on cloud/human
}


def check_gates(report: dict[str, Any]) -> dict[str, Any]:
    per = report.get("per_label", {})
    checks: dict[str, bool] = {
        "macro_f1": report.get("macro_f1", 0) >= ACCEPTANCE_GATES["macro_f1_min"],
        "accuracy": report.get("accuracy", 0) >= ACCEPTANCE_GATES["accuracy_min"],
        "benign_precision": per.get("BENIGN", {}).get("precision", 0)
        >= ACCEPTANCE_GATES["benign_precision_min"],
        "ece": report.get("calibration", {}).get("ece", 1) <= ACCEPTANCE_GATES["ece_max"],
        "latency_p95": report.get("latency_ms", {}).get("p95", 1e9)
        <= ACCEPTANCE_GATES["latency_p95_ms_max"],
    }
    for label, minimum in ACCEPTANCE_GATES["per_label_recall_min"].items():
        checks[f"recall_{label}"] = per.get(label, {}).get("recall", 0) >= minimum
    # Predicted UNKNOWN rate is the escalation load; per-label "support"
    # is the true-label count and must not be used as a proxy for it.
    predicted_unknown = report.get("predicted_unknown_rate")
    if predicted_unknown is None:
        predicted_unknown = (sum(row.get("UNKNOWN", 0)
                                 for row in report.get("confusion", {}).values())
                             / max(1, report.get("n", 1)))
    checks["unknown_rate"] = predicted_unknown <= ACCEPTANCE_GATES["unknown_rate_max"]
    return {"gates": ACCEPTANCE_GATES, "checks": checks,
            "passed": all(checks.values())}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="shield.local dataset/training")
    parser.add_argument("--out-dir", default="artifacts/hybrid-classifier")
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--train", action="store_true",
                        help="run LoRA training (GPU host; see train_lora)")
    parser.add_argument("--base-model", default="Qwen/Qwen2.5-0.5B-Instruct")
    args = parser.parse_args(argv)

    examples = build_dataset(seed=args.seed)
    train, val, test = stratified_split(examples, seed=args.seed)
    out = Path(args.out_dir)
    counts = {name: export_jsonl(split, out / f"{name}.jsonl")
              for name, split in (("train", train), ("val", val), ("test", test))}
    baseline = evaluate(HeuristicSlmClassifier(), test)
    report = {
        "dataset": {"total": len(examples), "labels": label_counts(examples),
                    "splits": counts,
                    "split_labels": {n: label_counts(s) for n, s in
                                     (("train", train), ("val", val), ("test", test))},
                    "leakage": leakage_check({"train": train, "val": val, "test": test})},
        "baseline_heuristic_test": baseline,
        "baseline_gates": check_gates(baseline),
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "eval-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))

    if not args.train:
        print("dry-run: dataset exported + baseline evaluated; no model trained. "
              "GPU host: python -m shield.hybrid.train_lora "
              f"--train {out}/train.jsonl --val {out}/val.jsonl --base-model {args.base_model}")
        return 0
    from .train_lora import TrainConfig, train as run_train
    return run_train(TrainConfig(base_model=args.base_model),
                     str(out / "train.jsonl"), str(out / "val.jsonl"))


if __name__ == "__main__":
    raise SystemExit(main())
