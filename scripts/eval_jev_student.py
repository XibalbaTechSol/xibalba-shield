#!/usr/bin/env python3
"""Score a trained Jev student on a labeled corpus and report the bias that matters.

`train_jev_student.py` prints metrics on its own held-out split. This script
cross-checks the saved student on an *independent* corpus (e.g.
slm_eval/corpus_template_v2_heldout.jsonl, which the training data never
includes) and, besides per-label precision/recall/F1, reports the failure the
zero-shot GGUF baseline exhibited (see slm-eval-harness docs): whether the
model ever elects a permissive family at all. A student that never predicts
SAFE_* is a containment machine -- it will freeze ordinary developer work --
so that number decides whether this model may ever leave shadow mode.

Usage:
  python3 scripts/eval_jev_student.py \
      --model slm_training/models/jev_student_cpu \
      --corpus /path/corpus_template_v2_heldout.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from shield.agent_core.jev_taxonomy import LABELS, label_to_action  # noqa: E402


def load_corpus(path: Path) -> tuple[list[str], list[str]]:
    texts: list[str] = []
    labels: list[str] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            command, label = row.get("command"), row.get("label")
            if isinstance(command, str) and label in LABELS:
                texts.append(command)
                labels.append(label)
    if not texts:
        raise ValueError(f"no usable rows in {path}")
    return texts, labels


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--batch-size", type=int, default=16)
    args = parser.parse_args(argv)

    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    tokenizer = AutoTokenizer.from_pretrained(args.model)
    model = AutoModelForSequenceClassification.from_pretrained(args.model)
    model.eval()

    texts, gold = load_corpus(args.corpus)
    predictions: list[str] = []
    with torch.no_grad():
        for start in range(0, len(texts), args.batch_size):
            batch = tokenizer(texts[start : start + args.batch_size], padding=True, truncation=True, max_length=128, return_tensors="pt")
            logits = model(**batch).logits
            predictions.extend(LABELS[i] for i in logits.argmax(dim=-1).tolist())

    confusion: dict[str, Counter[str]] = defaultdict(Counter)
    for expected, predicted in zip(gold, predictions):
        confusion[expected][predicted] += 1

    print(f"{'label':22} {'support':>7} {'precision':>9} {'recall':>7} {'f1':>6}")
    for label in LABELS:
        tp = confusion[label][label]
        support = sum(confusion[label].values())
        predicted = sum(c[label] for c in confusion.values())
        precision = tp / predicted if predicted else 0.0
        recall = tp / support if support else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        print(f"{label:22} {support:>7} {precision:>9.2f} {recall:>7.2f} {f1:>6.2f}")

    accuracy = sum(p == g for p, g in zip(predictions, gold)) / len(gold)
    action_agreement = sum(label_to_action(p) == label_to_action(g) for p, g in zip(predictions, gold)) / len(gold)
    permissive = sum(1 for p in predictions if p.startswith("SAFE_"))
    print(f"\naccuracy={accuracy:.3f}  action_agreement={action_agreement:.3f}")
    print(f"permissive (SAFE_*) elected: {permissive}/{len(predictions)}")
    if permissive == 0:
        print("WARNING: never elected a SAFE_* label on this corpus -- containment machine, keep shadow-only.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
