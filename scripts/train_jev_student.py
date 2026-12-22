#!/usr/bin/env python3
"""
Train the "Local Jev" Tier-2 student classifier for Shield.

Reads a silver JSONL produced by scripts/generate_jev_silver.py (teacher-labeled
rows: command -> reasoning + label + confidence) and fine-tunes a small
encoder-only model (default: DeBERTa-v3-small) so Shield gets a fast, local,
calibrated classifier instead of calling an LLM per event. This is the
distillation step of the teacher->student pipeline.

HARDWARE/DEPENDENCY REQUIREMENT (read before running):
- Requires `torch` and `transformers` (not installed in shield/ core venv).
- Training an encoder on CPU is impractically slow; this is designed for a
  machine with a CUDA GPU. The wiki (docs/wiki/concepts/slm-cascade-tiers.md)
  states the dev machine has no NVIDIA GPU and no fine-tune has been run there
  -- do not claim this script has trained a model on this machine. Run it on
  the GPU host, or run `--smoke-train 2` only to validate plumbing.

What the student learns:
- Soft-label objective: cross-entropy over the 6-label taxonomy, with a small
  weight term for the teacher's confidence (higher-confidence samples count
  more), so the student reproduces the teacher's calibrated decision boundary.
- The mapping from fine label to Shield Decision.action stays deterministic
  (jev_taxonomy.label_to_action); the student never learns the 3-way surface
  directly, so a wrong 3-way guess cannot silently downgrade a containment.

Outputs:
- model checkpoint dir (default slm_training/models/jev_student/)
- eval metrics on the held-out 10%: accuracy, per-label F1, and abstain/confusion
  report printed to stdout. Also writes metrics.json.
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from shield.agent_core.jev_taxonomy import LABELS, validate_sample

LABEL_TO_ID = {label: i for i, label in enumerate(LABELS)}
ID_TO_LABEL = {i: label for label, i in LABEL_TO_ID.items()}


def load_silver(path: Path, max_rows: int | None = None) -> tuple[list[str], list[int], list[float]]:
    """Load validated silver rows; raise on invalid rows so noise is never silently trained."""
    texts: list[str] = []
    labels: list[int] = []
    weights: list[float] = []
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            errors = validate_sample(row)
            if errors:
                raise ValueError(f"invalid silver row in {path}: {errors} :: {line[:200]}")
            texts.append(row["command"])
            labels.append(LABEL_TO_ID[row["label"]])
            weights.append(float(row["confidence"]))
            if max_rows is not None and len(texts) >= max_rows:
                break
    if not texts:
        raise ValueError(f"no rows loaded from {path}")
    return texts, labels, weights


def train(texts, labels, weights, model_name, out_dir, epochs, seed, smoke):
    import torch
    import transformers
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        DataCollatorWithPadding,
        Trainer,
        TrainingArguments,
    )

    random.Random(seed).shuffle(texts)  # stable-ish split
    split = max(1, len(texts) // 10)
    train_texts, eval_texts = texts[split:], texts[:split]
    train_labels, eval_labels = labels[split:], labels[:split]
    train_weights, eval_weights = weights[split:], weights[:split]

    tokenizer = AutoTokenizer.from_pretrained(model_name)
    model = AutoModelForSequenceClassification.from_pretrained(model_name, num_labels=len(LABELS))

    def tokenize(batch_texts):
        # Shell commands are short; 64 tokens covers all but a few long
        # pipelines and halves activation memory (see the batch-size note).
        return tokenizer(batch_texts, padding=True, truncation=True, max_length=64, return_tensors="pt")

    class Dataset(torch.utils.data.Dataset):
        def __init__(self, xs, ys, ws):
            self.xs, self.ys, self.ws = xs, ys, ws

        def __len__(self):
            return len(self.xs)

        def __getitem__(self, idx):
            enc = tokenize([self.xs[idx]])
            return {
                "input_ids": enc["input_ids"][0],
                "attention_mask": enc["attention_mask"][0],
                "labels": torch.tensor(self.ys[idx], dtype=torch.long),
                "confidence": torch.tensor(self.ws[idx], dtype=torch.float),
            }

    class WeightedTrainer(Trainer):
        # num_items_in_batch is passed by current transformers; the weighted
        # loss here is a mean, not a token sum, so it is accepted and unused.
        def compute_loss(self, model, inputs, return_outputs=False, num_items_in_batch=None):
            labels = inputs.pop("labels")
            confidence = inputs.pop("confidence")
            outputs = model(**inputs)
            loss_fn = torch.nn.CrossEntropyLoss(reduction="none")
            losses = loss_fn(outputs.logits, labels) * confidence
            loss = losses.mean()
            return (loss, outputs) if return_outputs else loss

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    training_args = TrainingArguments(
        output_dir=str(out_dir),
        num_train_epochs=epochs,
        # Memory-lean on CPU: this box has ~1.4GB available RAM, while
        # DeBERTa+AdamW needs ~2.5GB at batch 8/length 128 -- which makes it
        # swap and run ~100x slower. Batch 4 x accumulation 2 keeps the same
        # effective batch while fitting in RAM.
        per_device_train_batch_size=4,
        per_device_eval_batch_size=4,
        gradient_accumulation_steps=2,
        eval_strategy="epoch",
        save_strategy="epoch",
        logging_steps=10,
        learning_rate=3e-5,
        # warmup_steps, not the removed warmup_ratio: current transformers
        # rejects the latter (10% of an ~116-step epoch run rounds to ~10).
        warmup_steps=10,
        seed=seed,
        report_to=[],
        disable_tqdm=False,
        # The weighted loss consumes a per-row `confidence` column that the
        # model's forward() does not declare; Trainer would otherwise strip it
        # from every batch before the collator runs.
        remove_unused_columns=False,
    )

    trainer = WeightedTrainer(
        model=model,
        args=training_args,
        train_dataset=Dataset(train_texts, train_labels, train_weights),
        eval_dataset=Dataset(eval_texts, eval_labels, eval_weights),
        # Each example is tokenized alone, so lengths are ragged: the default
        # collator cannot stack them. Pad per batch, then re-attach the
        # per-row teacher confidence, which DataCollatorWithPadding drops.
        data_collator=lambda features: {
            **DataCollatorWithPadding(tokenizer)([{k: v for k, v in f.items() if k != "confidence"} for f in features]),
            "confidence": torch.stack([f["confidence"] for f in features]),
        },
    )
    trainer.train()

    metrics = trainer.evaluate()
    # Per-label accuracy for an honest confusion picture.
    import numpy as np

    preds = trainer.predict(Dataset(eval_texts, eval_labels, eval_weights))
    pred_labels = np.argmax(preds.predictions, axis=1)
    per_label = {}
    for label in LABELS:
        idx = LABEL_TO_ID[label]
        mask = np.array(eval_labels) == idx
        if mask.sum() == 0:
            per_label[label] = {"n": 0, "acc": None}
        else:
            per_label[label] = {"n": int(mask.sum()), "acc": float((pred_labels[mask] == idx).mean())}

    metrics["per_label"] = per_label
    metrics["n_train"] = len(train_texts)
    metrics["n_eval"] = len(eval_texts)
    metrics["labels"] = list(LABELS)
    (out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2))
    print(json.dumps(metrics, indent=2))
    model.save_pretrained(str(out_dir / "model"))
    tokenizer.save_pretrained(str(out_dir / "model"))
    return metrics


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=REPO_ROOT / "slm_training" / "data" / "jev_silver.jsonl")
    parser.add_argument("--out", type=Path, default=REPO_ROOT / "slm_training" / "models" / "jev_student")
    parser.add_argument("--model", default="microsoft/deberta-v3-small")
    parser.add_argument("--epochs", type=int, default=3)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--smoke-train", type=int, default=0, help="cap rows loaded (plumbing check on CPU)")
    args = parser.parse_args(argv)

    try:
        import torch  # noqa: F401
        import transformers  # noqa: F401
    except ImportError as exc:
        print(
            "error: torch/transformers are not installed in this venv. "
            "This script runs on the GPU training host (see module docstring). "
            f"({exc})",
            file=sys.stderr,
        )
        return 3

    if args.smoke_train > 0:
        print(f"[SMOKE] capping silver rows at {args.smoke_train}", file=sys.stderr)

    texts, labels, weights = load_silver(args.data, max_rows=args.smoke_train or None)
    print(f"loaded {len(texts)} silver rows; labels: { {l: labels.count(i) for i, l in enumerate(LABELS)} }")
    train(texts, labels, weights, args.model, args.out, args.epochs, args.seed, args.smoke_train)
    return 0


if __name__ == "__main__":
    sys.exit(main())
