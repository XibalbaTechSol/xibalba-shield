"""LoRA fine-tuning for the shield.local SLM classifier.

Ready-to-run on a GPU host; honest about prerequisites. `--dry-run`
validates dataset + config with stdlib only (no torch needed). Real
training requires: torch, transformers, peft, trl, datasets, accelerate
and a CUDA GPU (a single 16-24GB card is ample for Qwen2.5-0.5B LoRA;
QLoRA 4-bit fits in ~8GB). This environment has none of those, so
training is NOT run or faked here.

Example (GPU host):
  pip install torch transformers peft trl datasets accelerate bitsandbytes
  python -m shield.hybrid.training --out-dir artifacts/hybrid-classifier
  python -m shield.hybrid.train_lora \
      --train artifacts/hybrid-classifier/train.jsonl \
      --val artifacts/hybrid-classifier/val.jsonl \
      --base-model Qwen/Qwen2.5-0.5B-Instruct \
      --out artifacts/hybrid-classifier/lora --epochs 3
  # merge + export GGUF for llama.cpp serving, or serve HF directly:
  python -m shield.hybrid.serve_slm --adapter artifacts/hybrid-classifier/lora
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

LABELS = {"BENIGN", "MALICIOUS_COMMAND", "MALICIOUS_AGENT_ACTION", "COMPROMISED_FILE",
          "SENSITIVE_WRITE", "SENSITIVE_NETWORK", "IDENTITY_EXFILTRATION",
          "DANGEROUS_MUTATION", "UNKNOWN"}


@dataclass
class TrainConfig:
    base_model: str = "Qwen/Qwen2.5-0.5B-Instruct"
    out: str = "artifacts/hybrid-classifier/lora"
    epochs: float = 3.0
    learning_rate: float = 1e-4
    per_device_batch: int = 16
    grad_accum: int = 2
    max_seq_len: int = 512
    lora_r: int = 16
    lora_alpha: int = 32
    lora_dropout: float = 0.05
    target_modules: tuple[str, ...] = ("q_proj", "k_proj", "v_proj", "o_proj",
                                       "gate_proj", "up_proj", "down_proj")
    load_4bit: bool = True          # QLoRA; set False for bf16 LoRA
    warmup_ratio: float = 0.03
    lr_scheduler: str = "cosine"
    seed: int = 7
    save_steps: int = 100
    eval_steps: int = 100


def validate_jsonl(path: str | Path) -> dict:
    """Stdlib-only dataset validation for dry-run."""
    rows, labels, bad = 0, {}, []
    for i, line in enumerate(Path(path).read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        rows += 1
        try:
            row = json.loads(line)
            msgs = row["messages"]
            assert [m["role"] for m in msgs] == ["system", "user", "assistant"]
            assistant = json.loads(msgs[2]["content"])
            assert assistant["label"] in LABELS
            assert 0.0 <= float(assistant["confidence"]) <= 1.0
            labels[assistant["label"]] = labels.get(assistant["label"], 0) + 1
            approx_tokens = sum(len(m["content"]) for m in msgs) // 4
            if approx_tokens > 512:
                bad.append(f"line {i}: ~{approx_tokens} tokens > max_seq_len 512")
        except Exception as exc:  # noqa: BLE001 - report, don't crash dry-run
            bad.append(f"line {i}: {exc}")
    return {"path": str(path), "rows": rows, "labels": dict(sorted(labels.items())),
            "errors": bad[:20], "ok": not bad and rows > 0}


def environment_report() -> dict:
    report: dict = {"gpu": False, "libraries": {}}
    for lib in ("torch", "transformers", "peft", "trl", "datasets", "accelerate"):
        try:
            mod = __import__(lib)
            report["libraries"][lib] = getattr(mod, "__version__", "installed")
            if lib == "torch":
                report["gpu"] = bool(mod.cuda.is_available())
                report["cuda_devices"] = mod.cuda.device_count()
        except ImportError:
            report["libraries"][lib] = None
    report["trainable_here"] = bool(report["gpu"] and all(report["libraries"].values()))
    return report


def train(cfg: TrainConfig, train_path: str, val_path: str) -> int:
    env = environment_report()
    if not env["trainable_here"]:
        print(json.dumps({"error": "training prerequisites missing; not faking a run",
                          "environment": env,
                          "install": "pip install torch transformers peft trl datasets accelerate bitsandbytes",
                          "hardware": "1x CUDA GPU >=8GB VRAM (QLoRA) or >=16GB (bf16 LoRA)"},
                         indent=2), file=sys.stderr)
        return 3
    import torch
    from datasets import load_dataset
    from peft import LoraConfig
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from trl import SFTConfig, SFTTrainer

    tokenizer = AutoTokenizer.from_pretrained(cfg.base_model)
    quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type="nf4",
                               bnb_4bit_compute_dtype=torch.bfloat16) if cfg.load_4bit else None
    model = AutoModelForCausalLM.from_pretrained(
        cfg.base_model, quantization_config=quant,
        dtype=torch.bfloat16, device_map="auto")
    data = load_dataset("json", data_files={"train": train_path, "validation": val_path})
    trainer = SFTTrainer(
        model=model, processing_class=tokenizer,
        train_dataset=data["train"], eval_dataset=data["validation"],
        peft_config=LoraConfig(r=cfg.lora_r, lora_alpha=cfg.lora_alpha,
                               lora_dropout=cfg.lora_dropout, task_type="CAUSAL_LM",
                               target_modules=list(cfg.target_modules)),
        args=SFTConfig(output_dir=cfg.out, num_train_epochs=cfg.epochs,
                       per_device_train_batch_size=cfg.per_device_batch,
                       gradient_accumulation_steps=cfg.grad_accum,
                       learning_rate=cfg.learning_rate, warmup_ratio=cfg.warmup_ratio,
                       lr_scheduler_type=cfg.lr_scheduler, max_length=cfg.max_seq_len,
                       save_steps=cfg.save_steps, eval_strategy="steps",
                       eval_steps=cfg.eval_steps, logging_steps=20, seed=cfg.seed,
                       bf16=True, report_to=[]),
    )
    trainer.train()
    trainer.save_model(cfg.out)
    tokenizer.save_pretrained(cfg.out)
    print(f"adapter saved to {cfg.out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="shield.local LoRA fine-tuning")
    p.add_argument("--train", default="artifacts/hybrid-classifier/train.jsonl")
    p.add_argument("--val", default="artifacts/hybrid-classifier/val.jsonl")
    p.add_argument("--base-model", default=TrainConfig.base_model)
    p.add_argument("--out", default=TrainConfig.out)
    p.add_argument("--epochs", type=float, default=3.0)
    p.add_argument("--learning-rate", type=float, default=1e-4)
    p.add_argument("--no-4bit", action="store_true")
    p.add_argument("--dry-run", action="store_true", help="validate data/config only")
    args = p.parse_args(argv)
    cfg = TrainConfig(base_model=args.base_model, out=args.out, epochs=args.epochs,
                      learning_rate=args.learning_rate, load_4bit=not args.no_4bit)
    validation = {"train": validate_jsonl(args.train), "val": validate_jsonl(args.val),
                  "config": asdict(cfg), "environment": environment_report()}
    print(json.dumps(validation, indent=2))
    if args.dry_run:
        ok = validation["train"]["ok"] and validation["val"]["ok"]
        print("dry-run:", "data/config valid; no model trained" if ok else "INVALID data")
        return 0 if ok else 2
    return train(cfg, args.train, args.val)


if __name__ == "__main__":
    raise SystemExit(main())
