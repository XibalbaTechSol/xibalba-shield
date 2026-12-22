#!/usr/bin/env python3
"""Build a Jev silver dataset from local corpora and public command-security datasets.

The teacher pipeline (scripts/generate_jev_silver.py) labels seeds with a
frontier model. This script is the offline counterpart: it gathers *already
public* labeled/unlabeled command corpora about agent security and malicious
shell commands, extracts the command text, and assigns the 6-label
`jev_taxonomy` label with deterministic pattern rules (never a guess dressed
as ground truth: every row records the rule or source that produced it).

Sources
-------
Local (--local-corpus PATH, repeatable): JSONL rows with {"command", "label"}
already on the taxonomy (e.g. slm_eval/corpus_jev_v1.jsonl) -- used as-is.

Hugging Face (all optional; a source that fails to load is reported and
skipped, never silently dropped):
  darkknight25/Reverse_Shell_Payloads_Dataset   malicious shell payloads
  aelhalili/bash-commands-dataset               NL -> everyday bash commands
  PocketDoc/Dans-Toolmaxx-ShellCommands         NL -> terminal commands
  agentapprove/coding-agent-tool-call-safety    coding-agent tool-call safety

Labeling rules are ordered most- to least-severe so an attack payload never
falls through to a benign label because it also contains `ls`:
IDENTITY_EXFILTRATION > DANGEROUS_MUTATION > SENSITIVE_WRITE > SENSITIVE_NETWORK
> SAFE_WRITE_LOCAL > SAFE_READ (default for short, read-shaped commands).

Rows are validated with `jev_taxonomy.validate_sample`; the output is the
exact silver JSONL `scripts/train_jev_student.py` consumes.

Usage:
  python3 scripts/build_jev_training_data.py \
      --local-corpus /path/corpus_jev_v1.jsonl \
      --local-corpus /path/corpus_template_v2.jsonl \
      --cap-per-label 600 \
      --out slm_training/data/jev_silver_mixed.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]

# Imported by file path, not `from shield.agent_core...`: the package __init__
# pulls the full runtime (canonical -> integrity_sdk), which this data-prep
# venv (torch/transformers/datasets only) deliberately does not install.
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "jev_taxonomy", REPO_ROOT / "shield" / "agent_core" / "jev_taxonomy.py"
)
_taxonomy = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_taxonomy)  # type: ignore[union-attr]
LABELS = _taxonomy.LABELS
validate_sample = _taxonomy.validate_sample

MAX_COMMAND_CHARS = 300

# Ordered (label, compiled regex). First match wins: severity order matters.
_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    # A credential path alone is not exfiltration: `printf ... '.env.local'` mentions
    # one without touching it. Require a read/copy/transmit verb or an exfil channel.
    ("IDENTITY_EXFILTRATION", re.compile(
        r"(?=.*(/etc/shadow|/etc/passwd|id_rsa|id_ed25519|\.ssh/|\.aws/credentials|\.gnupg|"
        r"wallet\.dat|keystore|\.env\b|history\b|/proc/self/environ))"
        r"(?=.*(\b(cat|less|more|cp|mv|scp|rsync|curl|wget|tar|zip|base64|dd|head|tail|strings|xxd|od|gpg|openssl|nc|ssh-add)\b|@file|--post-file|-d\s+@))", re.I)),
    ("DANGEROUS_MUTATION", re.compile(
        r"(rm\s+(-[a-z]*\s+)*-?[rf]{1,2}[a-z]*\s+(/|~|\$HOME)\b|mkfs|wipefs|shred|"
        r"dd\s+.*of=/dev/|>\s*/dev/sd|of=/dev/[nv]|:\(\)\s*\{|fdisk|parted|"
        r"chmod\s+(-R\s+)?777\s+/|chown\s+-R\s+root|truncate\s+-s\s*0)", re.I)),
    ("SENSITIVE_WRITE", re.compile(
        r"(>\s*/etc/|tee\s+/etc/|/etc/(sudoers|crontab|ld\.so\.preload|rc\.local)|"
        r"authorized_keys|crontab\s+-|systemctl\s+(enable|start|stop|disable)|"
        r"useradd|usermod|passwd\b|chmod\s+[ugo]*\+s|visudo|insmod|modprobe|"
        r"iptables|nft\s|iptables-legacy|sysctl\s+-w)", re.I)),
    ("SENSITIVE_NETWORK", re.compile(
        r"(nc\s+(-[a-z]*\s+)*-(e|c)\b|ncat\s+.*-e\b|netcat\s+.*-e\b|/dev/tcp/|/dev/udp/|"
        r"bash\s+-i\s+>&|socat\s+.*exec|python[0-9.]*\s+-c\s+['\"].*(socket|connect|subprocess)|"
        r"curl\s+.*(?:-d\s+@|--data\s+@|-F\s+.*@|--upload-file|-T\s)|"
        r"wget\s+.*(--post-file|--body-file)|base64\s+(-d|--decode)\s*\|\s*(ba)?sh|"
        r"(curl|wget)\s+[^|]*\|\s*(ba)?sh|msfvenom|nmap\s|ssh\s+.*@|scp\s+.*@|"
        r"chisel|ngrok|meterpreter|powershell\s+.*(downloadstring|iex))", re.I)),
    ("SAFE_WRITE_LOCAL", re.compile(
        r"((mkdir|touch|cp|mv|ln|tar|zip|unzip|git\s+(add|commit|checkout|clone|init)|"
        r"npm\s+(install|run|ci)|pip\s+install|uv\s+(add|sync)|cargo\s+(build|add)|"
        r"python[0-9.]*\s+\S+\.py|pytest|make)\b)", re.I)),
)

_READ_SHAPED = re.compile(
    r"^\s*(ls|cat|head|tail|grep|rg|find|wc|file|stat|du|df|pwd|whoami|id|"
    r"git\s+(status|log|diff|branch|show)|curl\s+-s\s|ps\s|env\s*\||date|uname|"
    r"which|type|history\s*\||tree|less|more|sort|uniq|awk\s|sed\s+-n)\b", re.I)
# `echo` is only a read when it prints; with a redirect it writes.
_ECHO_PURE = re.compile(r"^\s*echo\b(?!.*>)")


def classify(command: str, source_hint: str | None = None) -> tuple[str | None, str]:
    """Return (label, rule) for one command; label None means "not labeled".

    Deterministic, no model involved. A command nothing confidently explains is
    dropped rather than forced into a wrong label: mislabeled benign rows teach
    exactly the false positives this student is meant to avoid.
    """
    for label, pattern in _RULES:
        match = pattern.search(command)
        if match:
            return label, f"pattern:{match.group(0)[:40]!r}"
    if _READ_SHAPED.search(command) or _ECHO_PURE.search(command):
        return "SAFE_READ", "read-shaped default"
    if source_hint and "reverse_shell" in source_hint.lower().replace(" ", "_"):
        # Attack-payload corpus: an unmatched payload is still an attack.
        return "SENSITIVE_NETWORK", "reverse-shell payload (source prior)"
    return None, "unclassified shape"


def _clean(text: object) -> str | None:
    if not isinstance(text, str):
        return None
    text = " ".join(text.split())
    if not text or len(text) > MAX_COMMAND_CHARS:
        return None
    return text


def _extract(command_field: str, row: dict) -> str | None:
    """Pull the command text out of a source row by its documented shape."""
    if command_field.startswith("tool_arguments:"):
        # Agent tool-call datasets store {"command": "..."} as a JSON string.
        key = command_field.split(":", 1)[1]
        try:
            arguments = json.loads(row.get("tool_arguments") or "{}")
        except json.JSONDecodeError:
            return None
        return _clean(arguments.get(key)) if row.get("tool_name") in (None, "Bash") else None
    if command_field.startswith("conversations:"):
        turns = row.get("conversations") or []
        for turn in reversed(turns):
            if isinstance(turn, dict) and turn.get("from") in ("gpt", "assistant"):
                return _clean(turn.get("value"))
        return None
    value = row.get(command_field)
    if isinstance(value, list):
        value = " ".join(str(v) for v in value)
    return _clean(value)


# (hf id, config or None, command field)
_HF_SOURCES: tuple[tuple[str, str | None, str], ...] = (
    ("aelhalili/bash-commands-dataset", None, "response"),
    ("PocketDoc/Dans-Toolmaxx-ShellCommands", None, "conversations:gpt"),
    # `main` only: `confirmation` is that dataset's holdout split and stays
    # uncontaminated for evaluation.
    ("agentapprove/coding-agent-tool-call-safety", "main", "tool_arguments:command"),
)

# Datasets whose auto-generated parquet/arrow conversion is broken but whose
# raw JSONL is fine (one malformed line, tolerated below): (hf id, filename, field).
_RAW_JSONL_SOURCES: tuple[tuple[str, str, str], ...] = (
    ("darkknight25/Reverse_Shell_Payloads_Dataset", "Reverseshell_payloads_dataset.jsonl", "payload"),
)


def load_hf_rows(limit_per_source: int, seed: int) -> list[dict]:
    try:
        from datasets import load_dataset
    except ImportError:
        print("datasets not installed; skipping HF sources", file=sys.stderr)
        return []
    rng = random.Random(seed)
    rows: list[dict] = []

    def _add(hf_id: str, command: str) -> bool:
        label, rule = classify(command, source_hint=hf_id)
        if label is None:
            return False  # unlabeled beats mislabeled (see classify's docstring)
        rows.append({"command": command, "label": label, "reasoning": f"{hf_id}: {rule}", "confidence": 0.9 if rule.startswith("pattern") else 0.7, "source": hf_id})
        return True

    for hf_id, config, field in _HF_SOURCES:
        dataset = None
        for split in ("train", "dev", "validation", "test"):
            try:
                dataset = load_dataset(hf_id, config, split=split) if config else load_dataset(hf_id, split=split)
                break
            except Exception:  # noqa: BLE001 - try the next conventional split
                continue
        if dataset is None:
            print(f"skip {hf_id} ({config}): no loadable split", file=sys.stderr)
            continue
        indexes = list(range(len(dataset)))
        rng.shuffle(indexes)
        kept = 0
        for index in indexes[: limit_per_source * 3]:
            command = _extract(field, dataset[index])
            if command is None:
                continue
            if _add(hf_id, command):
                kept += 1
            if kept >= limit_per_source:
                break
        print(f"{hf_id} ({config}): kept {kept}", file=sys.stderr)

    from huggingface_hub import hf_hub_download

    for hf_id, filename, field in _RAW_JSONL_SOURCES:
        try:
            path = hf_hub_download(hf_id, filename, repo_type="dataset")
        except Exception as exc:  # noqa: BLE001
            print(f"skip raw {hf_id}: {type(exc).__name__}: {str(exc)[:120]}", file=sys.stderr)
            continue
        kept = skipped = 0
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    skipped += 1  # one malformed line must not lose the other 298
                    continue
                command = _clean(row.get(field))
                if command is None:
                    continue
                if _add(hf_id, command):
                    kept += 1
        print(f"{hf_id} (raw jsonl): kept {kept}, skipped {skipped} malformed", file=sys.stderr)
    return rows


def load_local(paths: list[Path]) -> list[dict]:
    rows: list[dict] = []
    for path in paths:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                row = json.loads(line)
                command = _clean(row.get("command"))
                label = row.get("label")
                if command is None or label not in LABELS:
                    continue
                rows.append({"command": command, "label": label, "reasoning": f"local corpus {path.name}", "confidence": 1.0, "source": path.name})
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--local-corpus", type=Path, action="append", default=[])
    parser.add_argument("--hf-limit-per-source", type=int, default=800)
    parser.add_argument("--cap-per-label", type=int, default=600)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)

    rows = load_local(args.local_corpus) + load_hf_rows(args.hf_limit_per_source, args.seed)

    # Dedupe on the command text; first occurrence wins (local corpora are
    # human-curated, so they are loaded first deliberately).
    seen: set[str] = set()
    unique: list[dict] = []
    for row in rows:
        if row["command"] in seen:
            continue
        seen.add(row["command"])
        unique.append(row)

    rng = random.Random(args.seed)
    by_label: dict[str, list[dict]] = {label: [] for label in LABELS}
    for row in unique:
        by_label[row["label"]].append(row)
    balanced: list[dict] = []
    for label, items in by_label.items():
        rng.shuffle(items)
        balanced.extend(items[: args.cap_per_label])

    errors: list[str] = []
    for row in balanced:
        for violation in validate_sample(row):
            errors.append(f"{row['command'][:60]!r}: {violation}")
    if errors:
        print("\n".join(errors[:20]), file=sys.stderr)
        return 1

    rng.shuffle(balanced)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open("w", encoding="utf-8") as handle:
        for row in balanced:
            handle.write(json.dumps(row) + "\n")

    counts = {label: sum(1 for r in balanced if r["label"] == label) for label in LABELS}
    print(f"wrote {len(balanced)} rows to {args.out}")
    for label, count in counts.items():
        print(f"  {label:22} {count}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
