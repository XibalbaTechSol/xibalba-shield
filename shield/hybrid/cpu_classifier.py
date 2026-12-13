"""shield.local CPU Lyia/Jev-style classifier (trained, no GPU, no deps).

A TF-IDF (word + char n-grams) + multinomial logistic-regression model
trained on CPU by ``shield.hybrid.train_cpu`` (scikit-learn at training
time only). Weights are exported to a JSON artifact; inference here is
pure stdlib sparse dot products, so the on-device path needs no ML
runtime. Confidence is temperature-scaled softmax (temperature fitted
on the validation split).

Fail-closed: a missing/corrupt artifact yields UNKNOWN/escalate, never
an allow. Advisory only, like every shield.local backend: the signed
policy-pack gate remains the enforcement authority.
"""
from __future__ import annotations

import json
import math
import os
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any

from .types import Classification, HybridLabel, Observation

MODEL_FORMAT = "shield.local.cpu-lyia.v1"
DEFAULT_MODEL_NAME = "cpu-model.json"

_IP = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_HOME = re.compile(r"/(?:home|users)/[a-z0-9_.-]+")
_HEX_BLOB = re.compile(r"\b[0-9a-f]{16,}\b")
_B64_BLOB = re.compile(r"\b[a-z0-9+/]{24,}={0,2}\b")
_NUM = re.compile(r"\b\d+\b")
_TOKEN = re.compile(r"<[a-z]+>|[a-z0-9]+(?:[._\-/][a-z0-9]+)*|[|&;><=$'\"`~*?]+")


def normalize_text(text: str) -> str:
    """Slot-blanking normalization shared by training and inference.

    IPs, home users, long blobs, and bare numbers are replaced with
    shape tokens so the model learns command shapes, not slot values.
    """
    t = text.lower()
    t = _IP.sub(" <ip> ", t)
    t = _HOME.sub("/home/<user>", t)
    t = t.replace("~/", "/home/<user>/").replace("$home/", "/home/<user>/")
    t = _HEX_BLOB.sub(" <blob> ", t)
    t = _B64_BLOB.sub(" <blob> ", t)
    t = _NUM.sub(" <num> ", t)
    return t


def _tokens(text: str) -> list[str]:
    return _TOKEN.findall(normalize_text(text))


def observation_features(obs: Observation) -> list[str]:
    """Feature strings for one observation (training == inference).

    Word unigrams/bigrams over the normalized subject, char_wb 3-5
    grams per token (catches renamed/obfuscated binaries), plus
    structured tokens for kind/process/file magic/entropy/location.
    """
    feats: list[str] = [f"kind={obs.kind}"]
    if obs.process:
        feats.append(f"process={obs.process.lower()}")
    if obs.file_magic:
        feats.append(f"magic={obs.file_magic.lower()}")
    if obs.entropy is not None:
        bucket = ("low" if obs.entropy < 5.5 else "med" if obs.entropy < 6.5
                  else "high" if obs.entropy < 7.2 else "vhigh")
        feats.append(f"entropy={bucket}")
        for threshold in (6.5, 7.0, 7.2, 7.5):
            if obs.entropy >= threshold:
                feats.append(f"entropy>={threshold}")
    path = obs.path.lower()
    if path:
        ext = path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else ""
        if ext and len(ext) <= 5:
            feats.append(f"ext={ext}")
        for marker, name in (("/tmp/", "tmp"), ("/dev/shm/", "dev_shm"),
                             ("downloads/", "downloads"), ("/.", "hidden"),
                             ("/usr/bin/", "usr_bin"), ("/usr/local/bin/", "usr_local_bin"),
                             ("/etc/", "etc"), (".ssh/", "ssh_dir")):
            if marker in path:
                feats.append(f"loc={name}")
        if re.search(r"\.(pdf|docx?|xlsx?|png|jpe?g)\.(exe|scr|bat|ps1)$", path):
            feats.append("loc=double_ext")
    subject = " ".join(p for p in (obs.process, obs.text, obs.path) if p)
    tokens = _tokens(subject)
    feats.extend(f"w:{tok}" for tok in tokens)
    feats.extend(f"w:{a} {b}" for a, b in zip(tokens, tokens[1:]))
    # Path/flag components generalize across slot values (e.g. .ssh, cron.d).
    for tok in tokens:
        for part in re.split(r"[/._\-=]+", tok):
            if len(part) >= 2:
                feats.append(f"p:{part}")
    lowered = subject.lower()
    for marker, name in (("http://", "url_http"), ("https://", "url_https"),
                         ("|", "pipe"), (">", "redirect"), ("&&", "and_chain"),
                         ("sudo", "sudo"), ("base64", "base64"), ("eval", "eval"),
                         ("exec", "exec"), ("<redacted>", "redacted"),
                         ("<attacker", "attacker_marker"), ("<env", "env_marker"),
                         ("/dev/tcp", "dev_tcp"), ("authorized_keys", "authorized_keys"),
                         ("crontab", "crontab"), ("systemctl", "systemctl"),
                         ("chmod", "chmod"), ("curl", "curl"), ("wget", "wget"),
                         ("nc ", "netcat"), ("ssh", "ssh"), (".env", "dotenv"),
                         ("token", "token_word"), ("shadow", "shadow_word"),
                         ("credentials", "credentials_word")):
        if marker in lowered:
            feats.append(f"s:{name}")
    for tok in tokens:
        if len(tok) < 3 or tok.startswith("<"):
            continue
        padded = f" {tok[:40]} "
        for n in (3, 4, 5):
            feats.extend(f"c:{padded[i:i + n]}" for i in range(len(padded) - n + 1))
    return feats


def default_model_path() -> Path:
    env = os.environ.get("SHIELD_CPU_MODEL")
    if env:
        return Path(env)
    candidates = [
        Path.cwd() / "artifacts" / "hybrid-classifier" / DEFAULT_MODEL_NAME,
        Path(__file__).resolve().parents[2] / "artifacts" / "hybrid-classifier" / DEFAULT_MODEL_NAME,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[-1]


class CpuLyiaClassifier:
    """Trained CPU classifier implementing the ClassifierBackend protocol."""

    def __init__(self, model_path: str | Path | None = None):
        self.model_path = Path(model_path) if model_path else default_model_path()
        self.model_id = "shield.local.cpu-lyia.v1 (TF-IDF+logreg, CPU-trained)"
        self._model: dict[str, Any] | None = None
        self._load_error: str | None = None
        try:
            model = json.loads(self.model_path.read_text(encoding="utf-8"))
            if model.get("format") != MODEL_FORMAT:
                raise ValueError(f"unexpected model format {model.get('format')!r}")
            labels = model["labels"]
            if set(labels) != {label.value for label in HybridLabel}:
                raise ValueError("model label set does not match HybridLabel")
            self._model = model
        except Exception as exc:  # fail closed at classify() time
            self._load_error = f"{type(exc).__name__}: {exc}"

    @property
    def available(self) -> bool:
        return self._model is not None

    def classify(self, observation: Observation) -> Classification:
        start = time.perf_counter()
        if self._model is None:
            return Classification(
                label=HybridLabel.UNKNOWN, confidence=0.0,
                rationale=f"CPU model artifact unavailable ({self._load_error}); escalating",
                signals=("backend_failure",), model_id=self.model_id,
                latency_ms=(time.perf_counter() - start) * 1000)
        model = self._model
        vocab: dict[str, int] = model["vocab"]
        idf: list[float] = model["idf"]
        counts = Counter(f for f in observation_features(observation) if f in vocab)
        # Sublinear TF-IDF, L2-normalized (mirrors the training vectorizer).
        vector: dict[int, float] = {}
        norm_sq = 0.0
        for feat, count in counts.items():
            idx = vocab[feat]
            value = (1.0 + math.log(count)) * idf[idx]
            vector[idx] = value
            norm_sq += value * value
        norm = math.sqrt(norm_sq) or 1.0
        vector = {idx: value / norm for idx, value in vector.items()}

        labels: list[str] = model["labels"]
        scores: list[float] = []
        contributions: list[list[tuple[float, str]]] = []
        inv_vocab = model.get("_inv_vocab")
        for li, label in enumerate(labels):
            weights: dict[str, float] = model["coef"][label]
            score = float(model["intercept"][label])
            contrib: list[tuple[float, str]] = []
            for idx, value in vector.items():
                weight = weights.get(str(idx))
                if weight:
                    delta = weight * value
                    score += delta
                    contrib.append((delta, idx))
            scores.append(score)
            contributions.append(contrib)

        temperature = float(model.get("temperature", 1.0)) or 1.0
        scaled = [s / temperature for s in scores]
        peak = max(scaled)
        exps = [math.exp(s - peak) for s in scaled]
        total = sum(exps)
        probs = [e / total for e in exps]
        best = max(range(len(labels)), key=lambda i: probs[i])
        label = HybridLabel(labels[best])

        if inv_vocab is None:
            inv_vocab = {idx: feat for feat, idx in vocab.items()}
            model["_inv_vocab"] = inv_vocab
        top = sorted(contributions[best], reverse=True)[:4]
        signals = tuple(inv_vocab[idx] for _delta, idx in top if _delta > 0)
        rationale = (f"cpu-lyia TF-IDF+logreg; top features: {', '.join(signals)}"
                     if signals else "cpu-lyia TF-IDF+logreg; no strong features")
        return Classification(
            label=label, confidence=round(min(probs[best], 0.999), 4), rationale=rationale,
            signals=signals, model_id=self.model_id,
            latency_ms=(time.perf_counter() - start) * 1000)


def select_classifier(backend: str = "cpu",
                      model_path: str | Path | None = None):
    """Selectable shield.local backend: 'cpu' | 'heuristic' | 'http:<url>'.

    Learned backends ('cpu', 'http:...') are wrapped in the deterministic
    signature pre-filter: the CPU model alone misses plain credential-access
    shapes that the rules catch, so a signature hit overrides its verdict.
    """
    from .local_agent import HeuristicSlmClassifier, HttpSlmClassifier, PrefilteredClassifier
    if backend == "cpu":
        return PrefilteredClassifier(CpuLyiaClassifier(model_path))
    if backend == "heuristic":
        return HeuristicSlmClassifier()
    if backend.startswith("http:"):
        return PrefilteredClassifier(HttpSlmClassifier(backend[len("http:"):]))
    raise ValueError(f"unknown classifier backend {backend!r} "
                     "(expected 'cpu', 'heuristic', or 'http:<url>')")
