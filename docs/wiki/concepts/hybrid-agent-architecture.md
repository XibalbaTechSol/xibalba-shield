---
title: Hybrid Agent Architecture (shield.local / shield.cloud)
acronyms: [SLM, A2A, HITL]
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [enforcement, slm, a2a, architecture]
confidence: high
source_files:
  - shield/hybrid/local_agent.py
  - shield/hybrid/cloud_agent.py
  - shield/hybrid/human_loop.py
  - shield/hybrid/dataset.py
  - shield/hybrid/generators.py
  - shield/hybrid/cpu_classifier.py
  - shield/hybrid/train_cpu.py
  - shield/hybrid/train_lora.py
  - shield/hybrid/serve_slm.py
  - shield/hybrid/training.py
  - shield/hybrid/redaction.py
  - tests/hybrid/test_hybrid.py
---

# Hybrid Agent Architecture (shield.local / shield.cloud)

Two custom agent harnesses with the Integrity Protocol built in from the
start: **shield.local**, a proactive on-device classifier, and
**shield.cloud**, a cloud verification harness. They communicate over
signed HTTPS A2A (`integrity.a2a/v1` envelopes, `did:integrity` identity
for both agents, nonce replay protection, hash-chained signed receipts).

## Table of contents

- [Authority model](#authority-model)
- [shield.local](#shield-local)
- [shield.cloud](#shield-cloud)
- [Human loop](#human-loop)
- [Dataset, fine-tuning, evaluation](#dataset-fine-tuning-evaluation)
- [Run it](#run-it)
- [Real vs pluggable vs planned](#real-vs-pluggable-vs-planned)

## Authority model

The signed policy-pack gate is the only enforcement authority. The local
classifier and the cloud harness are **advisory**: they recommend
allow / deny / escalate-to-human, they can never override a pack deny,
and consequential actions require a signed human decision (timeout fails
safe to deny). AIS feedback is emitted as a signal; the Oracle remains
the AIS authority.

## shield.local

Pipeline: deterministic pre-filter signatures (reverse shells,
pipe-to-shell, credential access, destructive mutation, ransomware
encryption, sensitive writes/network) → SLM classifier → escalation
policy → redaction → signed escalation envelope.

- Labels: `BENIGN`, `MALICIOUS_COMMAND`, `MALICIOUS_AGENT_ACTION`,
  `COMPROMISED_FILE`, plus the Jev taxonomy labels (`SENSITIVE_WRITE`,
  `SENSITIVE_NETWORK`, `IDENTITY_EXFILTRATION`, `DANGEROUS_MUTATION`),
  each mapped to Shield's `allow`/`contain`/`escalate` action surface.
- Escalation: confident benign is allowed locally (no cloud call);
  confident malicious blocks and queues a human; everything else
  escalates to shield.cloud for verification.
- **Redaction before signing:** secrets, tokens, private keys, emails,
  SSNs, phone/card numbers, home-directory usernames, and URL credentials
  are stripped from evidence, with a counts-only redaction report.
- Classifier backend is pluggable. The default
  `HeuristicSlmClassifier` is a deterministic stand-in, explicitly
  labeled "not a trained SLM" in its model id.
  `HttpSlmClassifier` adapts a real fine-tuned SLM endpoint
  (Lila/Jev-style) and fails closed to escalate on any error.

## shield.cloud

Stdlib HTTPS A2A server (TLS via `ssl.SSLContext` config;
`POST /api/a2a/messages`, `GET /.well-known/agent.json`, `GET /healthz`).
It verifies envelope signature, recipient, trusted sender key, and nonce
replay before reasoning, then returns a signed adjudication envelope
(`release`/`confirm`/`uncertain`) carrying the recommendation
(allow / deny / escalate-to-human, confidence, rationale) and writes a
hash-chained signed receipt.

The default `DeterministicVerifier` cross-checks the local label against
the redacted evidence — it is not a frontier model and says so in its
model id. `HttpCloudModel` adapts a real cloud reasoning model behind
the identical envelope/receipt contract. Model failure fails safe to
escalate-to-human.

## Human loop

`HumanLoop` queues recommendations for consequential actions. Decisions
are signed `shield.hitl.decision.v1` envelopes with hash-chained
receipts; unresolved items time out to deny.

## Dataset, fine-tuning, evaluation

`shield/hybrid/dataset.py` + `generators.py` build **2,358 deduplicated
labeled examples** across all nine labels (BENIGN 555,
MALICIOUS_COMMAND 368, COMPROMISED_FILE 337, IDENTITY_EXFILTRATION 241,
SENSITIVE_NETWORK 215, DANGEROUS_MUTATION 182, UNKNOWN 179,
MALICIOUS_AGENT_ACTION 148, SENSITIVE_WRITE 133) from Jev taxonomy
fixtures and template-family generators with slot/surface variation,
benign hard negatives, inert TEST-NET/example indicators, and redacted
secret placeholders matching production input format. No real malware
payloads. Splits are stratified 70/15/15 (train 1,653 / val 353 /
test 352) and group-aware by normalized template signature: exact and
signature leakage across splits are both zero (checked in code).

`shield/hybrid/training.py` exports chat-format JSONL
(`artifacts/hybrid-classifier/{train,val,test}.jsonl`), evaluates the
heuristic baseline on the held-out test split, and scores acceptance
gates. **Baseline (heuristic, test split): accuracy 0.463, macro-F1
0.500, ECE 0.203, latency p95 0.035 ms** — deliberately weak on
agent-action/network/benign-wrapped shapes; that gap is what
fine-tuning must close. It fails the replacement gates, as it should.

**CPU Lyia classifier (trained, no GPU):** `shield/hybrid/train_cpu.py`
trains a TF-IDF (word uni/bi-grams + char_wb 3-5 grams + structural
tokens, slot-blanked normalization) + multinomial logistic-regression
classifier with scikit-learn on CPU (~32 s for 10 configs). Selection on
the validation split only (best: word+char LR C=20 class-balanced, val
macro-F1 0.968; word-only 0.928, ComplementNB 0.894, calibrated
LinearSVC 0.939); temperature 0.6 fitted on val for calibration.
Weights export to `artifacts/hybrid-classifier/cpu-model.json`
(1.2 MB, 6,675 features; joblib copy alongside) and
`shield/hybrid/cpu_classifier.py` runs inference in pure stdlib
(export parity with sklearn: 100% label agreement on test), failing
closed to UNKNOWN if the artifact is missing/corrupt. Selectable via
`select_classifier("cpu")` / demo `--classifier cpu`.

Measured once on the held-out test split (n=352): **accuracy 0.901,
macro-F1 0.891, ECE 0.059, latency p50 0.44 ms / p95 0.92 ms,
predicted UNKNOWN 7.7%** — vs heuristic macro-F1 0.500. Per-label F1:
COMPROMISED_FILE 1.000, UNKNOWN 1.000, MALICIOUS_AGENT_ACTION 0.955,
MALICIOUS_COMMAND 0.931, BENIGN 0.886 (precision 0.804),
DANGEROUS_MUTATION 0.877, SENSITIVE_NETWORK 0.836, SENSITIVE_WRITE
0.833, IDENTITY_EXFILTRATION 0.702 (recall 0.556). On a harder
out-of-template set (n=270; novel tools/templates + obfuscation, never
trained on): **accuracy 0.670, macro-F1 0.683, ECE 0.170, p95 0.81 ms**
(heuristic: 0.234) — the honest generalization gap; template-family
scores overstate field performance. **Acceptance gates still fail** on
both sets (macro-F1/accuracy/BENIGN precision/ECE and identity +
dangerous recall on test), so this model is a strong advisory backend
for shadow evaluation, not yet a heuristic replacement by gate policy.
Full report: `artifacts/hybrid-classifier/cpu-eval-report.json`.

`shield/hybrid/train_lora.py` is the LoRA/QLoRA trainer (default base
`Qwen/Qwen2.5-0.5B-Instruct`, configurable; r=16, alpha=32, lr 1e-4,
3 epochs, seq 512, checkpoint/eval steps). `--dry-run` validates data
and config with stdlib only. Real training needs a CUDA GPU
(>=8GB VRAM QLoRA, >=16GB bf16) plus torch/transformers/peft/trl —
**not available in the current dev environment, so no SLM has been
fine-tuned yet**; the pipeline is ready to run and refuses to fake it.
(The CPU Lyia classifier above is trained and is the current best
local model; the SLM path remains for a later GPU run.)
`shield/hybrid/serve_slm.py` serves the adapter behind the
`HttpSlmClassifier` contract (fail-closed to UNKNOWN/escalate), with
GGUF/llama.cpp export as the on-device alternative.

**Acceptance gates** for replacing the heuristic (all must pass on the
held-out test split *and* shadow-mode production data): macro-F1
>=0.90, accuracy >=0.92, contain-label recall >=0.95-0.98, BENIGN
precision >=0.95, ECE <=0.05, latency p95 <=250 ms, UNKNOWN rate
<=10%. See `ACCEPTANCE_GATES` in `training.py`.

## Run it

```bash
.venv/bin/python -m shield.hybrid.demo          # benign / malicious / compromised-file / uncertain, e2e
.venv/bin/python -m pytest tests/hybrid/ -q     # unit + localhost HTTP e2e
.venv/bin/python -m shield.hybrid.demo --classifier cpu   # e2e with CPU-trained Lyia model
.venv/bin/python -m shield.hybrid.training      # dataset export + baseline eval (dry-run)
# retrain CPU model (needs scikit-learn in a training venv):
# python -m shield.hybrid.train_cpu             # -> artifacts/hybrid-classifier/cpu-model.json
.venv/bin/python -m shield.hybrid.train_lora --dry-run   # validate LoRA data/config
# GPU host: pip install torch transformers peft trl datasets accelerate bitsandbytes
# .venv/bin/python -m shield.hybrid.train_lora --train artifacts/hybrid-classifier/train.jsonl --val artifacts/hybrid-classifier/val.jsonl
# .venv/bin/python -m shield.hybrid.serve_slm --adapter artifacts/hybrid-classifier/lora
```

## Real vs pluggable vs planned

- **Real today:** CPU-trained Lyia classifier (TF-IDF+logreg, stdlib
  inference, fail-closed), pre-filter signatures, redaction, signed A2A
  escalation/adjudication/HITL envelopes with replay protection,
  hash-chained receipts, human queue with fail-safe timeout, dataset
  builder/evaluator, localhost HTTP transport (TLS-ready).
- **Pluggable:** local SLM backend and cloud reasoning model via HTTP
  adapters with fail-closed semantics.
- **Planned:** fine-tuned local SLM (2,358-example dataset, LoRA trainer
  and server ready; SLM not trained — needs a GPU run; CPU Lyia model
  above is trained but has not passed acceptance gates), frontier cloud verifier, production TLS deployment and key
  provisioning for both agent DIDs, wiring into the sensor/gate runtime
  paths.
