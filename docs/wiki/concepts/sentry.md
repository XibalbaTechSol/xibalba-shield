---
title: Sentry (Agent Defense Library)
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [enforcement, compliance]
confidence: high
source_files:
  - shield/sentry/taint.py
  - shield/sentry/canary.py
  - shield/sentry/scrubber.py
  - shield/sentry/justification.py
  - shield/sentry/ocsf.py
  - shield/sentry/enclave.py
  - shield/sentry/client.py
---

## Table of contents

- [Overview](#overview)

## Overview

# Sentry (Agent Defense Library)

`shield/sentry/` is a self-contained agent-defense library/SDK, wired into the backend,
guardrail hooks (`guard_sentry_tool_call`), and MCP proxy scrubbing. It had no wiki
coverage before 2026-12-13.

- **Taint** (`taint.py`): three-level lattice
  `TRUSTED_AXIOM < AGENT_INFERENCE < UNTRUSTED_INGEST` with join/meet.
- **Canary** (`canary.py`): zero-width Unicode canary encode/inject/detect for
  exfiltration tracing.
- **Scrubber** (`scrubber.py`): regex secret/PII redaction with Luhn check and
  deterministic `[REDACTED:KIND:hash8]` masks. Coverage is finite regex — "zero-leak"
  in docstrings is a claim, not a proof.
- **Proof-of-Justification** (`justification.py`): tool risk levels, taint clearance,
  single-use 60s execution tickets, HMAC human-approval mint/verify, memory quarantine.
- **OCSF** (`ocsf.py`): OCSF Class 6003 event builder + JSONL/SIEM formatting.
  Serialization only; no vendor SIEM transport (see
  [Compliance Evidence Trail](../queries/compliance-evidence-trail.md)).
- **Enclave** (`enclave.py`): AES-256-GCM + HKDF-SHA256 tenant envelopes.
- **Store/client** (`store.py`, `client.py`): SQLite persistence (canary secret keys
  stored in the DB) and `ShieldSentryClient` middleware: ingress intercept, response
  audit, guarded execution, HITL.

Backend Sentry routes exist under `/api/sentry/*`; check their authorization before
exposing a deployment — route auth is per-route opt-in
([Backend Control Plane](backend-control-plane.md)).

Related: [Guardrail Hooks](guardrail-hooks.md), [EDR Response Governance](edr-response-governance.md).
