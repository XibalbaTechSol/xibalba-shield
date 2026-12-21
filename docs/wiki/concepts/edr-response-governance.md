---
title: EDR Response Governance
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [containment, compliance]
confidence: high
source_files:
  - shield/edr/response_gateway.py
  - shield/edr/provider.py
  - shield/edr/connectors/crowdstrike.py
  - shield/edr/simulated.py
  - shield/edr/fanout.py
  - shield/edr/outbox.py
  - shield/edr/evidence.py
---

## Table of contents

- [Overview](#overview)

## Overview

# EDR Response Governance

Shield sits above an EDR and governs response actions; it does not replace detection.

- **Response intents** (`shield/edr/response_gateway.py`): hash-bound intents
  (SHA-256 of the canonical intent) evaluated to allow / deny / escalate.
  Agent-initiated `contain_host` always escalates. Two-person actions need two
  approvals, others one; approval TTL defaults to 900s. Approvals are consumed
  atomically in the backend response ledger; approvers must be distinct from the actor
  for escalations.
- **Provider boundary** (`shield/edr/provider.py`): `execute()` is the only
  state-changing path; it re-derives the intent hash and requires a consumed
  authorization matching exactly.
- **Connectors**: exactly one vendor connector exists — CrowdStrike
  (`connectors/crowdstrike.py`, falconpy reads plus contain/lift writes; other actions
  raise `UnsupportedAction`). It is tested against recorded response shapes only and
  **has not been exercised against a live Falcon tenant**. There is **no Microsoft
  Defender connector** in code, despite older wiki/site copy.
- **Fan-out and delivery** (`shield/edr/fanout.py`, `outbox.py`, `evidence.py`):
  `ConnectorRegistry` + `fanout()` deliver to the configured connectors tenant-scoped,
  never raising into the caller and spooling failures to a bounded `EdrOutbox`
  (16 KiB payload cap); `evidence_from_verdict()` adapts a verdict into evidence shape
  for the [Integrity Exporter](integrity-exporter.md). Fan-out is delivery, not a new
  authority: the response gateway's hash-bound authorization still gates every write.
- **Simulated provider** (`simulated.py`) is enabled by default alongside CrowdStrike;
  its results are always labeled `simulated=True`, but an intent naming it will
  "execute" as a no-op. Check vendor fields in evidence before trusting an outcome.

Related: [Action Broker](action-broker.md) (local containment),
[Backend Control Plane](backend-control-plane.md), [Sentry](sentry.md).
