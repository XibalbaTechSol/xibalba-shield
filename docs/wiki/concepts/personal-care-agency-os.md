---
title: Personal Care Agency OS (Shield Vertical)
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [compliance, enforcement]
confidence: high
source_files:
  - shield/nurse_rachel/policy_pack.py
  - shield/nurse_rachel/governor.py
  - shield/nurse_rachel/executor.py
  - shield/nurse_rachel/vault.py
  - packs/nurse-rachel-wi-medicaid/pack.yaml
---

# Personal Care Agency OS (Shield Vertical)

The flagship regulated-industry pilot: a governed-agent vertical plus signed policy
pack for Wisconsin Medicaid personal care. Public name: **Personal Care Agency OS**.
The pack identifier remains literally `nurse-rachel-wi-medicaid`, and internal module
names still say `nurse_rachel`; the product itself is a private pilot with no public
repository.

## Table of contents

- [What exists in this repo](#what-exists-in-this-repo)
- [Honest limitations](#honest-limitations)

## What exists in this repo

- **Pack** (`packs/nurse-rachel-wi-medicaid/`): `integrity.pack/1` v1.0.0, signed,
  all event classes `no_match: deny`. `policy.rego` encodes EVV six elements + 250m
  geofence, 60-day RN supervisory visits, inpatient hold, prior-authorization weekly
  cap, CMS-485/face-to-face, scope-of-practice keywords, and BAA endpoint checks.
  `controls.yaml` maps eight controls to Cures Act / WI DHS / HIPAA citations.
- **Evaluator** (`shield/nurse_rachel/policy_pack.py`): hash-verified pack loader and a
  deterministic Python evaluator mirroring the Rego, plus local AIS/reward computation
  (`R_total = R_task + λ·AIS`). Note this computes AIS locally, unlike the
  [Integrity Exporter](integrity-exporter.md).
- **Governor/executor/agent**: AIS action-space zones (GREEN ≥0.90 / YELLOW ≥0.75 /
  RED), a synchronous PreToolUse gate (scope-of-practice deny, pack deny, BAA check),
  and an on-device session/triage coordinator with pydantic clinical action schemas.

## Honest limitations

- This is a governed-agent vertical and policy pack, **not** a care-agency operations
  platform: no EVV capture, scheduling, billing, or claims submission in this repo.
- The pack is not a CLI profile and its Rego input shape does not match Shield's
  router/gate `{event, ctx}` input as-is; it is evaluated by the vertical's own code.
- `vault.py` payloads are encrypted at rest (authenticated encryption; landed
  2026-12-13, with plaintext migration). That supports an encryption-at-rest
  control; it does not by itself make a deployment HIPAA-compliant, and Shield is
  not a HIPAA product by itself. Do not put real PHI in a pilot deployment without
  the operational and contractual controls a regulated deployment requires.

Related: [Policy Engine](policy-engine.md), [Ecosystem Role](../architecture/ecosystem-role.md).
