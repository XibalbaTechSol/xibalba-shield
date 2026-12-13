---
title: Policy Studio (Backend Rego Editor)
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [enforcement]
confidence: high
source_files:
  - shield/backend/api.py
  - shield/policies/rego/smb.rego
  - shield/policies/packs/smb/policy.rego
  - shield/pack_loading.py
---

# Policy Studio (Backend Rego Editor)

> **Architecture correction (2026-12-13):** Policy Studio does not edit the signed
> packs devices enforce. Conflating the two was this page's central error.

## Table of contents

- [Two different policy surfaces](#two-different-policy-surfaces)
- [Save-path behavior, as coded](#save-path-behavior-as-coded)
- [Built-in profiles (actual rules)](#built-in-profiles-actual-rules)

## Two different policy surfaces

| Surface | Files | Who evaluates it |
|---|---|---|
| Signed packs (enforced) | `shield/policies/packs/<profile>/{pack.yaml,policy.rego}` | Device `PolicyEngine` installs the verified pack into OPA at startup; see [Policy Engine](policy-engine.md) |
| Studio Rego (backend) | `shield/policies/rego/<profile>.rego` | Backend Policy Studio save/deploy path only |

The studio files are currently byte-identical duplicates of the pack policies, but
editing them does not change any pack hash, sign anything, or distribute policy to
devices. A studio deploy PUTs Rego to the backend-configured OPA (default
127.0.0.1:8181); it only affects devices if a device happens to query that same OPA,
which would bypass pack signing.

## Save-path behavior, as coded

- Validation is minimal: content must contain `package ` before it is written to disk;
  OPA can still reject it on PUT, after the write.
- Writes are plain file writes, not atomic replace.
- The save returns a hash but does not itself maintain a version ledger; policy-history
  rollback concerns retained tenant policy bundles, not studio Rego saves.
- A separate OPA evaluate endpoint in the backend is a substring-matching stub that
  does not contact OPA; do not use its output as policy evidence.

## Built-in profiles (actual rules)

- **smb**: contain shadow-AI process paths, deny unregistered agents, escalate
  sensitive file writes; no-match `log_only`.
- **professional-services**: deny unregistered agents and unapproved/plain-HTTP model
  endpoints, escalate client-data context; no-match `log_only`.
- **regulated**: deny unregistered agents, PHI-context sources, high/critical output
  risk; escalate sensitive-path writes; `agent_event` no-match is `deny`.

Related: [Policy Engine](policy-engine.md), [Backend Control Plane](backend-control-plane.md).
