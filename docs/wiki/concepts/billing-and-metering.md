---
title: Billing, Metering & Entitlement
acronyms: [AIS]
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure, compliance]
confidence: high
source_files:
  - docs/archive/2026-12/superpowers/specs/2026-11-12-shield-plans-metering-design.md
  - shield/backend/plans.py
  - shield/backend/plans_store.py
  - shield/backend/shield_billing.py
  - shield/backend/entitlement_issuer.py
  - shield/entitlement.py
  - shield/entitlement_sync.py
  - ui/src/components/BillingView.jsx
---

# Billing, Metering & Entitlement

Shield's monetization model is a **flat fee per device, with an included number of gated
decisions per device, plus overage** (design decision D1, accepted 2026-11-13). The `ais`
zone's **enforce** mode is a paid feature; the free tier gets **shadow** mode, which shows
what would have been blocked without blocking (D3). Billing is never in the decision path:
a missing, expired, or unverifiable entitlement degrades enforce to shadow — it never blocks
everything and never turns the gate off.

## Table of contents

- [Status: built and sandbox-proven; live billing deferred](#status-built-and-sandbox-proven-live-billing-deferred)
- [Plans and pricing parameters](#plans-and-pricing-parameters)
- [How metering works](#how-metering-works)
- [Entitlement on the device](#entitlement-on-the-device)
- [Related pages](#related-pages)
- [Architecture correction (2026-12-13)](#architecture-correction-2026-12-13)

## Status: built and sandbox-proven; live billing deferred

The plan catalog (`shield/backend/plans.py`), tenant plan store, Stripe
checkout/portal/webhook (`shield/backend/shield_billing.py`), usage reporting, meter
submission, and signed entitlement issuing/verification are implemented. Stripe checkout and
metered overage were proven in the operator's Stripe **sandbox** on 2026-11-13/14, including
a test-clock run that billed overage on the subscription-cycle invoice. (Dated
record: **operator-verified, not code-verifiable** — it depended on the operator's
sandbox account.)

**Live billing is deferred.** Billing stays off (fail-closed) until real Stripe keys, prices,
and the meter are configured, and the prices/allowances below are decided. Shadow measurement
of real gated decisions per device per month began 2026-11-14 to ground those numbers
(dated record: operator-verified; the measurement data itself is not in this repo
and is not code-verifiable).

## Plans and pricing parameters

`free` exists by default; `pro` and `team` load only once their price, allowance, and
overage are configured (any invalid value means that plan is not loaded, with the reason
logged). The free defaults in code are suggestions the operator may override: 2 devices,
5,000 included decisions per device, no enforce.

Suggested paid parameters from the design's §9 — **suggestions, not decided pricing**:

| Parameter | Suggestion |
|---|---|
| Pro per-device price | $12/month suggested (no annual price exists in code; backend validates monthly interval only) |
| Team per-device price | $20/month |
| Trial on first paid checkout | 14 days (decided 2026-11-13), card collected up front, once per tenant |

Do not quote the suggested prices as final. They were set against EDR-seat and
agent-security price bands and are explicitly pending shadow-measurement data.

## How metering works

- Usage is counted from signed receipt checkpoints on the device and reported to the
  backend; the backend's `usage_reports` ledger is the record, and `meter_submissions` is
  the dedupe authority for Stripe meter events (Stripe dedupes identifiers for only about
  24 hours).
- Each paid subscription carries two prices: a licensed per-device price and a metered
  overage price (per 1,000 gated decisions beyond the included amount, computed by the
  backend because the included amount scales with device quantity).
- One meter event is sent per period from the `invoice.created` webhook, timestamped at the
  period midpoint so it lands inside the invoice's service period.
- Known limits under-bill only: immediate cancellations and mid-period plan changes bill no
  overage for the period. The portal must cancel at period end without plan switching, and
  the webhook endpoint must subscribe to `invoice.created`.
- Late reports are attributed to the period in which the backend received them, never
  back-dated.

## Entitlement on the device

The backend issues a signed entitlement document per device. `zone_enforce: true` requires a
configured paid plan that includes enforce, status `active`/`trialing`/`past_due`, a period
end whose grace window is still ahead, and a non-synthetic device. Everything else — free
included — receives a signed document with `zone_enforce: false`, so a cancelled tenant's
file is replaced rather than left enforcing. Receipts record the effective mode and reason
(`ais_zone_mode`, `ais_zone_entitlement`), so audits can distinguish "the customer chose
shadow" from "the gate downgraded to shadow". See
[Guardrail Hooks](guardrail-hooks.md) for the gate-side mechanics.

## Related pages

- [Guardrail Hooks](guardrail-hooks.md) — gate, zone providers, entitlement sync
- [Ecosystem Role](../architecture/ecosystem-role.md) — where Shield sits commercially
- [Xibalba Solutions Enterprise & Commercial Operations](xibalba-solutions-enterprise.md)

## Architecture correction (2026-12-13)

Trial length is env-configurable (0–30 days, default 14), not fixed. Free-tier
pressure (device cap, enrollment refusal after consecutive over-allowance months,
notice email) is off unless `SHIELD_FREE_TIER_PRESSURE=1`. The console's
`ui/src/billing.js` displays the suggested $12/$20 figures as fallback plan facts
when the backend omits them — display only; checkout stays disabled unconfigured.
Pricing remains suggested, not decided; live Stripe remains deferred.
