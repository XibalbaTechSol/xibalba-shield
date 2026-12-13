---
title: UI Authentication & Device Pairing
created: 2026-12-13
updated: 2026-12-13
type: concept
tags: [infrastructure, compliance]
confidence: high
source_files:
  - shield/backend/api.py
  - shield/backend/store.py
  - shield/backend/auth0_auth.py
  - shield/backend/supabase_auth.py
  - shield/backend/oidc.py
  - shield/device_pairing.py
  - shield/device_assertion.py
---

# UI Authentication & Device Pairing

> **Architecture correction (2026-12-13):** this page previously described a single
> Auth0 flow, a fixed callback, and "RFC 8628 zero-trust pairing." The code implements
> several converging auth paths and a custom pairing flow with known limitations, stated
> below. Do not treat this subsystem as production-hardened.

## Table of contents

- [Operator authentication (four paths, one session)](#operator-authentication-four-paths-one-session)
- [Device authentication](#device-authentication)
- [Pairing (custom flow, not RFC 8628)](#pairing-custom-flow-not-rfc-8628)
- [Authorization model](#authorization-model)

## Operator authentication (four paths, one session)

All paths converge on a 24h session token stored hashed in SQLite, delivered as an
HttpOnly, SameSite=Strict cookie (Secure unless explicitly disabled for local dev).
Bearer tokens are also accepted: a global admin token, or tenant-scoped admin tokens.

1. **Local password** — scrypt-hashed accounts in SQLite, minimum length and lockout
   after repeated failures. Signup creates a new tenant; joining an existing tenant by
   signup is refused. Password reset is SMTP-based and fails closed when unconfigured.
2. **Auth0** — implicit flow (`token id_token`) with Google/GitHub connections; the
   backend verifies RS256 tokens against Auth0 JWKS. The configured tenant is a
   development tenant; the default redirect is the serving origin.
3. **Supabase** — same session endpoint; tokens are tried against Auth0 first, then
   Supabase JWKS. Authorize falls back to Supabase in some configurations.
4. **Direct Google OIDC** — PKCE code flow, only when client credentials are configured;
   otherwise login routes fall back to Auth0/Supabase.

OAuth sign-in auto-provisions an account and tenant (tenant_admin) or links by provider
identity/email. There is a per-email+IP auth rate limit held in process memory.

## Device authentication

Preferred: short-lived Ed25519 signed assertions (audience-bound, nonce replay guard,
key bound to the enrolled `did:integrity` identity). A legacy long-lived device bearer
token is still accepted on device routes. Assertions only work for devices with a bound
agent identity.

## Pairing (custom flow, not RFC 8628)

The device generates/loads an Ed25519 key, detects a hardware ID, and posts a pairing
request; an operator approves it in the console; the device polls status or receives a
loopback callback (127.0.0.1:8436) and writes its device config (0600) including the
device token and pinned entitlement keys.

Pairing redemption was hardened 2026-12-13 (`shield/backend/pairing_security.py`):
the device holds a high-entropy redemption secret, the server stores only its hash,
status polling never returns the device credential, and redemption is a single
atomic claim — a second redemption by anyone fails. Still treat pairing codes as
secrets and pair only on trusted networks.

## Authorization model

Route authorization is default-deny (central gate in `shield/backend/api.py`,
landed 2026-12-13): unknown routes are operator-only. Operator routes require a
session/admin token, device routes a device credential, the Stripe webhook a valid
signature, and a small set of routes is public (health, install scripts, agent
card, auth entry points). There are no hard-coded default accounts and no one-click
operator login. See [Backend Control Plane](backend-control-plane.md).

Related: [Device App](device-app.md), [Billing, Metering & Entitlement](billing-and-metering.md).
