"""Secure device-pairing protocol primitives for the Shield backend.

This module is the server-side half of the pairing flow whose client half
lives in :mod:`shield.device_pairing`.  It exists so ``store.py``/``api.py``
can delegate the security-critical decisions here instead of re-deriving
them inline.  The protocol it implements:

1. **Initiation** — the device generates a high-entropy *redemption secret*
   that never leaves the device, and sends only ``SHA-256(secret)`` (hex) as
   ``redemption_secret_hash`` with the pairing request.  The server stores
   that hash; the secret itself is never transmitted or stored.  The
   client-requested TTL is capped server-side (:func:`capped_ttl_seconds`)
   and any ``callback_url`` must be a bare loopback URL
   (:func:`validate_callback_url`).
2. **Approval** — an authenticated operator approves the short user code.
   Approval only marks the request approved; it mints and returns *no*
   device token, and nothing token-shaped is written to the pairing row.
3. **Status polling** — polling by user code *or* device code returns
   status only (:func:`public_pairing_status`): no device token, no tenant,
   no callback URL, ever, no matter how often it is called.  The short user
   code is a lookup key for a human, not a credential.
4. **Redemption** — the device proves possession of the redemption secret
   (``POST /api/shield/device/pair/redeem`` with ``device_code`` +
   ``redemption_secret``).  :func:`claim_redemption` verifies the secret
   against the stored hash and atomically claims the single redemption;
   only then does the caller enroll the device / mint the device token and
   return it, exactly once.  The token is therefore never stored in the
   pairing table at all (the ``devices`` table already stores only its
   hash), and a second redemption — by anyone — fails.
5. **Loopback callback** — the browser may fetch the device's loopback
   callback purely as a wake-up signal.  It carries no token and no tenant
   (at most ``?status=approved``); the device then redeems over its own
   authenticated-by-secret channel.  Callback URLs pointing anywhere but
   loopback are rejected at initiation, so approval can never be turned
   into a request to an attacker-chosen URL.

Legacy rows: :func:`ensure_pairing_security_schema` adds the
``redemption_secret_hash`` column and scrubs any plaintext
``issued_device_token`` left by the old flow (tokens already delivered stay
valid via the ``devices`` hash; approved-but-unredeemed legacy pairings
must simply be re-run, which fails closed).
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import urllib.parse
from datetime import datetime, timezone
from typing import Any, Mapping

#: Hard server-side ceiling on pairing-request lifetime, whatever the
#: client asks for.  Matches the client's current 900s request.
MAX_PAIRING_TTL_SECONDS = 900
MIN_PAIRING_TTL_SECONDS = 60
DEFAULT_PAIRING_TTL_SECONDS = 900

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}


class PairingRedemptionError(ValueError):
    """Redemption was refused (unknown, unapproved, expired, replayed, or bad secret)."""


def capped_ttl_seconds(requested: Any) -> int:
    """Clamp a client-requested pairing TTL to the server-side policy range."""
    try:
        ttl = int(requested)
    except (TypeError, ValueError):
        return DEFAULT_PAIRING_TTL_SECONDS
    if ttl <= 0:
        return DEFAULT_PAIRING_TTL_SECONDS
    return max(MIN_PAIRING_TTL_SECONDS, min(ttl, MAX_PAIRING_TTL_SECONDS))


def hash_redemption_secret(secret: str) -> str:
    """SHA-256 hex of a redemption secret — the only form ever stored/sent at initiation."""
    return hashlib.sha256(str(secret).encode("utf-8")).hexdigest()


def verify_redemption_secret(secret: str, stored_hash: str | None) -> bool:
    if not secret or not stored_hash:
        return False
    return secrets.compare_digest(hash_redemption_secret(secret), str(stored_hash))


def validate_callback_url(callback_url: Any) -> str | None:
    """Return a normalized loopback callback URL, or ``None`` if absent.

    Raises :class:`ValueError` for anything that is not a bare
    ``http://<loopback>[:port]/callback`` URL: no other hosts (the browser
    must never be sent to an attacker-chosen URL at approval time), no
    userinfo, no query string or fragment (nothing may ride along in the
    URL), no other scheme or path.
    """
    if callback_url is None or str(callback_url).strip() == "":
        return None
    url = str(callback_url).strip()
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "http":
        raise ValueError("callback_url must be an http loopback URL")
    if parsed.hostname not in _LOOPBACK_HOSTS:
        raise ValueError("callback_url host must be loopback (127.0.0.1, localhost, or ::1)")
    if parsed.username or parsed.password:
        raise ValueError("callback_url must not contain userinfo")
    if parsed.query or parsed.fragment:
        raise ValueError("callback_url must not contain a query string or fragment")
    if parsed.path != "/callback":
        raise ValueError("callback_url path must be /callback")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("callback_url port is invalid") from exc
    host = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return f"http://{host}:{port}/callback" if port else f"http://{host}/callback"


def public_pairing_status(row: Mapping[str, Any] | None, *, now: datetime | None = None) -> dict[str, Any]:
    """Status-only view of a pairing row, safe to return to any poller.

    Deliberately excludes the device token (which is never stored on the
    row), tenant/account ids, the callback URL, and the redemption-secret
    hash.  Polling with the short user code therefore leaks nothing beyond
    whether approval has happened yet.
    """
    if row is None:
        return {"status": "not_found", "error": "Pairing request not found"}
    status = str(row.get("status") or "pending")
    expires_in = row.get("expires_in")
    if expires_in is None and row.get("expires_at"):
        current = now or datetime.now(timezone.utc)
        try:
            expires_dt = datetime.fromisoformat(str(row["expires_at"]).replace("Z", "+00:00"))
            expires_in = max(0, int((expires_dt - current).total_seconds()))
        except ValueError:
            expires_in = 0
    if status == "pending" and expires_in is not None and int(expires_in) <= 0:
        status = "expired"
    result: dict[str, Any] = {"status": status, "interval": 2}
    if expires_in is not None:
        result["expires_in"] = int(expires_in)
    if status == "expired":
        result["error"] = "Pairing request has expired"
    return result


def ensure_pairing_security_schema(conn: sqlite3.Connection) -> None:
    """Add the redemption-secret hash column and scrub legacy plaintext tokens.

    Idempotent; safe to call on every store startup.  Scrubbing
    ``issued_device_token`` is one-way: the old flow stored the live device
    token in plaintext on the pairing row and returned it to any poller.
    """
    columns = {
        str(row[1]) for row in conn.execute("PRAGMA table_info(device_pairing_requests)")
    }
    if not columns:
        return  # table not created yet; caller creates it, then re-runs this
    with conn:
        if "redemption_secret_hash" not in columns:
            conn.execute(
                "ALTER TABLE device_pairing_requests ADD COLUMN redemption_secret_hash TEXT"
            )
        if "issued_device_token" in columns:
            conn.execute(
                "UPDATE device_pairing_requests SET issued_device_token=NULL "
                "WHERE issued_device_token IS NOT NULL"
            )


def claim_redemption(
    conn: sqlite3.Connection,
    *,
    device_code: str,
    redemption_secret: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Verify proof of possession and atomically claim the single redemption.

    Lookup is by the long ``device_code`` only — never the short user code.
    On success the row is marked ``redeemed`` (``redeemed_at`` set) in the
    same statement that checks approval, expiry, non-redemption, and the
    secret hash, so concurrent or repeated redemptions cannot both win.
    Returns the pairing row (device/tenant/agent fields for enrollment).
    The caller then mints the device token and returns it once; if minting
    fails, call :func:`release_redemption` so the device can retry.

    Raises :class:`PairingRedemptionError` with a deliberately generic
    message for every refusal reason.
    """
    current = now or datetime.now(timezone.utc)
    row = conn.execute(
        "SELECT * FROM device_pairing_requests WHERE id=?", (str(device_code).strip(),)
    ).fetchone()
    if row is None:
        raise PairingRedemptionError("pairing redemption refused")
    data = dict(row) if not isinstance(row, dict) else dict(row)
    if data.get("status") != "approved" or data.get("redeemed_at"):
        raise PairingRedemptionError("pairing redemption refused")
    try:
        expires_dt = datetime.fromisoformat(str(data["expires_at"]).replace("Z", "+00:00"))
    except (KeyError, ValueError) as exc:
        raise PairingRedemptionError("pairing redemption refused") from exc
    if current > expires_dt:
        raise PairingRedemptionError("pairing redemption refused")
    if not verify_redemption_secret(redemption_secret, data.get("redemption_secret_hash")):
        raise PairingRedemptionError("pairing redemption refused")

    now_iso = current.strftime("%Y-%m-%dT%H:%M:%SZ")
    with conn:
        claimed = conn.execute(
            """
            UPDATE device_pairing_requests
            SET status='redeemed', redeemed_at=?
            WHERE id=? AND status='approved' AND redeemed_at IS NULL
              AND redemption_secret_hash=?
            """,
            (now_iso, data["id"], data["redemption_secret_hash"]),
        ).rowcount
    if claimed != 1:
        raise PairingRedemptionError("pairing redemption refused")
    data["status"] = "redeemed"
    data["redeemed_at"] = now_iso
    # Never hand token-shaped or secret-shaped fields back to callers.
    data.pop("issued_device_token", None)
    data.pop("redemption_secret_hash", None)
    return data


def release_redemption(conn: sqlite3.Connection, *, device_code: str) -> None:
    """Undo a claim after a downstream enrollment failure so the device can retry."""
    with conn:
        conn.execute(
            "UPDATE device_pairing_requests SET status='approved', redeemed_at=NULL "
            "WHERE id=? AND status='redeemed'",
            (str(device_code).strip(),),
        )
