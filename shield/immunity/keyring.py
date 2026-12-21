"""Shield Mesh signing keyring: active / next / retired keys with validity windows.

The bundle verifier historically accepted a flat ``{key_id: base64_public_key}``
mapping. That mapping is still supported (see :func:`shield.immunity.bundle.verify_bundle`),
but it cannot express a rotation: a key that has been withdrawn looks exactly like a
key that is still current. :class:`MeshKeyring` adds the missing state:

- ``active`` -- authorized to sign and trusted to verify.
- ``next`` -- the staged successor; trusted to verify during the overlap, not yet
  the key an operator signs with.
- ``retired`` -- withdrawn (rotation complete, or a suspected compromise). Not
  trusted in the present, whatever its validity window says. This is the
  revocation path. A historical audit may still verify material dated inside the
  key's window, because that asks "was this valid when signed", not "do we admit
  it now".

Each entry may also carry ``not_before`` / ``not_after``. An entry is trusted at a
moment only when its state is ``active`` or ``next`` *and* the moment falls inside
that window. Overlap is therefore just two non-retired entries whose windows both
contain the moment -- no extra "overlap" field is needed.

Reference-time rule (chosen deliberately, mirrored in the docs):

- Dated material (an ``ImmunityBundle``) is checked against the keyring at the
  bundle's ``created_at`` for *historical* verification: a bundle signed while a
  key was valid stays verifiable after the window closes. ``created_at`` is inside
  the signed body, so an attacker cannot move it without breaking the signature.
- *Acceptance* (``BundleCache.install``, fetch, anything that admits a bundle
  into the herd) additionally requires the key to be trusted at verification
  time. A holder of a retired or expired key can otherwise mint a new bundle with
  a backdated ``created_at`` inside the old key's window.
- Undated material (a bare signature check with no bundle timestamp) is checked
  at verification time.

Expiry is evaluated at the relevant reference time. Present-tense trust rejects
``retired`` at every time; historical trust applies the validity window only.

Trust domains
-------------

The keyring also carries a **trust domain**, so a tenant mesh bundle can never be
verified with the global signer and vice versa:

- ``tenant`` -- the per-tenant mesh signer (``SHIELD_MESH_KEYRING``,
  ``mesh-root-*`` key ids). The default, and what every pre-existing keyring means.
- ``global`` -- the cross-tenant bundle signer (``SHIELD_MESH_GLOBAL_KEYRING``,
  ``mesh-global-*`` key ids). A separate file, a separate key, a separate root.

The key-id namespace is the explicit domain marker carried by a signed bundle:
the domain of a key id is ``global`` exactly when it starts with
``GLOBAL_KEY_ID_PREFIX`` (``mesh-global-``), else ``tenant``. The marker lives in
the signature block's ``key_id``, which verification binds to the signature --
it resolves that id to a public key and checks the signature against it -- so an
attacker cannot relabel a tenant-signed bundle as global without forging a
signature under the global key.

A keyring is domain-consistent: a ``global`` keyring contains only global key
ids and a ``tenant`` keyring contains only tenant key ids. Mixing them is a
configuration error, not a fallback. Global entries are also capped at
``GLOBAL_KEY_MAX_VALIDITY_DAYS`` so the global root is rotated yearly rather than
trusted indefinitely.

The vocabulary here is Shield-internal. It mints no new ``xb:`` ontology term;
the shared ontology projection in ``shield/immunity/ontology.py`` is unchanged.
"""

from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Mapping

KEYRING_SCHEMA = "shield.mesh_keyring/v1"
KEY_STATES: tuple[str, ...] = ("active", "next", "retired")

TRUST_DOMAIN_TENANT = "tenant"
TRUST_DOMAIN_GLOBAL = "global"
TRUST_DOMAINS: tuple[str, ...] = (TRUST_DOMAIN_TENANT, TRUST_DOMAIN_GLOBAL)

#: Key-id namespace that marks a key (and therefore a bundle) as global.
GLOBAL_KEY_ID_PREFIX = "mesh-global-"

TENANT_KEYRING_ENV = "SHIELD_MESH_KEYRING"
GLOBAL_KEYRING_ENV = "SHIELD_MESH_GLOBAL_KEYRING"

#: Maximum validity window for one global key. One year, plus a day for a leap
#: year; rotation overlap comes from a second entry, not a longer window.
GLOBAL_KEY_MAX_VALIDITY_DAYS = 366

_KEYRING_FIELDS = frozenset({"schema", "keys"})
_ENTRY_FIELDS = frozenset({"key_id", "public_key", "state", "not_before", "not_after"})


class KeyringError(ValueError):
    """A keyring is malformed, or a key is not trusted at the reference time."""


def key_id_domain(key_id: str) -> str:
    """The trust domain a key id belongs to, from its namespace."""
    return TRUST_DOMAIN_GLOBAL if str(key_id or "").startswith(GLOBAL_KEY_ID_PREFIX) else TRUST_DOMAIN_TENANT


def _check_domain(domain: str) -> str:
    value = str(domain or "")
    if value not in TRUST_DOMAINS:
        raise KeyringError(f"unknown trust domain {domain!r}; expected one of {list(TRUST_DOMAINS)}")
    return value


def _as_utc(moment: datetime) -> datetime:
    if not isinstance(moment, datetime):
        raise TypeError("reference time must be a datetime")
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def _parse_time(value: Any, where: str) -> datetime:
    text = str(value or "")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise KeyringError(f"{where}: {value!r} is not an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise KeyringError(f"{where}: timestamp must carry a timezone")
    return parsed.astimezone(timezone.utc)


def _iso(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _decode_public_key(value: Any, where: str) -> str:
    text = str(value or "")
    if not text:
        raise KeyringError(f"{where}: public_key is required")
    try:
        decoded = base64.b64decode(text, validate=True)
    except (TypeError, ValueError) as exc:
        raise KeyringError(f"{where}: public_key is not valid base64") from exc
    if not decoded:
        raise KeyringError(f"{where}: public_key decodes to zero bytes")
    return text


@dataclass(frozen=True)
class KeyringEntry:
    """One signing key and the window in which it may be trusted."""

    key_id: str
    public_key: str
    state: str = "active"
    not_before: datetime | None = None
    not_after: datetime | None = None

    def __post_init__(self) -> None:
        key_id = str(self.key_id or "")
        if not key_id:
            raise KeyringError("keyring entry: key_id is required")
        if any(char in key_id for char in "/\\") or any(ord(char) < 0x20 for char in key_id):
            raise KeyringError(f"keyring entry {key_id!r}: key_id must be an opaque token")
        if self.state not in KEY_STATES:
            raise KeyringError(
                f"keyring entry {key_id!r}: state {self.state!r} is not one of {list(KEY_STATES)}"
            )
        _decode_public_key(self.public_key, f"keyring entry {key_id!r}")
        start = None if self.not_before is None else _as_utc(self.not_before)
        end = None if self.not_after is None else _as_utc(self.not_after)
        if start is not None and end is not None and start >= end:
            raise KeyringError(f"keyring entry {key_id!r}: not_before must precede not_after")
        object.__setattr__(self, "key_id", key_id)
        object.__setattr__(self, "not_before", start)
        object.__setattr__(self, "not_after", end)

    def window_state(self, at: datetime) -> str | None:
        """``not_yet_valid`` / ``expired`` for the validity window, else None."""
        moment = _as_utc(at)
        if self.not_before is not None and moment < self.not_before:
            return "not_yet_valid"
        if self.not_after is not None and moment >= self.not_after:
            return "expired"
        return None

    def effective_state(self, at: datetime) -> str:
        """Present-tense state: ``retired`` wins, else the window, else declared."""
        window = self.window_state(at)
        if self.state == "retired":
            return "retired"
        return window or self.state

    def trusted_at(self, at: datetime, *, historical: bool = False) -> bool:
        """Whether this key may verify at ``at``.

        Present-tense (default): only non-retired keys inside their window.
        Historical: the window only -- a now-retired key still verifies material
        dated inside the window, because that is an audit of the past, not an
        admission decision.
        """
        if self.window_state(at) is not None:
            return False
        if historical:
            return True
        return self.state in ("active", "next")

    def describe(self, at: datetime) -> dict[str, Any]:
        state = self.effective_state(at)
        return {
            "key_id": self.key_id,
            "state": self.state,
            "effective_state": state,
            "trusted": state in ("active", "next"),
            "not_before": _iso(self.not_before),
            "not_after": _iso(self.not_after),
        }


@dataclass(frozen=True)
class MeshKeyring:
    """An ordered, immutable set of mesh signing keys.

    Accepted by the bundle verifier anywhere a flat ``{key_id: public_key}``
    mapping is accepted, so callers can pass either one.

    ``domain`` is where the keyring came from, not a field of the JSON document:
    the same ``shield.mesh_keyring/v1`` schema is used for both roots, and the
    loader (``load_keyring`` vs ``load_global_keyring``) decides the domain. Every
    entry must belong to that domain -- a keyring that mixes tenant and global key
    ids is rejected rather than silently trusting the other root.
    """

    entries: tuple[KeyringEntry, ...]
    source: str = "<memory>"
    domain: str = TRUST_DOMAIN_TENANT

    def __post_init__(self) -> None:
        object.__setattr__(self, "domain", _check_domain(self.domain))
        seen: set[str] = set()
        for entry in self.entries:
            if not isinstance(entry, KeyringEntry):
                raise KeyringError("keyring entries must be KeyringEntry values")
            if entry.key_id in seen:
                raise KeyringError(f"keyring: duplicate key_id {entry.key_id!r}")
            seen.add(entry.key_id)
            entry_domain = key_id_domain(entry.key_id)
            if entry_domain != self.domain:
                raise KeyringError(
                    f"keyring {self.source}: {entry_domain} key {entry.key_id!r} "
                    f"is not allowed in a {self.domain} keyring"
                )
            if self.domain == TRUST_DOMAIN_GLOBAL:
                if entry.not_before is None or entry.not_after is None:
                    raise KeyringError(
                        f"keyring {self.source}: global key {entry.key_id!r} must declare "
                        f"not_before and not_after (at most {GLOBAL_KEY_MAX_VALIDITY_DAYS} days)"
                    )
                if entry.not_after - entry.not_before > timedelta(days=GLOBAL_KEY_MAX_VALIDITY_DAYS):
                    raise KeyringError(
                        f"keyring {self.source}: global key {entry.key_id!r} validity window exceeds "
                        f"{GLOBAL_KEY_MAX_VALIDITY_DAYS} days; rotate with an overlapping entry instead"
                    )

    def entry(self, key_id: str) -> KeyringEntry | None:
        for entry in self.entries:
            if entry.key_id == key_id:
                return entry
        return None

    def resolve(self, key_id: str, *, at: datetime, historical: bool = False) -> KeyringEntry:
        """Return the entry for ``key_id`` if trusted at ``at``; else raise.

        ``historical=True`` audits a past moment: a currently retired key is
        accepted when ``at`` falls inside its validity window. The default is
        present-tense trust, which is what an acceptance path must use.
        """
        entry = self.entry(key_id)
        if entry is None:
            raise KeyringError(f"unknown mesh signing key {key_id!r}")
        if historical:
            window = entry.window_state(at)
            if window == "expired":
                raise KeyringError(f"mesh signing key {key_id!r} expired at {_iso(entry.not_after)}")
            if window == "not_yet_valid":
                raise KeyringError(
                    f"mesh signing key {key_id!r} is not valid before {_iso(entry.not_before)}"
                )
            return entry
        state = entry.effective_state(at)
        if state not in ("active", "next"):
            if state == "retired":
                raise KeyringError(f"mesh signing key {key_id!r} is retired")
            if state == "expired":
                raise KeyringError(f"mesh signing key {key_id!r} expired at {_iso(entry.not_after)}")
            raise KeyringError(
                f"mesh signing key {key_id!r} is not valid before {_iso(entry.not_before)}"
            )
        return entry

    def public_key_for(self, key_id: str, *, at: datetime, historical: bool = False) -> str:
        return self.resolve(key_id, at=at, historical=historical).public_key

    def trusted_key_ids(self, *, at: datetime, historical: bool = False) -> tuple[str, ...]:
        return tuple(
            entry.key_id for entry in self.entries if entry.trusted_at(at, historical=historical)
        )

    def describe(self, *, at: datetime | None = None) -> list[dict[str, Any]]:
        moment = _as_utc(at or datetime.now(timezone.utc))
        return [entry.describe(moment) for entry in self.entries]


def keyring_from_dict(
    raw: Any, *, source: str = "<memory>", domain: str = TRUST_DOMAIN_TENANT
) -> MeshKeyring:
    """Build a keyring from parsed JSON. Raises :class:`KeyringError` on any defect.

    ``domain`` selects the trust root the document belongs to; the JSON schema is
    identical for both. A document for one domain that lists a key id from the
    other is rejected by :class:`MeshKeyring`.
    """
    _check_domain(domain)
    if not isinstance(raw, Mapping):
        raise KeyringError(f"keyring {source}: expected a JSON object")
    extra = sorted(set(raw) - _KEYRING_FIELDS)
    if extra:
        raise KeyringError(f"keyring {source}: unknown field(s) {extra}")
    schema = raw.get("schema")
    if schema is not None and schema != KEYRING_SCHEMA:
        raise KeyringError(f"keyring {source}: schema must be {KEYRING_SCHEMA!r}, got {schema!r}")
    keys = raw.get("keys")
    if not isinstance(keys, list):
        raise KeyringError(f"keyring {source}: 'keys' must be a list")
    if not keys:
        raise KeyringError(f"keyring {source}: 'keys' must not be empty")

    entries: list[KeyringEntry] = []
    for index, item in enumerate(keys):
        where = f"keyring {source}: keys[{index}]"
        if not isinstance(item, Mapping):
            raise KeyringError(f"{where}: expected a JSON object")
        extra = sorted(set(item) - _ENTRY_FIELDS)
        if extra:
            raise KeyringError(f"{where}: unknown field(s) {extra}")
        if "state" not in item:
            raise KeyringError(f"{where}: 'state' is required ({list(KEY_STATES)})")
        start = _parse_time(item["not_before"], f"{where}.not_before") if item.get("not_before") else None
        end = _parse_time(item["not_after"], f"{where}.not_after") if item.get("not_after") else None
        entries.append(
            KeyringEntry(
                key_id=item.get("key_id"),
                public_key=item.get("public_key"),
                state=item.get("state"),
                not_before=start,
                not_after=end,
            )
        )
    return MeshKeyring(tuple(entries), source=source, domain=domain)


def load_keyring(path: str | Path, *, domain: str = TRUST_DOMAIN_TENANT) -> MeshKeyring:
    """Load and validate a keyring JSON file. Raises :class:`KeyringError`."""
    location = Path(path)
    try:
        text = location.read_text(encoding="utf-8")
    except OSError as exc:
        raise KeyringError(f"cannot read mesh keyring {location}: {exc}") from exc
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise KeyringError(f"mesh keyring {location} is not valid JSON: {exc}") from exc
    return keyring_from_dict(raw, source=str(location), domain=domain)


def load_keyring_from_env(
    env_var: str = TENANT_KEYRING_ENV,
    *,
    environ: Mapping[str, str] | None = None,
    domain: str = TRUST_DOMAIN_TENANT,
) -> MeshKeyring | None:
    """Load ``$SHIELD_MESH_KEYRING`` when set; ``None`` when unset or empty."""
    environment = os.environ if environ is None else environ
    value = environment.get(env_var)
    if not value:
        return None
    return load_keyring(value, domain=domain)


def load_global_keyring(path: str | Path) -> MeshKeyring:
    """Load the dedicated global trust root. Never a tenant keyring."""
    return load_keyring(path, domain=TRUST_DOMAIN_GLOBAL)


def load_global_keyring_from_env(
    *,
    environ: Mapping[str, str] | None = None,
) -> MeshKeyring | None:
    """Load ``$SHIELD_MESH_GLOBAL_KEYRING`` when set; ``None`` when unset or empty.

    Deliberately a different variable from ``SHIELD_MESH_KEYRING``: a tenant
    keyring never satisfies the global trust root.
    """
    return load_keyring_from_env(GLOBAL_KEYRING_ENV, environ=environ, domain=TRUST_DOMAIN_GLOBAL)


__all__ = [
    "GLOBAL_KEYRING_ENV",
    "GLOBAL_KEY_ID_PREFIX",
    "GLOBAL_KEY_MAX_VALIDITY_DAYS",
    "KEYRING_SCHEMA",
    "KEY_STATES",
    "KeyringEntry",
    "KeyringError",
    "MeshKeyring",
    "TENANT_KEYRING_ENV",
    "TRUST_DOMAINS",
    "TRUST_DOMAIN_GLOBAL",
    "TRUST_DOMAIN_TENANT",
    "key_id_domain",
    "keyring_from_dict",
    "load_global_keyring",
    "load_global_keyring_from_env",
    "load_keyring",
    "load_keyring_from_env",
]
