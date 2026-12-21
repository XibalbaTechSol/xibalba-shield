"""Consent and identifier-keying for Shield Mesh contributions.

Nothing leaves an endpoint unless the operator's policy says `tenant_shared`; the
default is `local_only`. `global_anonymized` is reserved vocabulary and is never
shareable in v1. Identifiers sent to the mesh are keyed pseudonyms, not raw values.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass

from ..schemas.antibody import MIN_K_ANONYMITY, Antibody, validate_consent_scope

SHAREABLE_SCOPES_V1: tuple[str, ...] = ("tenant_shared",)


@dataclass(frozen=True)
class ConsentPolicy:
    """An operator's sharing policy for one tenant."""

    scope: str = "local_only"
    tenant_ref: str = ""
    salt_id: str = "tenant-unknown"
    k_min: int = MIN_K_ANONYMITY

    def __post_init__(self) -> None:
        validate_consent_scope(self.scope)
        if self.scope in SHAREABLE_SCOPES_V1:
            if not self.tenant_ref:
                raise ValueError("tenant_shared consent requires a tenant_ref")
            if int(self.k_min) < MIN_K_ANONYMITY:
                raise ValueError(f"tenant_shared consent requires k_min >= {MIN_K_ANONYMITY}")

    def allows_contribution(self) -> bool:
        return self.scope in SHAREABLE_SCOPES_V1

    def apply(self, antibody: Antibody) -> Antibody | None:
        """Return the antibody if it may be contributed, else ``None`` (fail-closed)."""
        if not self.allows_contribution():
            return None
        if antibody.consent_scope not in SHAREABLE_SCOPES_V1:
            return None
        if antibody.tenant_ref != self.tenant_ref:
            return None
        if antibody.descriptor.privacy.k_min < int(self.k_min):
            return None
        return antibody


def pseudonymize_identifier(value: str, key: bytes, *, prefix: str = "pid", length: int = 32) -> str:
    """Keyed, truncated HMAC-SHA256 pseudonym for a reporter/tenant identifier.

    The raw value never appears in the output, and a different key yields a different
    pseudonym, so the mesh cannot join identifiers across tenants.
    """
    text = str(value or "")
    if not text:
        raise ValueError("identifier value is required")
    if not key:
        raise ValueError("pseudonymization key is required")
    if not 8 <= int(length) <= 64:
        raise ValueError("length must be in [8, 64]")
    if not prefix or not prefix.replace("-", "").isalnum():
        raise ValueError("prefix must be alphanumeric (hyphens allowed)")
    digest = hmac.new(key, text.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{prefix}-{digest[: int(length)]}"


__all__ = ["ConsentPolicy", "SHAREABLE_SCOPES_V1", "pseudonymize_identifier"]
