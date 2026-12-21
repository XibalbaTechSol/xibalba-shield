"""Map vendor EDR verdicts into class-only Shield Mesh evidence.

The adapter is the privacy boundary for EDR-sourced evidence: it keeps only
bounded class tokens that already exist in Shield's mesh vocabulary and drops
every vendor content field (file paths, hashes, command lines, hostnames,
usernames, addresses). It mints no new ``xb:`` ontology terms -- an EDR verdict
is an observation from a deterministic vendor product, which the shared
ontology already expresses as ``xb:EpistemicObservation``.

A vendor verdict is not trusted input: unknown labels fail towards
``suspicious`` (never ``benign``), unknown behavior classes become
``unknown_activity``, and capability/target tokens outside the published
vocabulary are discarded rather than passed through.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from ..schemas.antibody import BEHAVIOR_CLASSES, CAPABILITIES, LABELS, SEVERITIES, TARGET_CLASSES
from .provider import normalize_severity

EDR_EVIDENCE_SOURCE = "edr"

_TOKEN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}$")
_MAX_VALUE_LEN = 128

# Vendor words are mapped onto the three labels the mesh already understands.
# Anything unrecognized is suspicious, never benign.
_LABEL_ALIASES: dict[str, str] = {
    "malicious": "malicious",
    "malware": "malicious",
    "blocked": "malicious",
    "quarantined": "malicious",
    "suspicious": "suspicious",
    "unknown": "suspicious",
    "detected": "suspicious",
    "benign": "benign",
    "clean": "benign",
    "allowed": "benign",
}


def _token(value: Any, where: str) -> str:
    text = str(value or "").strip()
    if not _TOKEN.fullmatch(text):
        raise ValueError(f"{where} must be a bounded opaque token")
    return text


def _timestamp(value: str) -> str:
    parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("observed_at must carry a timezone")
    return str(value)


def _class_subset(values: Iterable[Any], allowed: Iterable[str], *, maximum: int) -> tuple[str, ...]:
    allowed_set = set(allowed)
    out: list[str] = []
    for value in values:
        text = str(value)
        if text in allowed_set and text not in out:
            out.append(text)
        if len(out) >= maximum:
            break
    return tuple(out)


def _confidence(value: Any) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return 0.0
    if not math.isfinite(number):
        return 0.0
    return round(min(1.0, max(0.0, number)), 6)


@dataclass(frozen=True)
class VendorVerdict:
    """A vendor-shaped verdict. Content fields are deliberately absent."""

    vendor: str
    tenant_id: str
    label: str = "unknown"
    severity: str | int = "informational"
    behavior_class: str = "unknown_activity"
    capabilities: tuple[str, ...] = ()
    target_classes: tuple[str, ...] = ()
    confidence: float = 0.0
    observed_at: str = ""

    def __post_init__(self) -> None:
        _token(self.vendor, "vendor")
        _token(self.tenant_id, "tenant_id")
        if self.observed_at:
            _timestamp(self.observed_at)
        if len(str(self.behavior_class)) > _MAX_VALUE_LEN:
            raise ValueError("behavior_class is unbounded")


@dataclass(frozen=True)
class EdrEvidence:
    """Class-only evidence record produced from a vendor verdict."""

    tenant_ref: str
    vendor: str
    label: str
    severity: str
    behavior_class: str
    capabilities: tuple[str, ...] = ()
    target_classes: tuple[str, ...] = ()
    confidence: float = 0.0
    observed_at: str = ""
    source: str = EDR_EVIDENCE_SOURCE

    def __post_init__(self) -> None:
        _token(self.tenant_ref, "tenant_ref")
        _token(self.vendor, "vendor")
        if self.source != EDR_EVIDENCE_SOURCE:
            raise ValueError(f"source must be {EDR_EVIDENCE_SOURCE!r}")
        if self.label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}")
        if self.severity not in SEVERITIES:
            raise ValueError(f"severity must be one of {SEVERITIES}")
        if self.behavior_class not in BEHAVIOR_CLASSES:
            raise ValueError("behavior_class is not a mesh behavior class")
        if any(item not in CAPABILITIES for item in self.capabilities):
            raise ValueError("capabilities contains an unknown class")
        if any(item not in TARGET_CLASSES for item in self.target_classes):
            raise ValueError("target_classes contains an unknown class")
        if len(self.capabilities) > 16 or len(self.target_classes) > 8:
            raise ValueError("evidence classes exceed the mesh bound")
        if not math.isfinite(float(self.confidence)) or not 0.0 <= float(self.confidence) <= 1.0:
            raise ValueError("confidence must be in [0, 1]")
        if self.observed_at:
            _timestamp(self.observed_at)

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "tenant_ref": self.tenant_ref,
            "vendor": self.vendor,
            "label": self.label,
            "severity": self.severity,
            "behavior_class": self.behavior_class,
            "capabilities": list(self.capabilities),
            "target_classes": list(self.target_classes),
            "confidence": self.confidence,
            "observed_at": self.observed_at,
        }

    def evidence_sources(self) -> tuple[str, ...]:
        """The mesh ``evidence_sources`` value this record contributes."""
        return (self.source,)


def evidence_from_verdict(verdict: VendorVerdict, *, tenant_id: str) -> EdrEvidence:
    """Turn one vendor verdict into a bounded, tenant-scoped evidence record.

    Raises :class:`ValueError` when the verdict belongs to another tenant; an
    adapter must never move evidence across the tenant boundary.
    """
    if not isinstance(verdict, VendorVerdict):
        raise TypeError("verdict must be a VendorVerdict")
    if str(verdict.tenant_id) != str(tenant_id):
        raise ValueError("vendor verdict tenant does not match the requesting tenant")
    label = _LABEL_ALIASES.get(str(verdict.label).strip().lower(), "suspicious")
    behavior = str(verdict.behavior_class)
    return EdrEvidence(
        tenant_ref=tenant_id,
        vendor=_token(verdict.vendor, "vendor"),
        label=label,
        severity=normalize_severity(verdict.severity),
        behavior_class=behavior if behavior in BEHAVIOR_CLASSES else "unknown_activity",
        capabilities=_class_subset(verdict.capabilities, CAPABILITIES, maximum=16),
        target_classes=_class_subset(verdict.target_classes, TARGET_CLASSES, maximum=8),
        confidence=_confidence(verdict.confidence),
        observed_at=_timestamp(verdict.observed_at) if verdict.observed_at else "",
    )


__all__ = ["EDR_EVIDENCE_SOURCE", "EdrEvidence", "VendorVerdict", "evidence_from_verdict"]
