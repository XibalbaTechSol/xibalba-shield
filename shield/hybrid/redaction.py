"""Redaction pipeline: nothing leaves the device unredacted.

Applied to every escalation payload before signing/sending to shield.cloud.
Returns the redacted structure plus a report (counts by category, never the
removed values) so the cloud side and auditors can see what was withheld.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S), "[REDACTED:private_key]"),
    ("bearer_token", re.compile(r"(?i)\b(bearer|token|api[_-]?key|secret|password|passwd|pwd)\s*[:=]?\s*[A-Za-z0-9._\-+/=]{8,}"), r"\1=[REDACTED]"),
    ("aws_key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"), "[REDACTED:aws_key]"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b"), "[REDACTED:jwt]"),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED:email]"),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), "[REDACTED:ssn]"),
    ("phone", re.compile(r"\b(?:\+?1[-. ]?)?\(?\d{3}\)?[-. ]\d{3}[-. ]\d{4}\b"), "[REDACTED:phone]"),
    ("credit_card", re.compile(r"\b(?:\d[ -]?){13,16}\b"), "[REDACTED:card]"),
    ("home_path", re.compile(r"(/(?:home|Users)/)[^/\s'\"]+"), r"\1[REDACTED:user]"),
    ("url_credentials", re.compile(r"(https?://)[^/@\s'\"]+@"), r"\1[REDACTED]@"),
    ("long_hex_secret", re.compile(r"\b[0-9a-fA-F]{40,}\b"), "[REDACTED:hex]"),
]
# Command args that commonly carry secrets: --password X, -p X after mysql etc.
_ARG_SECRET = re.compile(r"(?i)(--(?:password|passwd|token|secret|api-key|auth)[= ])\S+")


@dataclass
class RedactionReport:
    counts: dict[str, int] = field(default_factory=dict)

    def add(self, category: str, n: int) -> None:
        if n:
            self.counts[category] = self.counts.get(category, 0) + n

    @property
    def total(self) -> int:
        return sum(self.counts.values())

    def to_dict(self) -> dict[str, Any]:
        return {"total_redactions": self.total, "by_category": dict(sorted(self.counts.items()))}


def redact_text(text: str, report: RedactionReport | None = None) -> str:
    report = report if report is not None else RedactionReport()
    out, n = _ARG_SECRET.subn(r"\1[REDACTED]", text)
    report.add("arg_secret", n)
    for category, pattern, repl in _PATTERNS:
        out, n = pattern.subn(repl, out)
        report.add(category, n)
    return out


def redact_value(value: Any, report: RedactionReport | None = None) -> Any:
    report = report if report is not None else RedactionReport()
    if isinstance(value, str):
        return redact_text(value, report)
    if isinstance(value, dict):
        return {k: redact_value(v, report) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v, report) for v in value]
    return value


def redact_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], RedactionReport]:
    report = RedactionReport()
    redacted = redact_value(payload, report)
    redacted["redaction_report"] = report.to_dict()
    return redacted, report
