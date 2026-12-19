"""Tier 3 Phase C1/C2 — Closed-loop rule authoring, corpus replay, canary promotion, and auto-rollback.

Implements `docs/superpowers/specs/2026-11-04-shield-tier3-closed-loop-design.md` §6–§8:

1. **Phase C1 (Proposal-only rule authoring + deterministic corpus replay + validation):**
   - Generalizes a confirmed Tier 3 verdict (`verdict == "confirm"`) into a candidate Rego
     rule scoped strictly to the target vertical's isolated OPA package
     (`package shield.vertical.<vertical>`). Never emits shared defaults (`default ...`).
   - All untrusted strings from process/path/command evidence are JSON-escaped into Rego
     string literals and identifiers are strictly slugged (`[a-z0-9_]`), preventing prompt
     or process-name injection into Rego syntax (Invariant I5).
   - Deterministic corpus replay rejects any candidate that would contain known-good
     (`benign`) activity or lacks specific match criteria.
   - Syntactic and integrity validation verifies package isolation, forbids bare `default`
     overrides, validates the SHA-256 identity binding, and optionally runs `opa check`
     when an OPA binary is configured.

2. **Phase C2 (Canary cohort promotion + auto-rollback + durable audit store):**
   - `PromotionStore` persists proposals, replay reports, canary health evaluations,
     rollbacks, fleet promotions, and the global promotion freeze flag in SQLite.
   - Any canary health regression (OPA error rate, p99 latency delta, or containment rate
     delta) automatically rolls back the candidate and freezes further promotions until an
     operator explicitly unfreezes.

Failure posture (fail-closed)
-----------------------------
Every gate in this module fails closed:
- Non-`confirm` verdicts cannot author rules.
- Overly broad or empty match criteria are rejected.
- Any false positive against the benign corpus rejects the proposal (`replay_rejected`).
- Unvalidated, tampered, or non-isolated Rego fails validation.
- Any canary regression triggers immediate `rolled_back` + `promotion_frozen=True`.
- Fleet promotion refuses any proposal not in a clean `canary` state or while frozen.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sqlite3
import subprocess
import tempfile
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal, Sequence

from shield.schemas.events import EscalationResponse

ProposalStatus = Literal[
    "proposed",
    "replay_rejected",
    "validated",
    "canary",
    "rolled_back",
    "promoted",
]

_VERTICAL_RE = re.compile(r"^[a-z][a-z0-9_]{1,31}$")
_SAFE_IDENT_RE = re.compile(r"[^a-z0-9_]+")
_BARE_DEFAULT_RE = re.compile(r"(?m)^\s*default\s+\w+\s*:?=")
_PACKAGE_LINE_RE = re.compile(r"(?m)^\s*package\s+([a-zA-Z0-9_.]+)\s*$")


class PromotionError(RuntimeError):
    """Raised when a fail-closed rule promotion invariant is violated."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _normalize_vertical(vertical: str) -> str:
    norm = vertical.strip().lower().replace("-", "_")
    if not _VERTICAL_RE.match(norm):
        raise PromotionError(
            f"invalid vertical name {vertical!r}: must match {_VERTICAL_RE.pattern}"
        )
    return norm


def _slug_rule_name(raw: str) -> str:
    cleaned = _SAFE_IDENT_RE.sub("_", raw.strip().lower()).strip("_")
    if not cleaned:
        cleaned = "candidate"
    if cleaned[0].isdigit():
        cleaned = f"r_{cleaned}"
    return cleaned[:48]


def compute_rego_sha256(rego_source: str) -> str:
    return hashlib.sha256(rego_source.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class RuleMatchCriteria:
    """Structured deterministic predicates mirrored by the generated Rego rule."""

    process_name: str | None = None
    path_prefix: str | None = None
    command_substring: str | None = None
    action_class: str | None = None

    def is_too_broad(self) -> bool:
        """Fail closed if no concrete predicate is set or predicates are trivial wildcards."""
        fields = [
            (self.process_name or "").strip(),
            (self.path_prefix or "").strip(),
            (self.command_substring or "").strip(),
        ]
        non_empty = [f for f in fields if f]
        if not non_empty:
            return True
        for value in non_empty:
            if value in {"*", "/", ".", "**"}:
                return True
        return False

    def matches(self, event: "CorpusEvent") -> bool:
        """Deterministic evaluator matching the generated Rego conjunction."""
        if self.is_too_broad():
            return False
        if self.process_name and event.process_name != self.process_name:
            return False
        if self.path_prefix and not event.path.startswith(self.path_prefix):
            return False
        if self.command_substring and self.command_substring not in event.command_line:
            return False
        if self.action_class and event.action_class != self.action_class:
            return False
        return True


@dataclass(frozen=True)
class CorpusEvent:
    """One historical event in the deterministic replay corpus."""

    event_id: str
    label: Literal["benign", "malicious"]
    process_name: str
    path: str = ""
    command_line: str = ""
    action_class: str = "process_exec"


@dataclass(frozen=True)
class ReplayReport:
    total_events: int
    benign_evaluated: int
    malicious_evaluated: int
    false_positives: int
    true_positives: int
    false_positive_ids: tuple[str, ...] = ()
    passed: bool = False
    reason: str = ""


@dataclass(frozen=True)
class ValidationResult:
    valid: bool
    reason: str
    package_name: str = ""
    opa_checked: bool = False


@dataclass(frozen=True)
class CanaryThresholds:
    max_opa_error_rate_delta: float = 0.005
    max_latency_p99_delta_ms: float = 10.0
    max_containment_rate_delta: float = 0.05


@dataclass(frozen=True)
class CanaryMetrics:
    cohort_size: int
    window_seconds: int
    opa_error_rate_delta: float
    latency_p99_delta_ms: float
    containment_rate_delta: float


@dataclass(frozen=True)
class CanaryHealthResult:
    healthy: bool
    regressions: tuple[str, ...] = ()


@dataclass(frozen=True)
class RuleProposal:
    proposal_id: str
    source_event_id: str
    vertical: str
    vertical_package: str
    rule_name: str
    rego_source: str
    sha256: str
    criteria: RuleMatchCriteria
    status: ProposalStatus = "proposed"
    replay_report: ReplayReport | None = None
    canary_cohort: str | None = None
    created_at: str = field(default_factory=_utc_now)
    updated_at: str = field(default_factory=_utc_now)


def render_isolated_rego(
    *,
    vertical: str,
    rule_name: str,
    proposal_id: str,
    source_event_id: str,
    criteria: RuleMatchCriteria,
) -> tuple[str, str]:
    """Render an isolated OPA/Rego v1 rule for a single vertical package.

    Every untrusted string is emitted via `json.dumps` so arbitrary quotes, newlines, or
    Rego keywords inside process/path/command evidence cannot break out of string context.
    """
    norm_vertical = _normalize_vertical(vertical)
    if criteria.is_too_broad():
        raise PromotionError("refusing to author overly broad rule without concrete predicates")

    package_name = f"shield.vertical.{norm_vertical}"
    safe_rule = _slug_rule_name(rule_name)

    conditions: list[str] = []
    if criteria.process_name:
        conditions.append(f"    input.process.name == {json.dumps(criteria.process_name)}")
    if criteria.path_prefix:
        conditions.append(f"    startswith(input.file.path, {json.dumps(criteria.path_prefix)})")
    if criteria.command_substring:
        conditions.append(
            f"    contains(input.process.command_line, {json.dumps(criteria.command_substring)})"
        )
    if criteria.action_class:
        conditions.append(f"    input.event_class == {json.dumps(criteria.action_class)}")

    body = "\n".join(conditions)
    rego = (
        f"# Auto-authored by Tier 3 Phase C1 (proposal_id={proposal_id}, source_event={source_event_id})\n"
        f"package {package_name}\n\n"
        "import rego.v1\n\n"
        f"contain_reasons contains msg if {{\n"
        f"{body}\n"
        f"    msg := {json.dumps(f'tier3:{safe_rule}:{proposal_id}')}\n"
        "}\n"
    )
    return package_name, rego


def author_candidate_rule(
    *,
    verdict_response: EscalationResponse,
    source_event_id: str,
    vertical: str,
    criteria: RuleMatchCriteria,
    rule_name: str | None = None,
) -> RuleProposal:
    """Phase C1: generalize a confirmed Tier 3 verdict into a proposal-only Rego candidate."""
    if verdict_response.verdict != "confirm":
        raise PromotionError(
            f"refusing to author rule from non-confirm verdict: {verdict_response.verdict!r}"
        )
    if not source_event_id or not source_event_id.strip():
        raise PromotionError("source_event_id is required for rule provenance")

    norm_vertical = _normalize_vertical(vertical)
    proposal_id = f"t3p-{uuid.uuid4().hex[:12]}"
    derived_name = rule_name or (criteria.process_name or criteria.action_class or "detection")
    safe_name = _slug_rule_name(derived_name)

    package_name, rego_source = render_isolated_rego(
        vertical=norm_vertical,
        rule_name=safe_name,
        proposal_id=proposal_id,
        source_event_id=source_event_id.strip(),
        criteria=criteria,
    )
    digest = compute_rego_sha256(rego_source)
    now = _utc_now()
    return RuleProposal(
        proposal_id=proposal_id,
        source_event_id=source_event_id.strip(),
        vertical=norm_vertical,
        vertical_package=package_name,
        rule_name=safe_name,
        rego_source=rego_source,
        sha256=digest,
        criteria=criteria,
        status="proposed",
        created_at=now,
        updated_at=now,
    )


def validate_candidate_syntax(
    proposal: RuleProposal,
    *,
    run_opa_check: bool = False,
    opa_binary: str | None = None,
) -> ValidationResult:
    """Verify package isolation, absence of bare defaults, SHA-256 identity, and optional `opa check`."""
    expected_digest = compute_rego_sha256(proposal.rego_source)
    if proposal.sha256 != expected_digest:
        return ValidationResult(
            valid=False,
            reason="SHA-256 identity mismatch: rego_source was modified after authoring",
        )

    if proposal.criteria.is_too_broad():
        return ValidationResult(valid=False, reason="match criteria are empty or overly broad")

    pkg_matches = _PACKAGE_LINE_RE.findall(proposal.rego_source)
    if len(pkg_matches) != 1:
        return ValidationResult(
            valid=False,
            reason=f"expected exactly 1 package declaration, found {len(pkg_matches)}",
        )
    pkg = pkg_matches[0]
    expected_pkg = f"shield.vertical.{_normalize_vertical(proposal.vertical)}"
    if pkg != expected_pkg or pkg != proposal.vertical_package:
        return ValidationResult(
            valid=False,
            reason=f"package isolation violation: got {pkg!r}, expected {expected_pkg!r}",
            package_name=pkg,
        )

    if _BARE_DEFAULT_RE.search(proposal.rego_source):
        return ValidationResult(
            valid=False,
            reason="forbidden bare default rule declaration in candidate Rego",
            package_name=pkg,
        )

    if "import rego.v1" not in proposal.rego_source:
        return ValidationResult(
            valid=False,
            reason="missing required 'import rego.v1' header",
            package_name=pkg,
        )

    opa_checked = False
    if run_opa_check:
        binary = opa_binary or shutil.which("opa")
        if not binary:
            return ValidationResult(
                valid=False,
                reason="opa binary not found for requested opa check",
                package_name=pkg,
            )
        with tempfile.TemporaryDirectory(prefix="shield-t3-opa-") as tmpdir:
            rego_path = Path(tmpdir) / f"{proposal.proposal_id}.rego"
            rego_path.write_text(proposal.rego_source, encoding="utf-8")
            proc = subprocess.run(
                [binary, "check", "--strict", str(rego_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode != 0:
                return ValidationResult(
                    valid=False,
                    reason=f"opa check failed: {(proc.stderr or proc.stdout).strip()}",
                    package_name=pkg,
                    opa_checked=True,
                )
            opa_checked = True

    return ValidationResult(valid=True, reason="ok", package_name=pkg, opa_checked=opa_checked)


def replay_candidate_against_corpus(
    proposal: RuleProposal,
    corpus: Sequence[CorpusEvent],
) -> ReplayReport:
    """Deterministic corpus replay (§6.2): fail closed if ANY benign event would be contained."""
    if not corpus:
        return ReplayReport(
            total_events=0,
            benign_evaluated=0,
            malicious_evaluated=0,
            false_positives=0,
            true_positives=0,
            passed=False,
            reason="refusing promotion: replay corpus is empty",
        )

    if proposal.criteria.is_too_broad():
        return ReplayReport(
            total_events=len(corpus),
            benign_evaluated=sum(1 for e in corpus if e.label == "benign"),
            malicious_evaluated=sum(1 for e in corpus if e.label == "malicious"),
            false_positives=sum(1 for e in corpus if e.label == "benign"),
            true_positives=0,
            passed=False,
            reason="rejected: candidate criteria are overly broad",
        )

    benign_count = 0
    malicious_count = 0
    fp_ids: list[str] = []
    tp_count = 0

    for event in corpus:
        matched = proposal.criteria.matches(event)
        if event.label == "benign":
            benign_count += 1
            if matched:
                fp_ids.append(event.event_id)
        elif event.label == "malicious":
            malicious_count += 1
            if matched:
                tp_count += 1

    if benign_count == 0:
        return ReplayReport(
            total_events=len(corpus),
            benign_evaluated=0,
            malicious_evaluated=malicious_count,
            false_positives=0,
            true_positives=tp_count,
            passed=False,
            reason="refusing promotion: corpus contains no benign baseline events",
        )

    if fp_ids:
        return ReplayReport(
            total_events=len(corpus),
            benign_evaluated=benign_count,
            malicious_evaluated=malicious_count,
            false_positives=len(fp_ids),
            true_positives=tp_count,
            false_positive_ids=tuple(fp_ids),
            passed=False,
            reason=f"rejected: candidate matched {len(fp_ids)} known-good benign event(s)",
        )

    if malicious_count > 0 and tp_count == 0:
        return ReplayReport(
            total_events=len(corpus),
            benign_evaluated=benign_count,
            malicious_evaluated=malicious_count,
            false_positives=0,
            true_positives=0,
            passed=False,
            reason="rejected: candidate matched zero malicious corpus events",
        )

    return ReplayReport(
        total_events=len(corpus),
        benign_evaluated=benign_count,
        malicious_evaluated=malicious_count,
        false_positives=0,
        true_positives=tp_count,
        passed=True,
        reason="passed: zero benign false positives",
    )


def evaluate_canary_health(
    metrics: CanaryMetrics,
    thresholds: CanaryThresholds | None = None,
) -> CanaryHealthResult:
    """Evaluate canary telemetry against regression bounds; any breach triggers auto-rollback."""
    bounds = thresholds or CanaryThresholds()
    regressions: list[str] = []
    if metrics.cohort_size < 1 or metrics.window_seconds < 1:
        regressions.append("invalid canary window or empty cohort")
    if metrics.opa_error_rate_delta > bounds.max_opa_error_rate_delta:
        regressions.append(
            f"opa_error_rate_delta {metrics.opa_error_rate_delta:.4f} > {bounds.max_opa_error_rate_delta:.4f}"
        )
    if metrics.latency_p99_delta_ms > bounds.max_latency_p99_delta_ms:
        regressions.append(
            f"latency_p99_delta_ms {metrics.latency_p99_delta_ms:.2f} > {bounds.max_latency_p99_delta_ms:.2f}"
        )
    if metrics.containment_rate_delta > bounds.max_containment_rate_delta:
        regressions.append(
            f"containment_rate_delta {metrics.containment_rate_delta:.4f} > {bounds.max_containment_rate_delta:.4f}"
        )
    return CanaryHealthResult(healthy=not regressions, regressions=tuple(regressions))


class PromotionStore:
    """Durable SQLite state machine and audit log for Tier 3 Phase C1/C2 rule promotion."""

    def __init__(self, db_path: Path | str) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tier3_rule_proposals (
                    proposal_id TEXT PRIMARY KEY,
                    source_event_id TEXT NOT NULL,
                    vertical TEXT NOT NULL,
                    vertical_package TEXT NOT NULL,
                    rule_name TEXT NOT NULL,
                    rego_source TEXT NOT NULL,
                    sha256 TEXT NOT NULL,
                    criteria_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    replay_json TEXT,
                    canary_cohort TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tier3_promotion_audit (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    proposal_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    details_json TEXT NOT NULL,
                    recorded_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS tier3_promotion_state (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                INSERT OR IGNORE INTO tier3_promotion_state (key, value, updated_at)
                VALUES ('promotion_frozen', '0', ?)
                """,
                (_utc_now(),),
            )

    def is_frozen(self) -> bool:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM tier3_promotion_state WHERE key = 'promotion_frozen'"
            ).fetchone()
            return bool(row and row["value"] == "1")

    def set_frozen(self, frozen: bool, *, actor: str, reason: str, proposal_id: str = "system") -> None:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tier3_promotion_state (key, value, updated_at)
                VALUES ('promotion_frozen', ?, ?)
                ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
                """,
                ("1" if frozen else "0", now),
            )
            conn.execute(
                """
                INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    proposal_id,
                    "promotion_frozen" if frozen else "promotion_unfrozen",
                    actor,
                    json.dumps({"reason": reason}, sort_keys=True),
                    now,
                ),
            )

    def _row_to_proposal(self, row: sqlite3.Row) -> RuleProposal:
        criteria_raw = json.loads(row["criteria_json"])
        replay_raw = json.loads(row["replay_json"]) if row["replay_json"] else None
        replay_report = (
            ReplayReport(
                total_events=replay_raw["total_events"],
                benign_evaluated=replay_raw["benign_evaluated"],
                malicious_evaluated=replay_raw["malicious_evaluated"],
                false_positives=replay_raw["false_positives"],
                true_positives=replay_raw["true_positives"],
                false_positive_ids=tuple(replay_raw.get("false_positive_ids", ())),
                passed=replay_raw["passed"],
                reason=replay_raw["reason"],
            )
            if replay_raw
            else None
        )
        return RuleProposal(
            proposal_id=row["proposal_id"],
            source_event_id=row["source_event_id"],
            vertical=row["vertical"],
            vertical_package=row["vertical_package"],
            rule_name=row["rule_name"],
            rego_source=row["rego_source"],
            sha256=row["sha256"],
            criteria=RuleMatchCriteria(**criteria_raw),
            status=row["status"],
            replay_report=replay_report,
            canary_cohort=row["canary_cohort"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def save_proposal(self, proposal: RuleProposal, *, actor: str = "tier3-author") -> RuleProposal:
        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO tier3_rule_proposals (
                    proposal_id, source_event_id, vertical, vertical_package, rule_name,
                    rego_source, sha256, criteria_json, status, replay_json, canary_cohort,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    proposal.proposal_id,
                    proposal.source_event_id,
                    proposal.vertical,
                    proposal.vertical_package,
                    proposal.rule_name,
                    proposal.rego_source,
                    proposal.sha256,
                    json.dumps(asdict(proposal.criteria), sort_keys=True),
                    proposal.status,
                    json.dumps(asdict(proposal.replay_report), sort_keys=True)
                    if proposal.replay_report
                    else None,
                    proposal.canary_cohort,
                    proposal.created_at,
                    now,
                ),
            )
            conn.execute(
                """
                INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                VALUES (?, 'proposed', ?, ?, ?)
                """,
                (
                    proposal.proposal_id,
                    actor,
                    json.dumps(
                        {
                            "source_event_id": proposal.source_event_id,
                            "vertical_package": proposal.vertical_package,
                            "sha256": proposal.sha256,
                        },
                        sort_keys=True,
                    ),
                    now,
                ),
            )
        return proposal

    def get_proposal(self, proposal_id: str) -> RuleProposal | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM tier3_rule_proposals WHERE proposal_id = ?",
                (proposal_id,),
            ).fetchone()
            return self._row_to_proposal(row) if row else None

    def list_audit_events(self, proposal_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if proposal_id:
                rows = conn.execute(
                    "SELECT * FROM tier3_promotion_audit WHERE proposal_id = ? ORDER BY id ASC",
                    (proposal_id,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM tier3_promotion_audit ORDER BY id ASC"
                ).fetchall()
            return [
                {
                    "id": r["id"],
                    "proposal_id": r["proposal_id"],
                    "event_type": r["event_type"],
                    "actor": r["actor"],
                    "details": json.loads(r["details_json"]),
                    "recorded_at": r["recorded_at"],
                }
                for r in rows
            ]

    def validate_and_replay(
        self,
        proposal_id: str,
        corpus: Sequence[CorpusEvent],
        *,
        actor: str = "tier3-replay-gate",
        run_opa_check: bool = False,
        opa_binary: str | None = None,
    ) -> RuleProposal:
        """Run syntactic validation + deterministic corpus replay; persist `validated` or `replay_rejected`."""
        proposal = self.get_proposal(proposal_id)
        if proposal is None:
            raise PromotionError(f"unknown proposal_id: {proposal_id}")

        validation = validate_candidate_syntax(
            proposal, run_opa_check=run_opa_check, opa_binary=opa_binary
        )
        replay = replay_candidate_against_corpus(proposal, corpus)
        new_status: ProposalStatus = "validated" if (validation.valid and replay.passed) else "replay_rejected"
        now = _utc_now()

        with self._connect() as conn:
            conn.execute(
                """
                UPDATE tier3_rule_proposals
                SET status = ?, replay_json = ?, updated_at = ?
                WHERE proposal_id = ?
                """,
                (new_status, json.dumps(asdict(replay), sort_keys=True), now, proposal_id),
            )
            conn.execute(
                """
                INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    proposal_id,
                    new_status,
                    actor,
                    json.dumps(
                        {
                            "validation": asdict(validation),
                            "replay": asdict(replay),
                        },
                        sort_keys=True,
                    ),
                    now,
                ),
            )
        updated = self.get_proposal(proposal_id)
        assert updated is not None
        return updated

    def promote_to_canary(
        self,
        proposal_id: str,
        *,
        cohort: str,
        actor: str = "tier3-promoter",
    ) -> RuleProposal:
        """Phase C2: promote a `validated` proposal to a canary cohort (refuses if frozen or unvalidated)."""
        if self.is_frozen():
            raise PromotionError("promotions are frozen after a canary rollback; operator unfreeze required")
        proposal = self.get_proposal(proposal_id)
        if proposal is None:
            raise PromotionError(f"unknown proposal_id: {proposal_id}")
        if proposal.status != "validated":
            raise PromotionError(
                f"refusing canary promotion for proposal in status {proposal.status!r} (must be 'validated')"
            )
        if not cohort.strip():
            raise PromotionError("canary cohort name is required")

        now = _utc_now()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE tier3_rule_proposals
                SET status = 'canary', canary_cohort = ?, updated_at = ?
                WHERE proposal_id = ?
                """,
                (cohort.strip(), now, proposal_id),
            )
            conn.execute(
                """
                INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                VALUES (?, 'canary_started', ?, ?, ?)
                """,
                (proposal_id, actor, json.dumps({"cohort": cohort.strip()}, sort_keys=True), now),
            )
        updated = self.get_proposal(proposal_id)
        assert updated is not None
        return updated

    def evaluate_and_step_canary(
        self,
        proposal_id: str,
        metrics: CanaryMetrics,
        *,
        thresholds: CanaryThresholds | None = None,
        promote_on_healthy: bool = True,
        actor: str = "tier3-canary-monitor",
    ) -> tuple[RuleProposal, CanaryHealthResult]:
        """Evaluate canary window: auto-rollback + freeze on regression, or promote to fleet if clean."""
        proposal = self.get_proposal(proposal_id)
        if proposal is None:
            raise PromotionError(f"unknown proposal_id: {proposal_id}")
        if proposal.status != "canary":
            raise PromotionError(
                f"proposal {proposal_id} is in status {proposal.status!r}, expected 'canary'"
            )

        health = evaluate_canary_health(metrics, thresholds)
        now = _utc_now()

        if not health.healthy:
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE tier3_rule_proposals
                    SET status = 'rolled_back', updated_at = ?
                    WHERE proposal_id = ?
                    """,
                    (now, proposal_id),
                )
                conn.execute(
                    """
                    INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                    VALUES (?, 'canary_auto_rollback', ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        actor,
                        json.dumps(
                            {
                                "metrics": asdict(metrics),
                                "regressions": list(health.regressions),
                            },
                            sort_keys=True,
                        ),
                        now,
                    ),
                )
            self.set_frozen(
                True,
                actor=actor,
                reason="; ".join(health.regressions),
                proposal_id=proposal_id,
            )
            updated = self.get_proposal(proposal_id)
            assert updated is not None
            return updated, health

        if promote_on_healthy:
            if self.is_frozen():
                raise PromotionError("promotions are frozen; refusing fleet promotion")
            with self._connect() as conn:
                conn.execute(
                    """
                    UPDATE tier3_rule_proposals
                    SET status = 'promoted', updated_at = ?
                    WHERE proposal_id = ?
                    """,
                    (now, proposal_id),
                )
                conn.execute(
                    """
                    INSERT INTO tier3_promotion_audit (proposal_id, event_type, actor, details_json, recorded_at)
                    VALUES (?, 'fleet_promoted', ?, ?, ?)
                    """,
                    (
                        proposal_id,
                        actor,
                        json.dumps(
                            {
                                "cohort": proposal.canary_cohort,
                                "metrics": asdict(metrics),
                            },
                            sort_keys=True,
                        ),
                        now,
                    ),
                )
        updated = self.get_proposal(proposal_id)
        assert updated is not None
        return updated, health
