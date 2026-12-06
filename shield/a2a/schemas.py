"""Typed task payload schemas and fail-closed validators for integrity.a2a/v1.

Failure posture:
    Fail-closed. Any unknown task type, missing required field, wrong type,
    or invalid enum value returns a descriptive error string rather than
    silently accepting malformed A2A payloads.
"""

from __future__ import annotations

from typing import Any

TASK_ESCALATION = "shield.escalation.v1"
TASK_ADJUDICATION = "shield.adjudication.v1"
TASK_HITL_REQUEST = "shield.hitl.request.v1"
TASK_HITL_DECISION = "shield.hitl.decision.v1"
TASK_COMMAND = "shield.command.v1"
TASK_POLICY_SYNC = "shield.policy.sync.v1"
TASK_TALK = "shield.talk.v1"

SUPPORTED_TASK_TYPES: tuple[str, ...] = (
    TASK_ESCALATION,
    TASK_ADJUDICATION,
    TASK_HITL_REQUEST,
    TASK_HITL_DECISION,
    TASK_COMMAND,
    TASK_POLICY_SYNC,
    TASK_TALK,
)

VALID_ADJUDICATION_VERDICTS = frozenset({"release", "confirm", "uncertain"})
VALID_HITL_DECISIONS = frozenset({"approve", "deny"})
VALID_REMOTE_COMMANDS = frozenset({"contain", "resume", "set_mode"})


def _non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def validate_task_payload(task_type: str, payload: Any) -> str | None:
    """Validate an A2A task payload.

    Returns ``None`` when valid, or a non-empty error reason string when invalid.
    """
    if not _non_empty_str(task_type):
        return "task_type must be a non-empty string"
    if task_type not in SUPPORTED_TASK_TYPES:
        return f"unsupported task_type: {task_type!r}"
    if not isinstance(payload, dict):
        return "payload must be a JSON object"

    if task_type == TASK_ESCALATION:
        if not _non_empty_str(payload.get("event_id")):
            return "shield.escalation.v1 requires non-empty event_id"
        if not _non_empty_str(payload.get("device_id")):
            return "shield.escalation.v1 requires non-empty device_id"
        if not isinstance(payload.get("evidence"), dict):
            return "shield.escalation.v1 requires evidence object"
        return None

    if task_type == TASK_ADJUDICATION:
        if not _non_empty_str(payload.get("event_id")):
            return "shield.adjudication.v1 requires non-empty event_id"
        verdict = payload.get("verdict")
        if verdict not in VALID_ADJUDICATION_VERDICTS:
            return f"shield.adjudication.v1 invalid verdict: {verdict!r}"
        if not _non_empty_str(payload.get("reason")):
            return "shield.adjudication.v1 requires non-empty reason"
        return None

    if task_type == TASK_HITL_REQUEST:
        if not _non_empty_str(payload.get("request_id")):
            return "shield.hitl.request.v1 requires non-empty request_id"
        if not _non_empty_str(payload.get("device_id")):
            return "shield.hitl.request.v1 requires non-empty device_id"
        if not _non_empty_str(payload.get("tool_name")):
            return "shield.hitl.request.v1 requires non-empty tool_name"
        if not _non_empty_str(payload.get("params_hash")):
            return "shield.hitl.request.v1 requires non-empty params_hash"
        return None

    if task_type == TASK_HITL_DECISION:
        if not _non_empty_str(payload.get("request_id")):
            return "shield.hitl.decision.v1 requires non-empty request_id"
        decision = payload.get("decision")
        if decision not in VALID_HITL_DECISIONS:
            return f"shield.hitl.decision.v1 invalid decision: {decision!r}"
        if not _non_empty_str(payload.get("approver")):
            return "shield.hitl.decision.v1 requires non-empty approver"
        return None

    if task_type == TASK_COMMAND:
        if not _non_empty_str(payload.get("device_id")):
            return "shield.command.v1 requires non-empty device_id"
        action = payload.get("action")
        if action not in VALID_REMOTE_COMMANDS:
            return f"shield.command.v1 invalid action: {action!r}"
        if action in {"contain", "resume"}:
            pid = payload.get("pid")
            if not _is_int(pid) or pid <= 0:
                return f"shield.command.v1 action {action!r} requires positive integer pid"
        if not _non_empty_str(payload.get("reason")):
            return "shield.command.v1 requires non-empty reason"
        return None

    if task_type == TASK_POLICY_SYNC:
        if not _non_empty_str(payload.get("policy_version")):
            return "shield.policy.sync.v1 requires non-empty policy_version"
        if not _non_empty_str(payload.get("bundle_sha256")):
            return "shield.policy.sync.v1 requires non-empty bundle_sha256"
        return None

    if task_type == TASK_TALK:
        if not _non_empty_str(payload.get("message")) and not _non_empty_str(payload.get("response")):
            return "shield.talk.v1 requires non-empty message or response"
        return None

    return f"unhandled task_type: {task_type!r}"
