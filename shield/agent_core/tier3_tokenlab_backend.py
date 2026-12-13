"""AMD Token Lab OpenAI-compatible Tier 3 provider adapter with fail-closed handling."""
from __future__ import annotations

import json
import os
from typing import Any

import httpx

from shield.schemas.events import Decision, EscalationRequest, EscalationResponse
from shield.agent_core.tier3_backend import parse_verdict
from shield.agent_core.tier3_evidence import build_evidence

DEFAULT_TOKENLAB_ENDPOINT = "https://api.tokenlab.amd.com/v1/chat/completions"
# Case-EXACT model id from the live catalog (`GET https://api.tokenlab.amd.com/v1/models`).
# The provider is case-sensitive: "qwen3.8-27b" returns 404 `model_not_found`, so a
# lower-cased default meant every default-configured Tier-3 escalation failed closed to
# `uncertain` (containment upheld, but no adjudication ever happened). Verified against the
# live endpoint 2026-12-10. Do not "normalize" this value.
DEFAULT_TOKENLAB_MODEL = "Qwen3.8-27B"

SYSTEM_PROMPT = """You are a post-containment Tier-3 Security Adjudicator for Xibalba Shield.
You analyze bounded, redacted evidence from an agent process that was contained by Tier-1/Tier-2 security policies on an endpoint.
Your task is to determine whether the action was truly malicious, a benign false positive, or uncertain.

You must respond with ONLY a single valid JSON object adhering strictly to this schema:
{
  "verdict": "release" | "confirm" | "uncertain",
  "reason": "<explanation under 512 characters>"
}

Verdict Definitions:
- "confirm": The action is confirmed malicious, hostile, or unauthorized (e.g., reverse shell, credential extraction, unauthorized file modification, malicious wiper). Containment must be upheld.
- "release": The action is confirmed to be a legitimate, benign developer or build activity that triggered a false positive alarm. Containment can safely be released.
- "uncertain": The intent is ambiguous, evidence is incomplete, or confidence is not high enough. When in doubt, always choose "uncertain" (fail-closed).
"""


def _normalize_endpoint(endpoint: str) -> str:
    ep = endpoint.strip().rstrip("/")
    if not ep:
        return DEFAULT_TOKENLAB_ENDPOINT
    if not ep.endswith("/chat/completions"):
        if ep.endswith("/v1"):
            return f"{ep}/chat/completions"
        return f"{ep}/v1/chat/completions"
    return ep


class TokenLabTier3Backend:
    """Sends bounded evidence to AMD Token Lab OpenAI-compatible chat completions API.

    Adheres to Invariant I5: only bounded, redacted evidence is submitted.
    All network, serialization, schema, or model errors fail closed to 'uncertain'.
    """

    def __init__(
        self,
        endpoint: str = DEFAULT_TOKENLAB_ENDPOINT,
        *,
        api_key: str = "",
        model: str = DEFAULT_TOKENLAB_MODEL,
        timeout_seconds: float = 20.0,
        temperature: float = 0.0,
    ) -> None:
        from shield.transport_security import validate_outbound_url
        self.endpoint = validate_outbound_url(_normalize_endpoint(endpoint), purpose="TokenLab endpoint")
        self.api_key = api_key or os.environ.get("AMD_TOKENLAB_API_KEY", "")
        self.model = model or DEFAULT_TOKENLAB_MODEL
        if timeout_seconds <= 0:
            raise ValueError("positive timeout is required")
        self.timeout_seconds = timeout_seconds
        self.temperature = max(0.0, min(2.0, temperature))

    def adjudicate(self, request: EscalationRequest) -> EscalationResponse:
        try:
            evidence = build_evidence(request)
            user_content = json.dumps(evidence, indent=2)

            headers = {
                "Content-Type": "application/json",
            }
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"

            payload: dict[str, Any] = {
                "model": self.model,
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_content},
                ],
                "temperature": self.temperature,
            }

            response = httpx.post(
                self.endpoint,
                json=payload,
                headers=headers,
                timeout=self.timeout_seconds, verify=True, follow_redirects=False, trust_env=False,
            )

            if response.status_code < 200 or response.status_code >= 300:
                return EscalationResponse(
                    Decision("contain", tier="tier3"),
                    verdict="uncertain",
                    reason=f"http_error_{response.status_code}",
                )

            body = response.json()
            if not isinstance(body, dict):
                raise ValueError("response must be an object")

            choices = body.get("choices")
            if not isinstance(choices, list) or not choices:
                raise ValueError("no choices returned in response")

            first_choice = choices[0]
            if not isinstance(first_choice, dict):
                raise ValueError("choice is not an object")

            message = first_choice.get("message")
            if not isinstance(message, dict):
                raise ValueError("message is not an object")

            content = message.get("content", "")
            if not isinstance(content, str):
                raise ValueError("content is not a string")

            clean_content = content.strip()
            if clean_content.startswith("```"):
                lines = clean_content.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].startswith("```"):
                    lines = lines[:-1]
                clean_content = "\n".join(lines).strip()

            parsed = json.loads(clean_content)
            if not isinstance(parsed, dict):
                raise ValueError("parsed content is not an object")

            verdict = parse_verdict(parsed.get("verdict"))
            reason_raw = parsed.get("reason", "")
            reason = reason_raw if isinstance(reason_raw, str) else str(reason_raw)

            result = EscalationResponse(
                Decision("contain", tier="tier3"),
                verdict=verdict,
                reason=reason[:512],
            )

            process = getattr(request.event, "process", None)
            if process is not None and isinstance(getattr(process, "pid", None), int):
                result.pid = process.pid  # type: ignore[attr-defined]
                start = getattr(process, "start_time", 0)
                cgroup = getattr(process, "cgroup_id", 0)
                result.pid_identity = f"start:{start}:cgroup:{cgroup}"  # type: ignore[attr-defined]

            return result

        except Exception as exc:  # noqa: BLE001 -- provider failure is fail-closed
            return EscalationResponse(
                Decision("contain", tier="tier3"),
                verdict="uncertain",
                reason=f"provider_error: {type(exc).__name__}",
            )
