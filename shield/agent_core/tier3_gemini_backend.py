"""Google Gemini Tier 3 post-containment provider adapter with fail-closed handling."""
from __future__ import annotations

import json
import os
from typing import Any

import httpx

from shield.schemas.events import Decision, EscalationRequest, EscalationResponse
from shield.agent_core.tier3_backend import parse_verdict
from shield.agent_core.tier3_evidence import build_evidence

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"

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


class GeminiTier3Backend:
    """Sends bounded evidence to Google Gemini generateContent API.

    Adheres to Invariant I5: only bounded, redacted evidence is submitted.
    All network, serialization, schema, or model errors fail closed to 'uncertain'.
    """

    def __init__(
        self,
        *,
        api_key: str = "",
        model: str = DEFAULT_GEMINI_MODEL,
        timeout_seconds: float = 20.0,
    ) -> None:
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY", "")
        self.model = model or DEFAULT_GEMINI_MODEL
        if timeout_seconds <= 0:
            raise ValueError("positive timeout is required")
        self.timeout_seconds = timeout_seconds

    def adjudicate(self, request: EscalationRequest) -> EscalationResponse:
        try:
            if not self.api_key:
                return EscalationResponse(
                    Decision("contain", tier="tier3"),
                    verdict="uncertain",
                    reason="gemini_api_key_missing",
                )

            evidence = build_evidence(request)
            user_content = json.dumps(evidence, indent=2)

            url = (
                f"https://generativelanguage.googleapis.com/v1beta/models/"
                f"{self.model}:generateContent?key={self.api_key}"
            )

            payload: dict[str, Any] = {
                "systemInstruction": {
                    "parts": [{"text": SYSTEM_PROMPT}]
                },
                "contents": [
                    {
                        "role": "user",
                        "parts": [{"text": user_content}],
                    }
                ],
                "generationConfig": {
                    "temperature": 0.0,
                    "responseMimeType": "application/json",
                },
            }

            response = httpx.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
                timeout=self.timeout_seconds,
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

            candidates = body.get("candidates")
            if not isinstance(candidates, list) or not candidates:
                raise ValueError("no candidates returned")

            first_cand = candidates[0]
            content_obj = first_cand.get("content", {})
            parts = content_obj.get("parts", [])
            if not parts or not isinstance(parts, list):
                raise ValueError("no parts in candidate content")

            text = parts[0].get("text", "")
            if not isinstance(text, str):
                raise ValueError("part text is not string")

            clean_text = text.strip()
            if clean_text.startswith("```"):
                lines = clean_text.splitlines()
                if lines and lines[0].startswith("```"):
                    lines = lines[1:]
                if lines and lines[-1].startswith("```"):
                    lines = lines[:-1]
                clean_text = "\n".join(lines).strip()

            parsed = json.loads(clean_text)
            if not isinstance(parsed, dict):
                raise ValueError("parsed text is not an object")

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
