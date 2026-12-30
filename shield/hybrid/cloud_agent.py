"""shield.cloud — cloud agent harness that verifies shield.local escalations.

Receives signed, redacted A2A escalation envelopes over HTTPS (stdlib HTTP
server; TLS via ssl context config), verifies signature + replay + trusted
sender, reasons via a pluggable model (default deterministic verifier that
cross-checks the local label against the redacted evidence), and returns a
signed adjudication envelope. Advisory only; consequential actions still
require the human loop, and a pack deny is never overridden.
"""
from __future__ import annotations

import json
import ssl
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Protocol
from urllib.request import Request

from integrity_sdk.did import Keypair

from ..transport_security import secure_urlopen, validate_outbound_url
from ..a2a import (TASK_ADJUDICATION, NonceReplayStore, build_agent_card,
                   did_for_keypair, sign_a2a_envelope, verify_a2a_envelope)
from .types import Recommendation, canonical_json, sha256_hex


class CloudModel(Protocol):
    model_id: str
    def reason(self, evidence: dict[str, Any]) -> Recommendation: ...


class DeterministicVerifier:
    """Cross-checks local label vs evidence; NOT a frontier model.

    Labeled honestly in model_id. Swap in HttpCloudModel for a real
    cloud reasoning model; the envelope/receipt contract is identical.
    """

    model_id = "shield.cloud.deterministic-verifier.v1 (not a frontier model)"

    def reason(self, evidence: dict[str, Any]) -> Recommendation:
        c = evidence.get("classification", {})
        label, conf = str(c.get("label", "UNKNOWN")), float(c.get("confidence", 0.0))
        signals = set(c.get("signals", ()))
        event_id = str(evidence.get("event_id", ""))
        if evidence.get("pack_decision") == "deny":
            return Recommendation(event_id, "deny", 0.99,
                                  "policy pack denied; advisory layer cannot override", True, self.model_id)
        strong = {"reverse_shell", "pipe_to_shell", "credential_access",
                  "destructive_mutation", "double_extension"}
        if signals & strong and conf >= 0.85:
            return Recommendation(event_id, "deny", min(0.98, conf + 0.02),
                                  f"evidence corroborates {label}: {sorted(signals & strong)}",
                                  True, self.model_id)
        if label == "BENIGN" and conf >= 0.85:
            return Recommendation(event_id, "allow", conf, "evidence corroborates benign label",
                                  True, self.model_id)
        if label in {"MALICIOUS_COMMAND", "MALICIOUS_AGENT_ACTION", "COMPROMISED_FILE",
                     "IDENTITY_EXFILTRATION", "DANGEROUS_MUTATION"}:
            return Recommendation(event_id, "escalate_to_human", conf,
                                  f"{label} not corroborated strongly enough to deny outright; human decides",
                                  False, self.model_id)
        return Recommendation(event_id, "escalate_to_human", max(conf, 0.5),
                              "uncertain classification; human in the loop", False, self.model_id)


class HttpCloudModel:
    """Adapter for a real cloud reasoning model endpoint (HTTPS)."""

    def __init__(self, endpoint: str, *, model_id: str = "shield.cloud.model.http", timeout: float = 15.0):
        validate_outbound_url(endpoint, purpose="cloud model endpoint")
        self.endpoint, self.model_id, self.timeout = endpoint, model_id, timeout

    def reason(self, evidence: dict[str, Any]) -> Recommendation:
        body = json.dumps({"evidence": evidence}).encode()
        req = Request(self.endpoint, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with secure_urlopen(req, timeout=self.timeout, purpose='cloud model endpoint') as resp:
            p = json.loads(resp.read().decode())
        verdict = str(p["verdict"])
        if verdict not in {"allow", "deny", "escalate_to_human"}:
            raise ValueError(f"invalid cloud verdict {verdict!r}")
        return Recommendation(str(evidence.get("event_id", "")), verdict, float(p["confidence"]),
                              str(p.get("rationale", "")), bool(p.get("agreed_with_local", False)),
                              self.model_id)


@dataclass
class ReceiptLog:
    """Hash-chained signed-receipt journal (JSONL). Each entry binds the
    previous entry hash; verification recomputes the chain."""

    path: Path | None = None
    _prev: str = "0" * 64
    entries: list[dict[str, Any]] = field(default_factory=list)

    def append(self, record: dict[str, Any]) -> dict[str, Any]:
        entry = {**record, "prev_hash": self._prev}
        entry["entry_hash"] = sha256_hex(canonical_json(entry))
        self._prev = entry["entry_hash"]
        self.entries.append(entry)
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
        return entry

    def verify_chain(self) -> bool:
        prev = "0" * 64
        for entry in self.entries:
            if entry.get("prev_hash") != prev:
                return False
            body = {k: v for k, v in entry.items() if k != "entry_hash"}
            if sha256_hex(canonical_json(body)) != entry.get("entry_hash"):
                return False
            prev = entry["entry_hash"]
        return True


class ShieldCloudAgent:
    name = "shield.cloud"

    def __init__(self, *, keypair: Keypair | None = None, model: CloudModel | None = None,
                 trusted_local_keys: dict[str, str] | None = None,
                 receipt_log: ReceiptLog | None = None):
        self.keypair = keypair or Keypair.generate()
        self.did = did_for_keypair(self.keypair)
        self.model = model or DeterministicVerifier()
        self.trusted_local_keys = trusted_local_keys or {}
        self.replay_store = NonceReplayStore(":memory:")
        self.receipts = receipt_log or ReceiptLog()

    def agent_card(self, endpoint_url: str = "https://localhost/shield.cloud") -> dict[str, Any]:
        return build_agent_card(agent_id=self.name, name=self.name,
                                description="Cloud verification harness for shield.local escalations (advisory)",
                                did=self.did, endpoint_url=endpoint_url,
                                public_key_multibase=self.keypair.public_key_multibase(),
                                capabilities=("verify", "recommend"))

    def handle_envelope(self, envelope: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        """Verify, reason, sign recommendation. Returns (http_status, body)."""
        if not self.trusted_local_keys:
            # Fail closed: an unconfigured trust map must never degrade to
            # "accept any validly signed envelope" (verify_a2a_envelope treats
            # trusted_sender_keys=None as unpinned).
            return 401, {"error": "cloud trust not configured",
                         "reason": "no trusted local keys configured; refusing envelope (fail-closed)"}
        result = verify_a2a_envelope(
            envelope, expected_recipient_did=self.did,
            trusted_sender_keys=self.trusted_local_keys or None,
            replay_store=self.replay_store)
        if not result.verified:
            return 401, {"error": "envelope verification failed", "reason": result.reason}
        payload = envelope.get("payload", {})
        evidence = dict(payload.get("evidence", {}))
        evidence["event_id"] = payload.get("event_id", "")
        try:
            rec = self.model.reason(evidence)
        except Exception as exc:  # fail safe: human decides
            rec = Recommendation(str(payload.get("event_id", "")), "escalate_to_human", 0.0,
                                 f"cloud model failure ({type(exc).__name__}); human decides",
                                 False, self.model.model_id)
        adjudication = {
            "event_id": rec.event_id,
            "verdict": rec.adjudication_verdict(),
            "reason": rec.rationale,
            "recommendation": rec.to_dict(),
            "advisory_only": True,
        }
        signed = sign_a2a_envelope(keypair=self.keypair, recipient_did=str(envelope["sender_did"]),
                                   task_type=TASK_ADJUDICATION, payload=adjudication)
        receipt = self.receipts.append({
            "schema": "shield.hybrid.cloud-receipt.v1",
            "event_id": rec.event_id, "verdict": rec.verdict,
            "confidence": rec.confidence, "model_id": rec.model_id,
            "envelope_hash": sha256_hex(canonical_json(envelope)),
            "recommendation_hash": sha256_hex(canonical_json(signed)),
            "sender_did": envelope["sender_did"], "cloud_did": self.did,
        })
        return 200, {"envelope": signed, "receipt": receipt}

    # --- HTTPS A2A server (stdlib; TLS-ready) ------------------------------
    def make_server(self, host: str = "127.0.0.1", port: int = 0,
                    ssl_context: ssl.SSLContext | None = None) -> ThreadingHTTPServer:
        from ..transport_security import is_loopback_host
        if ssl_context is None and not is_loopback_host(host):
            raise ValueError("shield.cloud server requires TLS (ssl_context) for non-loopback binds")
        agent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):  # quiet
                pass

            def _send(self, status: int, body: dict[str, Any]) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.path == "/.well-known/agent.json":
                    host_hdr = self.headers.get("Host", f"{host}:{port}")
                    scheme = "https" if ssl_context else "http"
                    self._send(200, agent.agent_card(f"{scheme}://{host_hdr}"))
                elif self.path in ("/healthz", "/health"):
                    self._send(200, {"ok": True, "agent": agent.name, "did": agent.did})
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                if self.path != "/api/a2a/messages":
                    return self._send(404, {"error": "not found"})
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                    if length <= 0 or length > 1_000_000:
                        return self._send(413, {"error": "envelope too large"})
                    envelope = json.loads(self.rfile.read(length).decode())
                except Exception:
                    return self._send(400, {"error": "invalid JSON"})
                status, body = agent.handle_envelope(envelope)
                self._send(status, body)

        server = ThreadingHTTPServer((host, port), Handler)
        if ssl_context is not None:
            server.socket = ssl_context.wrap_socket(server.socket, server_side=True)
        return server

    def serve_in_thread(self, host: str = "127.0.0.1", port: int = 0,
                        ssl_context: ssl.SSLContext | None = None) -> tuple[ThreadingHTTPServer, str]:
        server = self.make_server(host, port, ssl_context)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        scheme = "https" if ssl_context else "http"
        return server, f"{scheme}://{host}:{server.server_address[1]}"


def post_envelope(base_url: str, envelope: dict[str, Any], *, timeout: float = 10.0) -> tuple[int, dict[str, Any]]:
    """shield.local -> shield.cloud HTTPS A2A POST helper."""
    validate_outbound_url(base_url, purpose="shield.cloud base URL")
    req = Request(f"{base_url.rstrip('/')}/api/a2a/messages",
                  data=json.dumps(envelope).encode(),
                  headers={"Content-Type": "application/json"}, method="POST")
    try:
        with secure_urlopen(req, timeout=timeout, purpose='shield.cloud A2A post') as resp:
            return resp.status, json.loads(resp.read().decode())
    except Exception as exc:
        body = getattr(exc, "read", None)
        if body is not None:
            try:
                return exc.code, json.loads(body().decode())  # type: ignore[attr-defined]
            except Exception:
                pass
        raise
