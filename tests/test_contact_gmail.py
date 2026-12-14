"""Landing contact form relays via the shared Gmail SMTP credential."""
from __future__ import annotations

import json
import threading
import urllib.request
from pathlib import Path

import pytest

from shield.backend.api import run_server


class _FakeSMTP:
    sent = []
    logged_in = None

    def __init__(self, host, port, timeout=None, **_kwargs):
        self.host, self.port = host, port

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def ehlo(self):
        return self

    def starttls(self, context=None):
        return self

    def login(self, username, password):
        type(self).logged_in = (username, password)

    def send_message(self, message):
        type(self).sent.append(message)


def _start(tmp_path: Path):
    server = run_server(
        host="127.0.0.1", port=0, db_path=tmp_path / "shield-contact.db", admin_token="admin_tok"
    )
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_port}"


def test_contact_sends_via_resend_when_key_present(tmp_path, monkeypatch):
    """Free-plan Render has no SMTP egress; Resend HTTPS is the primary path."""
    import io
    import json as _json

    monkeypatch.setenv("RESEND_API_KEY", "re_test_key")
    monkeypatch.setenv("CONTACT_INBOX", "inbox@example.com")
    captured = {}

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

    _real_urlopen = urllib.request.urlopen

    def fake_urlopen(req, timeout=None):
        if not str(getattr(req, "full_url", "")).startswith("https://api.resend.com"):
            return _real_urlopen(req, timeout=timeout)
        captured["url"] = req.full_url
        captured["auth"] = req.headers.get("Authorization")
        captured["body"] = _json.loads(req.data.decode())
        return _Resp(b'{"id":"test-id"}')

    monkeypatch.setattr("shield.backend.email_delivery.urllib.request.urlopen", fake_urlopen)
    server, base = _start(tmp_path)
    try:
        req = urllib.request.Request(
            f"{base}/api/shield/contact",
            data=json.dumps({
                "name": "Jane Visitor", "email": "jane@example.com",
                "organization": "Acme", "message": "Interested in Shield.",
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
        assert captured["url"] == "https://api.resend.com/emails"
        assert captured["auth"] == "Bearer re_test_key"
        assert captured["body"]["to"] == ["inbox@example.com"]
        assert captured["body"]["reply_to"] == "jane@example.com"
        assert "Interested in Shield." in captured["body"]["text"]
    finally:
        server.shutdown()


def test_contact_sends_via_shared_gmail(tmp_path, monkeypatch):
    monkeypatch.delenv("RESEND_API_KEY", raising=False)
    monkeypatch.setenv("SHIELD_SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SHIELD_SMTP_PORT", "587")
    monkeypatch.setenv("SHIELD_SMTP_FROM", "shared@gmail.example")
    monkeypatch.setenv("SHIELD_SMTP_USERNAME", "shared@gmail.example")
    monkeypatch.setenv("SHIELD_SMTP_PASSWORD", "app-password")
    monkeypatch.setenv("CONTACT_INBOX", "inbox@example.com")
    _FakeSMTP.sent, _FakeSMTP.logged_in = [], None
    monkeypatch.setattr("shield.backend.email_delivery.smtplib.SMTP", _FakeSMTP)

    server, base = _start(tmp_path)
    try:
        req = urllib.request.Request(
            f"{base}/api/shield/contact",
            data=json.dumps({
                "name": "Jane Visitor", "email": "jane@example.com",
                "organization": "Acme", "scope": "Endpoint Agent Deployment",
                "message": "Interested in Shield.",
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            assert resp.status == 200
            assert json.loads(resp.read().decode())["ok"] is True
        assert _FakeSMTP.logged_in == ("shared@gmail.example", "app-password")
        assert len(_FakeSMTP.sent) == 1
        msg = _FakeSMTP.sent[0]
        assert msg["To"] == "inbox@example.com"
        assert "Interested in Shield." in msg.get_content()
    finally:
        server.shutdown()


def test_contact_rejects_invalid_and_honeypot(tmp_path, monkeypatch):
    monkeypatch.setenv("SHIELD_SMTP_HOST", "smtp.gmail.com")
    monkeypatch.setenv("SHIELD_SMTP_FROM", "shared@gmail.example")
    server, base = _start(tmp_path)
    try:
        bad = urllib.request.Request(
            f"{base}/api/shield/contact",
            data=json.dumps({"name": "", "email": "nope", "message": ""}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with pytest.raises(urllib.error.HTTPError) as caught:
            urllib.request.urlopen(bad)
        assert caught.value.code == 400

        honey = urllib.request.Request(
            f"{base}/api/shield/contact",
            data=json.dumps({"name": "Bot", "email": "b@example.com", "message": "x", "website": "http://x"}).encode(),
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(honey) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
