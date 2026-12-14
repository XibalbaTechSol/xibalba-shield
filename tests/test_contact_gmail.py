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


def test_contact_sends_via_shared_gmail(tmp_path, monkeypatch):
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
