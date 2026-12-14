import json
import os
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage


class EmailDeliveryError(RuntimeError):
    pass


def _send_via_resend(to_email: str, subject: str, body: str, *, reply_to: str, api_key: str) -> None:
    """HTTPS delivery via Resend.

    Render free-plan services have no outbound SMTP egress (Errno 101), but
    HTTPS works; this shared Resend account is the contact relay everywhere.
    Sandbox mode delivers only to the account owner's address.
    """
    payload = {
        "from": os.environ.get("RESEND_FROM", "onboarding@resend.dev").strip(),
        "to": [to_email],
        "subject": subject,
        "text": body,
    }
    if reply_to:
        payload["reply_to"] = reply_to
    req = urllib.request.Request(
        "https://api.resend.com/emails",
        data=json.dumps(payload).encode(),
        method="POST",
        headers={
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "User-Agent": "xibalba-contact-relay/1.0",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", "replace")[:200]
        raise EmailDeliveryError(f"Resend delivery failed (HTTP {exc.code}): {detail}") from exc
    except (OSError, urllib.error.URLError) as exc:
        raise EmailDeliveryError(f"Resend delivery failed: {exc}") from exc


def send_email(to_email: str, subject: str, body: str, *, reply_to: str = "") -> None:
    api_key = os.environ.get("RESEND_API_KEY", "").strip()
    if api_key:
        _send_via_resend(to_email, subject, body, reply_to=reply_to, api_key=api_key)
        return
    host = os.environ.get("SHIELD_SMTP_HOST", "").strip()
    sender = os.environ.get("SHIELD_SMTP_FROM", "").strip()
    if not host or not sender:
        raise EmailDeliveryError("SHIELD_SMTP_HOST and SHIELD_SMTP_FROM are required")
    try:
        port = int(os.environ.get("SHIELD_SMTP_PORT", "587"))
    except ValueError as exc:
        raise EmailDeliveryError("SHIELD_SMTP_PORT must be an integer") from exc
    username = os.environ.get("SHIELD_SMTP_USERNAME", "").strip()
    password = os.environ.get("SHIELD_SMTP_PASSWORD", "")
    if bool(username) != bool(password):
        raise EmailDeliveryError("SHIELD_SMTP_USERNAME and SHIELD_SMTP_PASSWORD must be configured together")

    message = EmailMessage()
    message["From"] = sender
    message["To"] = to_email
    if reply_to:
        message["Reply-To"] = reply_to
    message["Subject"] = subject
    message.set_content(body)
    try:
        context = ssl.create_default_context()
        smtp_cls = smtplib.SMTP_SSL if port == 465 else smtplib.SMTP
        with smtp_cls(host, port, timeout=15, **({"context": context} if port == 465 else {})) as client:
            client.ehlo()
            if port != 465:
                client.starttls(context=context)  # raises if server offers no TLS: fail closed
                client.ehlo()
            if username:
                client.login(username, password)
            client.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        raise EmailDeliveryError(f"SMTP delivery failed: {exc}") from exc
