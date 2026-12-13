"""Fail-closed outbound transport policy for Shield data transfers.

Single choke point for every HTTP(S) egress that can carry credentials,
signed envelopes, decision/telemetry payloads, or policy:

- HTTPS is required for every non-loopback destination. Plain HTTP is
  tolerated only to a literal loopback host (``127.0.0.0/8``, ``::1``,
  ``localhost``) for local development / on-device sidecars, and not even
  then in production (``SHIELD_ENV=prod|production`` or
  ``SHIELD_REQUIRE_HTTPS=1``) unless the operator explicitly sets
  ``SHIELD_ALLOW_LOOPBACK_HTTP=1`` (e.g. a loopback OPA sidecar behind a
  TLS-terminating proxy). ``SHIELD_ALLOW_INSECURE_HTTP=1`` is the explicit,
  auditable escape hatch for a private-network dev deployment; it never
  applies in production.
- URLs with embedded credentials (``https://user:pass@host``), fragments,
  or secret-bearing query parameters (``?token=...``) are rejected:
  credentials belong in headers, never in URLs that leak into logs,
  history, and referrers.
- Redirects are refused by :func:`secure_urlopen`. ``urllib`` would
  otherwise follow a 30x to a different origin (or an https->http
  downgrade) while re-sending the original headers, including
  ``Authorization``. API clients must be configured with the final URL.
- TLS verification is never disabled here; HTTPS uses the system trust
  store (or a caller-supplied verified context for mTLS/private CA).

Host checks parse the URL properly -- a string-prefix check such as
``url.startswith("http://127.0.0.1")`` is bypassed by
``http://127.0.0.1.evil.example`` and ``http://127.0.0.1@evil.example``.
"""

from __future__ import annotations

import ipaddress
import os
import re
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping

SECRET_QUERY_PARAMS = frozenset({
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey",
    "secret", "client_secret", "password", "passwd", "auth", "authorization",
    "key", "private_key", "session", "cookie", "device_token", "admin_token",
    "redemption_secret", "code_verifier",
})

_TRUTHY = frozenset({"1", "true", "yes", "on"})


class InsecureTransportError(ValueError):
    """Raised when an outbound URL violates the transport policy."""


def _truthy(env: Mapping[str, str], name: str) -> bool:
    return (env.get(name) or "").strip().lower() in _TRUTHY


def is_production(env: Mapping[str, str] | None = None) -> bool:
    source = os.environ if env is None else env
    env_name = (source.get("SHIELD_ENV") or source.get("SHIELD_ENVIRONMENT") or "").strip().lower()
    return env_name in {"prod", "production"} or _truthy(source, "SHIELD_REQUIRE_HTTPS")


def is_loopback_host(hostname: str | None) -> bool:
    if not hostname:
        return False
    host = hostname.strip().strip("[]").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_outbound_url(
    url: str,
    *,
    purpose: str = "outbound request",
    allow_loopback_http: bool = True,
    env: Mapping[str, str] | None = None,
) -> str:
    """Return ``url`` unchanged if it satisfies the transport policy.

    Raises :class:`InsecureTransportError` otherwise. Callers should
    validate at construction/configuration time *and* rely on
    :func:`secure_urlopen` re-validating the final request URL.
    """
    source = os.environ if env is None else env
    if not isinstance(url, str) or not url.strip():
        raise InsecureTransportError(f"{purpose}: URL is required")
    candidate = url.strip()
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise InsecureTransportError(f"{purpose}: URL must be an absolute http(s) URL with a host")
    if parsed.username or parsed.password:
        raise InsecureTransportError(f"{purpose}: URL must not embed credentials; use an Authorization header")
    if parsed.fragment:
        raise InsecureTransportError(f"{purpose}: URL must not contain a fragment")
    query_keys = {k.lower() for k, _ in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)}
    leaked = sorted(query_keys & SECRET_QUERY_PARAMS)
    if leaked:
        raise InsecureTransportError(
            f"{purpose}: secret query parameter(s) {', '.join(leaked)} must not ride in a URL; use a header/body"
        )
    if parsed.scheme == "https":
        return candidate
    # Plain HTTP from here.
    if is_loopback_host(parsed.hostname):
        if not allow_loopback_http:
            raise InsecureTransportError(f"{purpose}: HTTPS is required (loopback HTTP not allowed here)")
        if is_production(source) and not _truthy(source, "SHIELD_ALLOW_LOOPBACK_HTTP"):
            raise InsecureTransportError(
                f"{purpose}: plain HTTP is refused in production; use HTTPS or set "
                "SHIELD_ALLOW_LOOPBACK_HTTP=1 for an on-host sidecar"
            )
        return candidate
    if not is_production(source) and _truthy(source, "SHIELD_ALLOW_INSECURE_HTTP"):
        return candidate
    raise InsecureTransportError(
        f"{purpose}: HTTPS is required for non-loopback destinations (got http://{parsed.hostname})"
    )


def validate_public_https_url(url: str, *, purpose: str = "webhook") -> str:
    """HTTPS-only validation for operator-configured public endpoints.

    Used where the destination is not an on-device sidecar (SIEM/SOAR
    webhooks, integration probes): loopback/private HTTP is never a
    legitimate production target and accepting it invites SSRF.
    Loopback HTTP remains allowed outside production for local tests/dev
    receivers, via the shared policy.
    """
    return validate_outbound_url(url, purpose=purpose, allow_loopback_http=True)


_SECRET_IN_TEXT = re.compile(
    r"(?i)\b(token|access_token|refresh_token|api[_-]?key|secret|password|passwd|"
    r"authorization|client_secret|device_token|admin_token|redemption_secret|code)"
    r"(\s*[:=]\s*|\s+)([^\s&\"',;]+)"
)
_BEARER_IN_TEXT = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")


def redact_secrets_in_text(text: str) -> str:
    """Best-effort secret redaction for log lines / error messages.

    Covers ``key=value`` / ``key: value`` pairs (including URL query
    strings in access logs) and bearer tokens. Never use this as the only
    control -- secrets should not reach logs at all -- but access-log
    request lines can contain OAuth codes and reset tokens supplied by
    clients, so they are scrubbed before writing.
    """
    out = _BEARER_IN_TEXT.sub("Bearer [REDACTED]", str(text))
    return _SECRET_IN_TEXT.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", out)


def redact_url(url: str) -> str:
    """URL safe for logs: credentials and secret query values removed."""
    try:
        parsed = urllib.parse.urlparse(str(url))
    except ValueError:
        return "[unparseable-url]"
    if not parsed.netloc:
        return redact_secrets_in_text(str(url))
    host = parsed.hostname or ""
    netloc = f"[{host}]" if ":" in host else host
    if parsed.port:
        netloc = f"{netloc}:{parsed.port}"
    query = urllib.parse.urlencode([
        (k, "[REDACTED]" if k.lower() in SECRET_QUERY_PARAMS else v)
        for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=True)
    ])
    return urllib.parse.urlunparse((parsed.scheme, netloc, parsed.path, "", query, ""))


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects instead of re-sending headers to a new origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN202
        raise urllib.error.HTTPError(
            req.full_url, code,
            f"redirect to {redact_url(newurl)} refused (configure the final HTTPS URL)",
            headers, fp,
        )


def secure_urlopen(request: Any, *, timeout: float, context: ssl.SSLContext | None = None,
                   purpose: str = "outbound request") -> Any:
    """``urlopen`` with transport-policy validation and no redirects.

    Accepts a ``urllib.request.Request`` (or a URL string). TLS
    verification stays on: ``context`` must be a verified context (see
    ``shield.config.tls.build_client_context``) or ``None`` for the
    system trust store.
    """
    url = request.full_url if hasattr(request, "full_url") else str(request)
    validate_outbound_url(url, purpose=purpose)
    # Env proxies (HTTP_PROXY etc.) must not silently receive credential-
    # bearing requests or bypass the URL policy; only an explicit
    # SHIELD_OUTBOUND_PROXY is honored.
    proxy = os.environ.get("SHIELD_OUTBOUND_PROXY", "").strip()
    handlers: list[Any] = [_NoRedirectHandler(),
                           urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {})]
    if context is not None:
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    return opener.open(request, timeout=timeout)


def is_loopback_origin(origin: str | None) -> bool:
    """True for an ``Origin`` header naming a loopback http(s) origin."""
    if not origin:
        return False
    parsed = urllib.parse.urlparse(origin.strip())
    return parsed.scheme in {"http", "https"} and is_loopback_host(parsed.hostname)


__all__ = [
    "InsecureTransportError",
    "SECRET_QUERY_PARAMS",
    "is_loopback_host",
    "is_loopback_origin",
    "is_production",
    "redact_secrets_in_text",
    "redact_url",
    "secure_urlopen",
    "validate_outbound_url",
    "validate_public_https_url",
]
