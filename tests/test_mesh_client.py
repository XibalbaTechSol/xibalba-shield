"""Phase 3 tests: best-effort mesh client and bounded contribution outbox."""

from __future__ import annotations

import json
import os
import stat
from urllib.error import URLError

import pytest

from shield.immunity import fsutil
from shield.immunity.client import MeshClient, MeshClientConfig, MeshClientError, MeshOutbox
from tests.mesh_test_support import antibody, bundle


class _Response:
    def __init__(self, status: int, payload):
        self.status = status
        self._raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.closed = False

    def read(self) -> bytes:
        return self._raw

    def close(self) -> None:
        self.closed = True


def _opener(status: int = 200, payload=None, error: Exception | None = None, calls: list | None = None):
    calls = calls if calls is not None else []

    def opener(request, timeout):
        calls.append((request, timeout))
        if error is not None:
            raise error
        return _Response(status, {} if payload is None else payload)

    return opener, calls


def _config(**overrides) -> MeshClientConfig:
    base = {
        "backend_url": "http://127.0.0.1:9",
        "tenant_id": "tenant-a",
        "device_id": "dev-a",
        "device_token": "tok",
        "timeout_seconds": 2.0,
    }
    base.update(overrides)
    return MeshClientConfig(**base)


def test_fetch_latest_returns_the_bundle():
    opener, calls = _opener(200, {"bundle": bundle().to_dict()})
    fetched = MeshClient(_config(), opener=opener).fetch_latest()
    assert fetched == bundle()
    request, timeout = calls[0]
    assert "/api/shield/mesh/bundles/latest" in request.full_url
    assert "tenant_id=tenant-a" in request.full_url
    assert "device_id=dev-a" in request.full_url
    assert request.get_header("Authorization") == "Bearer tok"
    assert timeout == 2.0


def test_fetch_latest_returns_none_on_404():
    opener, _calls = _opener(404, {})
    assert MeshClient(_config(), opener=opener).fetch_latest() is None


def test_fetch_latest_raises_on_server_error():
    opener, _calls = _opener(500, {})
    with pytest.raises(MeshClientError, match="HTTP 500"):
        MeshClient(_config(), opener=opener).fetch_latest()


def test_fetch_latest_raises_on_transport_error():
    opener, _calls = _opener(error=URLError("down"))
    with pytest.raises(MeshClientError, match="transport"):
        MeshClient(_config(), opener=opener).fetch_latest()


def test_contribute_posts_tenant_device_and_antibody():
    opener, calls = _opener(201, {"ok": True, "stored": True})
    record = antibody()
    payload = MeshClient(_config(), opener=opener).contribute(record)
    assert payload["stored"] is True
    body = json.loads(calls[0][0].data)
    assert body["tenant_id"] == "tenant-a"
    assert body["device_id"] == "dev-a"
    assert body["antibody"]["reporter_id"] == record.reporter_id


def test_contribute_raises_on_rejection():
    opener, _calls = _opener(400, {"error": "bad"})
    with pytest.raises(MeshClientError, match="HTTP 400"):
        MeshClient(_config(), opener=opener).contribute(antibody())


def test_contribute_or_spool_never_raises_on_transport_failure(tmp_path):
    opener, _calls = _opener(error=URLError("down"))
    outbox = MeshOutbox(tmp_path / "outbox.jsonl")
    outcome = MeshClient(_config(), opener=opener).contribute_or_spool(antibody(), outbox)
    assert outcome == "spooled"
    assert outbox.pending_count() == 1


def test_outbox_is_bounded_and_counts_drops(tmp_path):
    outbox = MeshOutbox(tmp_path / "outbox.jsonl", max_entries=2)
    for index in range(3):
        outbox.append(antibody(nonce=f"nonce-{index}"))
    assert outbox.pending_count() == 2
    assert outbox.dropped_total == 1


def test_outbox_is_durable_across_instances(tmp_path):
    path = tmp_path / "outbox.jsonl"
    MeshOutbox(path).append(antibody(nonce="nonce-1"))
    assert MeshOutbox(path).pending_count() == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX mode bits")
def test_outbox_file_is_private_on_posix(tmp_path):
    path = tmp_path / "outbox.jsonl"
    MeshOutbox(path).append(antibody(nonce="nonce-1"))
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_outbox_write_survives_a_rejecting_chmod(tmp_path, monkeypatch):
    def deny(*_args, **_kwargs):
        raise OSError("mode bits are not supported here")

    monkeypatch.setattr(fsutil.os, "chmod", deny)
    path = tmp_path / "outbox.jsonl"
    MeshOutbox(path).append(antibody(nonce="nonce-1"))
    assert MeshOutbox(path).pending_count() == 1


def test_outbox_flush_sends_and_retains_failures(tmp_path):
    outbox = MeshOutbox(tmp_path / "outbox.jsonl")
    outbox.append(antibody(nonce="nonce-1"))
    outbox.append(antibody(nonce="nonce-2"))

    sent: list[str] = []

    def send(record):
        if record.nonce == "nonce-2":
            raise MeshClientError("still down")
        sent.append(record.nonce)

    result = outbox.flush(send)
    assert sent == ["nonce-1"]
    assert result == {"sent": 1, "failed": 1, "remaining": 1}
    assert outbox.pending_count() == 1
