"""INTEGRITY_OTLP_ENDPOINT pins the OTLP collector the exporter's telemetry
client exports to. Unset, the SDK keeps deriving <oracle host>:4317 -- which
stalls against a remote Oracle that has no OTLP port.
"""

from __future__ import annotations

import pytest

from shield.integrity_exporter import exporter as exporter_module


class _CapturingClient:
    last_kwargs: dict = {}

    def __init__(self, *args, **kwargs):
        type(self).last_kwargs = kwargs


@pytest.fixture()
def capturing_client(monkeypatch):
    monkeypatch.setattr(exporter_module, "IntegrityClient", _CapturingClient)
    _CapturingClient.last_kwargs = {}
    return _CapturingClient


def test_otlp_endpoint_env_is_passed_to_the_sdk_client(capturing_client, monkeypatch, tmp_path):
    monkeypatch.setenv("INTEGRITY_OTLP_ENDPOINT", "127.0.0.1:4317")
    exporter_module.IntegrityExporter(
        bcc_middleware_url="http://127.0.0.1:9",
        oracle_url="https://integrity-oracle-7klo.onrender.com",
        spool_db_path=tmp_path / "spool.db",
        agent_label=f"otlp-test-{tmp_path.name}",
    )
    assert capturing_client.last_kwargs["otlp_endpoint"] == "127.0.0.1:4317"


def test_unset_otlp_endpoint_keeps_the_sdk_derived_default(capturing_client, monkeypatch, tmp_path):
    monkeypatch.delenv("INTEGRITY_OTLP_ENDPOINT", raising=False)
    exporter_module.IntegrityExporter(
        bcc_middleware_url="http://127.0.0.1:9",
        oracle_url="https://integrity-oracle-7klo.onrender.com",
        spool_db_path=tmp_path / "spool.db",
        agent_label=f"otlp-test-{tmp_path.name}",
    )
    assert capturing_client.last_kwargs["otlp_endpoint"] is None
