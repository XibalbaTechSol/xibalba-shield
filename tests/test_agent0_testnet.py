"""Agent0 registry/talk honesty: demo-only fixtures, labeled; production
returns empty/None/unavailable and never projects a token onto devices."""
import pytest
from shield.backend.api import (
    _search_agent0_testnet,
    _get_agent0_passport,
    _handle_agent0_talk,
    _enrich_device,
)


@pytest.fixture()
def demo_mode(monkeypatch):
    monkeypatch.setenv("SHIELD_DEMO_MODE", "1")
    monkeypatch.delenv("SHIELD_REAL_TELEMETRY_ONLY", raising=False)


@pytest.fixture()
def production(monkeypatch):
    monkeypatch.delenv("SHIELD_DEMO_MODE", raising=False)
    monkeypatch.delenv("SHIELD_REAL_TELEMETRY_ONLY", raising=False)


def test_agent0_registry_is_demo_only_and_labeled(demo_mode):
    passport = _get_agent0_passport(token_id=10774, chain_id=84532)
    assert passport["token_id"] == 10774
    assert passport["source"] == "demo"
    assert passport["synthetic"] is True
    assert passport["verified"] is False
    # A miss is a miss, never the first registry entry.
    assert _get_agent0_passport(token_id=999999, chain_id=84532) is None


def test_agent0_registry_unavailable_in_production(production):
    assert _get_agent0_passport(token_id=10774, chain_id=84532) is None
    assert _search_agent0_testnet() == []


def test_search_agent0_testnet_filters_in_demo(demo_mode):
    all_agents = _search_agent0_testnet()
    assert len(all_agents) >= 4
    assert all(a["source"] == "demo" and a["synthetic"] is True and a["verified"] is False for a in all_agents)
    base_agents = _search_agent0_testnet(chain_id=84532)
    assert any(a["token_id"] == 10774 for a in base_agents)
    assert all(a["chain_id"] == 84532 for a in base_agents)
    agy_results = _search_agent0_testnet(query="antigravity")
    assert len(agy_results) == 1
    assert agy_results[0]["token_id"] == 10774
    ebpf_results = _search_agent0_testnet(capability="ebpf_enforcement")
    assert len(ebpf_results) >= 2


def test_handle_agent0_talk_unavailable_in_production(production):
    turn = _handle_agent0_talk(message="Audit policy confinement", new_conversation=True, token_id=10774)
    assert turn["status"] == "unavailable"
    assert turn["source"] == "unavailable" and turn["synthetic"] is False
    assert "Policy confinement verified" not in turn["response"]
    data = turn["parts"][1]["data"]
    assert data["token_id"] is None
    assert data["ebpf_sensor"] is None
    assert data["zero_boundary_escape"] is None
    assert data["opa_verdict"] is None
    assert data["verified"] is False


def test_handle_agent0_talk_simulated_in_demo(demo_mode):
    turn1 = _handle_agent0_talk(message="Audit policy confinement", new_conversation=True, token_id=10774)
    assert turn1["status"] == "simulated"
    assert turn1["source"] == "simulated" and turn1["synthetic"] is True
    assert "DEMO" in turn1["response"]
    ctx = turn1["context_id"]
    turn2 = _handle_agent0_talk(message="again", context_id=ctx, token_id=10774)
    assert turn2["context_id"] == ctx


def test_device_enrichment_never_projects_agent0_passport(production):
    dev = {"device_id": "endpoint-1", "tenant_id": "test-tenant"}
    enriched = _enrich_device(dev)
    assert enriched["agent0_token_id"] is None
    assert enriched["agent0_chain_id"] is None
    assert enriched["actor_wallet"] is None
    assert enriched["agent0_tx_url"] is None
    assert enriched["agent0_verified"] is False
    assert enriched["did"] is None and enriched["agent_id"] is None
    assert enriched["mac_address"] is None and enriched["ip_address"] is None
    assert enriched["machine_id"] is None and enriched["kernel_version"] is None
    assert enriched["ebpf_sensor"] is None
    assert enriched["status"] != "protected"
