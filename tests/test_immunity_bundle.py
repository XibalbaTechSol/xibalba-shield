"""Phase 3 tests: bundle verification, cache swap/rollback, and descriptor matching."""

from __future__ import annotations

import os
import stat
from dataclasses import replace
from datetime import datetime, timezone

import pytest

from shield.immunity import fsutil
from shield.immunity.bundle import (
    BundleCache,
    descriptor_similarity,
    match_descriptor,
    verify_bundle,
    verify_bundle_document,
)
from shield.immunity.fsutil import atomic_write, best_effort_chmod, ensure_private_dir
from shield.schemas.antibody import AgentClass
from tests.mesh_test_support import bundle, descriptor, new_keypair, public_key_b64, rule

from shield.immunity.bundle import sign_bundle

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


def _signed(version: int = 1, *, rules=None, keypair=None):
    keypair = keypair or new_keypair()
    signed = sign_bundle(bundle(version=version, rules=rules), keypair, key_id="mesh-root-1")
    return signed, {"mesh-root-1": public_key_b64(keypair)}, keypair


def test_verify_signed_bundle():
    signed, trusted, _keypair = _signed()
    result = verify_bundle(signed, trusted_keys=trusted, now=NOW)
    assert result.verified is True
    assert result.bundle == signed


def test_reject_unsigned_tampered_or_wrong_key():
    signed, trusted, _keypair = _signed()
    assert verify_bundle(bundle(), trusted_keys=trusted, now=NOW).verified is False

    tampered = replace(signed, rules=(replace(signed.rules[0], severity="critical"),))
    assert verify_bundle(tampered, trusted_keys=trusted, now=NOW).verified is False

    other = {"mesh-root-1": public_key_b64(new_keypair())}
    assert verify_bundle(signed, trusted_keys=other, now=NOW).verified is False
    assert verify_bundle(signed, trusted_keys={}, now=NOW).verified is False


def test_reject_expired_bundle():
    signed, trusted, _keypair = _signed()
    later = datetime(2027, 2, 1, tzinfo=timezone.utc)
    result = verify_bundle(signed, trusted_keys=trusted, now=later)
    assert result.verified is False
    assert "expired" in (result.reason or "")


def test_verify_bundle_document_rejects_malformed_input():
    signed, trusted, _keypair = _signed()
    raw = signed.to_dict()
    raw.pop("bundle_id")
    result = verify_bundle_document(raw, trusted_keys=trusted, now=NOW)
    assert result.verified is False
    assert "malformed" in (result.reason or "")


def test_cache_install_then_rollback(tmp_path):
    signer = new_keypair()
    first, trusted, _keypair = _signed(version=1, keypair=signer)
    second, _trusted_two, _keypair_two = _signed(version=2, keypair=signer)
    cache = BundleCache(tmp_path, tenant_id="tenant-a")

    assert cache.install(first, trusted_keys=trusted, now=NOW).verified is True
    assert cache.current().version == 1
    assert cache.install(second, trusted_keys=trusted, now=NOW).verified is True
    assert cache.current().version == 2
    assert cache.previous().version == 1

    rolled = cache.rollback()
    assert rolled is not None and rolled.version == 1
    assert cache.current().version == 1
    assert cache.previous().version == 2


def test_cache_refuses_stale_expired_and_tampered(tmp_path):
    signer = new_keypair()
    first, trusted, _keypair = _signed(version=2, keypair=signer)
    stale, _trusted_two, _keypair_two = _signed(version=1, keypair=signer)
    cache = BundleCache(tmp_path, tenant_id="tenant-a")
    assert cache.install(first, trusted_keys=trusted, now=NOW).verified is True

    stale_result = cache.install(stale, trusted_keys=trusted, now=NOW)
    assert stale_result.verified is False
    assert "stale" in (stale_result.reason or "")
    assert cache.current().version == 2

    expired, _, _ = _signed(version=3)
    expired_result = cache.install(expired, trusted_keys=trusted, now=datetime(2027, 2, 1, tzinfo=timezone.utc))
    assert expired_result.verified is False

    tampered = replace(first, rules=(replace(first.rules[0], severity="critical"),))
    assert cache.install(tampered, trusted_keys=trusted, now=NOW).verified is False
    assert cache.current().version == 2


def test_cache_is_tenant_scoped(tmp_path):
    signed, trusted, _keypair = _signed()
    cache_a = BundleCache(tmp_path, tenant_id="tenant-a")
    cache_b = BundleCache(tmp_path, tenant_id="tenant-b")
    assert cache_a.install(signed, trusted_keys=trusted, now=NOW).verified is True
    assert cache_b.current() is None


def test_cache_rejects_unsafe_tenant_segment(tmp_path):
    with pytest.raises(ValueError):
        BundleCache(tmp_path, tenant_id="../escape")
    with pytest.raises(ValueError):
        BundleCache(tmp_path, tenant_id="")


def test_match_descriptor_picks_highest_severity():
    immunity = bundle(rules=(
        rule(rule_id="mesh-r-0001", severity="medium", confidence=0.7),
        rule(rule_id="mesh-r-0002", severity="critical", confidence=0.5),
    ))
    matched = match_descriptor(descriptor(), immunity)
    assert matched is not None
    assert matched.rule_id == "mesh-r-0002"


def test_match_descriptor_requires_capability_subset():
    immunity = bundle(rules=(rule(match={"capabilities_all": ("spawn_shell", "encrypt")}),))
    assert match_descriptor(descriptor(), immunity) is None


def test_match_descriptor_requires_agent_context_match():
    immunity = bundle(rules=(rule(match={"agent_kind": "browser_agent"}),))
    assert match_descriptor(descriptor(), immunity) is None


def test_match_descriptor_returns_none_when_no_rule_matches():
    immunity = bundle()
    assert match_descriptor(descriptor(behavior_class="unknown_activity"), immunity) is None


# --- fuzzy behavior matching ----------------------------------------------------------


def _variant(**overrides):
    base = {"agent": AgentClass(kind="llm_agent", tool_class="shell", model_class="local")}
    base.update(overrides)
    return descriptor(**base)


def _fuzzy_rule():
    return rule(match={
        "behavior_class": "reverse_shell",
        "capabilities_all": ("spawn_shell",),
        "agent_kind": "mcp_tool",
    })


def test_descriptor_similarity_is_bounded_and_behavior_guarded():
    immunity = bundle(rules=(_fuzzy_rule(),))
    assert descriptor_similarity(immunity.rules[0], descriptor()) == 1.0
    assert descriptor_similarity(immunity.rules[0], descriptor(behavior_class="exfiltration")) == 0.0


def test_fuzzy_match_generalizes_secondary_attributes_but_not_behavior():
    immunity = bundle(rules=(_fuzzy_rule(),))
    variant = _variant()
    assert match_descriptor(variant, immunity) is None
    assert match_descriptor(variant, immunity, fuzzy_threshold=0.8) is not None
    assert match_descriptor(variant, immunity, fuzzy_threshold=0.9) is None
    assert match_descriptor(variant, immunity, fuzzy_threshold=0) is None
    different = _variant(behavior_class="exfiltration")
    assert match_descriptor(different, immunity, fuzzy_threshold=0.01) is None


def test_exact_match_is_preferred_over_fuzzy():
    exact = rule(rule_id="mesh-r-0001", match={"behavior_class": "reverse_shell"}, severity="low")
    near = rule(
        rule_id="mesh-r-0002",
        match={"behavior_class": "reverse_shell", "capabilities_all": ("spawn_shell", "encrypt")},
        severity="critical",
    )
    immunity = bundle(rules=(exact, near))
    matched = match_descriptor(descriptor(), immunity, fuzzy_threshold=0.5)
    assert matched is not None and matched.rule_id == "mesh-r-0001"


def test_fuzzy_requires_a_declared_behavior_class():
    immunity = bundle(rules=(rule(match={"capabilities_all": ("spawn_shell",)}),))
    variant = descriptor(capabilities=("network_egress",))
    assert match_descriptor(variant, immunity) is None
    assert match_descriptor(variant, immunity, fuzzy_threshold=0.1) is None


# --- portable filesystem behaviour ----------------------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="Windows has no POSIX mode bits")
def test_cache_writes_are_private_on_posix(tmp_path):
    signed, trusted, _keypair = _signed()
    cache = BundleCache(tmp_path, tenant_id="tenant-a")
    assert cache.install(signed, trusted_keys=trusted, now=NOW).verified is True
    assert stat.S_IMODE(cache.directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(cache.current_path.stat().st_mode) == 0o600


def test_atomic_write_succeeds_when_chmod_is_unavailable(tmp_path, monkeypatch):
    def deny(*_args, **_kwargs):
        raise OSError("mode bits are not supported here")

    monkeypatch.setattr(fsutil.os, "chmod", deny)
    target = tmp_path / "nested" / "payload.bin"
    atomic_write(target, b"payload")
    assert target.read_bytes() == b"payload"
    assert list(target.parent.glob(".*.tmp")) == []


def test_best_effort_chmod_is_a_no_op_on_windows(tmp_path, monkeypatch):
    monkeypatch.setattr(fsutil, "_IS_WINDOWS", True)
    target = tmp_path / "file.bin"
    target.write_bytes(b"x")
    assert best_effort_chmod(target, 0o600) is False


def test_ensure_private_dir_creates_nested_paths(tmp_path):
    directory = ensure_private_dir(tmp_path / "a" / "b")
    assert directory.is_dir()
    if os.name != "nt":
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700


@pytest.mark.skipif(os.name == "nt", reason="symlink creation needs privileges on Windows")
def test_atomic_write_replaces_a_symlink_instead_of_writing_through_it(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me", encoding="utf-8")
    link = tmp_path / "link.txt"
    link.symlink_to(outside)

    atomic_write(link, b"new contents")

    assert not link.is_symlink()
    assert link.read_bytes() == b"new contents"
    assert outside.read_text(encoding="utf-8") == "keep me"
