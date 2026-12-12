"""Tests for Phase 2 modular crypto-agility across xibalba-shield (SPEC §3.8 / ADR-0003)."""
from __future__ import annotations

import base64
import json
import sqlite3
from pathlib import Path

import pytest
from integrity_sdk.core.packs import load_pack, sign_pack
from integrity_sdk.did import Keypair

from shield.advisories import sign_advisory_source, verify_advisory_signature
from shield.backend.usage_ledger import _did_for_signer
from shield.cli import main as cli_main
from shield.config.signing import sign_policy_bundle, verify_policy_signature
from shield.pack_signing import load_or_generate_pack_keypair, pack_signer_multibase
from shield.release.signing import sign_artifact, verify_artifact
from shield.sentry.scrubber import scrub_secrets_and_pii

SUITES = ("ed25519", "ml-dsa-65", "hybrid-ed25519-ml-dsa-65")


@pytest.mark.parametrize("suite", SUITES)
def test_policy_bundle_sign_and_verify_across_suites(suite: str) -> None:
    kp = Keypair.generate(suite=suite)
    policy = {"policy_version": "1.0", "policy_revision": 1, "rules": []}
    signed = sign_policy_bundle(policy, kp)

    if suite == "ed25519":
        assert "signature_suite" not in signed
        assert signed["signer_public_key"] == base64.b64encode(kp.public_bytes()).decode("ascii")
    else:
        assert signed["signature_suite"] == suite
        assert signed["signer_public_key"].startswith("z")
        assert signed["signer_public_key"] == kp.public_key_multibase()

    res = verify_policy_signature(signed, [signed["signer_public_key"]])
    assert res.verified, res.reason

    # Downgrade / suite-spoofing rejection
    tampered_suite = dict(signed)
    tampered_suite["signature_suite"] = "ed25519" if suite != "ed25519" else "ml-dsa-65"
    res_bad = verify_policy_signature(tampered_suite, [])
    assert not res_bad.verified


@pytest.mark.parametrize("suite", SUITES)
def test_release_artifact_sign_and_verify_across_suites(tmp_path: Path, suite: str) -> None:
    artifact = tmp_path / "xibalba-shield.whl"
    artifact.write_bytes(b"wheel-bytes-" + suite.encode())

    kp = Keypair.generate(suite=suite)
    attestation = sign_artifact(artifact, kp)
    res = verify_artifact(artifact, attestation, [attestation["signer_public_key"]])
    assert res.verified, res.reason

    # Tampered suite metadata must fail
    tampered = dict(attestation)
    tampered["signature_suite"] = "ed25519" if suite != "ed25519" else "ml-dsa-65"
    assert not verify_artifact(artifact, tampered).verified


@pytest.mark.parametrize("suite", SUITES)
def test_advisory_sign_and_verify_across_suites(suite: str) -> None:
    kp = Keypair.generate(suite=suite)
    doc = {"updated_at": 1700000000, "advisories": [{"id": "ADV-1"}]}
    signed = sign_advisory_source(doc, kp)
    assert signed["signature_algorithm"] == suite

    assert verify_advisory_signature(signed, kp.public_key_multibase())

    # Reject algorithm downgrade / mismatch against multibase key
    downgraded = dict(signed)
    downgraded["signature_algorithm"] = "ed25519" if suite != "ed25519" else "ml-dsa-65"
    assert not verify_advisory_signature(downgraded, kp.public_key_multibase())


@pytest.mark.parametrize("suite", ("ml-dsa-65", "hybrid-ed25519-ml-dsa-65"))
def test_pack_signing_and_loading_pqc_and_hybrid(tmp_path: Path, suite: str) -> None:
    key_path = tmp_path / f"pack_{suite}.pem"
    kp, generated = load_or_generate_pack_keypair(key_path, suite=suite)
    assert generated is True
    assert kp.suite_id == suite

    reloaded, generated2 = load_or_generate_pack_keypair(key_path, suite="ed25519")
    assert generated2 is False
    assert reloaded.suite_id == suite
    assert pack_signer_multibase(reloaded) == kp.public_key_multibase()

    pack_dir = tmp_path / f"pack_{suite}"
    pack_dir.mkdir()
    (pack_dir / "pack.yaml").write_text(
        "pack_format: integrity.pack/1\n"
        "name: test-pqc-pack\n"
        "version: 1.0.0\n"
        'kernel_range: ">=1.0.0 <2.0.0"\n'
        "decision_contract: integrity.decision/1\n"
        "entrypoint: data.shield.policy\n"
        "event_classes:\n"
        "  process_activity: {no_match: log_only}\n",
        encoding="utf-8",
    )
    (pack_dir / "policy.rego").write_text(
        "package shield.policy\ndefault allow := true\n",
        encoding="utf-8",
    )

    sign_pack(pack_dir, reloaded)
    loaded = load_pack(pack_dir, trusted_signers=[pack_signer_multibase(reloaded)])
    assert loaded.pack_hash


@pytest.mark.parametrize("suite", SUITES)
def test_usage_ledger_did_for_signer_multisuite(suite: str) -> None:
    kp = Keypair.generate(suite=suite)
    expected_did = f"did:integrity:{kp.did_fingerprint()}"
    assert _did_for_signer(kp.public_key_multibase()) == expected_did


def test_scrubber_redacts_integrity_pqc_and_pkcs8_private_keys() -> None:
    kp_hybrid = Keypair.generate(suite="hybrid-ed25519-ml-dsa-65")
    kp_ed = Keypair.generate(suite="ed25519")

    text_hybrid = f"leaked key:\n{kp_hybrid.private_pem().decode('ascii')}\nend"
    scrubbed_h, records_h = scrub_secrets_and_pii(text_hybrid)
    assert "BEGIN INTEGRITY PRIVATE KEY" not in scrubbed_h
    assert any(r.kind == "PRIVATE_KEY_PEM" for r in records_h)

    text_ed = f"leaked key:\n{kp_ed.private_pem().decode('ascii')}\nend"
    scrubbed_e, records_e = scrub_secrets_and_pii(text_ed)
    assert "BEGIN PRIVATE KEY" not in scrubbed_e
    assert any(r.kind == "PRIVATE_KEY_PEM" for r in records_e)


def test_cli_sign_policy_and_sign_pack_with_suite(tmp_path: Path) -> None:
    policy_in = tmp_path / "policy.json"
    policy_out = tmp_path / "policy.signed.json"
    policy_key = tmp_path / "policy_hybrid.pem"
    policy_in.write_text(json.dumps({"rules": [], "policy_version": "1.0", "policy_revision": 1}))

    rc = cli_main([
        "sign-policy",
        "--key", str(policy_key),
        "--in", str(policy_in),
        "--out", str(policy_out),
        "--suite", "hybrid-ed25519-ml-dsa-65",
    ])
    assert rc == 0
    signed_doc = json.loads(policy_out.read_text())
    assert signed_doc["signature_suite"] == "hybrid-ed25519-ml-dsa-65"
    assert verify_policy_signature(signed_doc, [signed_doc["signer_public_key"]]).verified

    pack_dir = tmp_path / "cli_pack"
    pack_dir.mkdir()
    (pack_dir / "pack.yaml").write_text(
        "pack_format: integrity.pack/1\n"
        "name: cli-pqc\n"
        "version: 1.0.0\n"
        'kernel_range: ">=1.0.0 <2.0.0"\n'
        "decision_contract: integrity.decision/1\n"
        "entrypoint: data.shield.policy\n"
        "event_classes:\n"
        "  process_activity: {no_match: log_only}\n",
        encoding="utf-8",
    )
    (pack_dir / "policy.rego").write_text("package shield.policy\ndefault allow := true\n")
    pack_key = tmp_path / "pack_mldsa.pem"

    rc2 = cli_main([
        "sign-pack",
        "--pack-dir", str(pack_dir),
        "--key", str(pack_key),
        "--suite", "ml-dsa-65",
    ])
    assert rc2 == 0
    loaded_kp = Keypair.from_pem(pack_key.read_bytes())
    assert loaded_kp.suite_id == "ml-dsa-65"
    assert load_pack(pack_dir, trusted_signers=[loaded_kp.public_key_multibase()]).pack_hash
