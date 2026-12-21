"""Phase 4 acceptance: the herd loop immunizes a fresh device without raw telemetry."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


def _herd_module():
    path = Path(__file__).resolve().parents[2] / "scripts" / "herd_sim.py"
    spec = importlib.util.spec_from_file_location("herd_sim", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_herd_loop_immunizes_a_fresh_device(tmp_path):
    herd = _herd_module()
    report = herd.run_herd(tenant_id="tenant-1", devices=4, infected=3, cache_root=str(tmp_path / "cache"))

    assert report["synthetic"] is True
    assert report["bundle_verified"] is True
    assert report["promoted_rules"] == report["scenarios"]
    assert report["fresh_device_detected"] == report["scenarios"]
    assert report["fresh_device_missed"] == 0
    assert report["detection_lift"] == report["scenarios"]
    assert report["benign_false_positives"] == 0
    assert report["poisoning_rejected"] == 1
    assert report["descriptor_stability"] == 1.0
    assert report["contribution_rate"] == 1.0
    assert report["time_to_immunity_events"] is not None
    assert report["edr_contained"] is True


def test_herd_cli_prints_a_json_report(tmp_path, capsys):
    herd = _herd_module()
    code = herd.main(["--json", "--cache-root", str(tmp_path / "cache")])
    assert code == 0
    report = json.loads(capsys.readouterr().out)
    assert report["synthetic"] is True
    assert report["bundle_verified"] is True
