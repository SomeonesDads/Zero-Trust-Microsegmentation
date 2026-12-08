"""Explicit two-host M7 development acceptance, not the full production sweep."""
import asyncio
import json
import os
from pathlib import Path
import platform

import pytest

from app.experiments.config import ExperimentConfig
from app.experiments.runner import Experiments

pytestmark = [pytest.mark.linux_lab, pytest.mark.skipif(
    platform.system() != "Linux" or os.environ.get("ZTM_M7_LINUX_LAB") != "1",
    reason="set ZTM_M7_LINUX_LAB=1 only on the prepared isolated two-host lab")]


def test_two_host_capture_load_comparisons_and_rollback(tmp_path):
    config = ExperimentConfig.model_validate_json(Path(os.environ.get(
        "ZTM_EXPERIMENT_CONFIG", "configs/experiments-dev.json")).read_text())
    experiment = Experiments(config)
    ranges = [os.environ.get("ZTM_LAB_RANGE", "10.77.0.0/16")]
    env_file = Path(os.environ.get("ZTM_LAB_ENV", "data/lab-m6/lab.env"))
    experiment.guard(True, True, ranges)
    baseline, sweep = tmp_path / "baseline", tmp_path / "sweep"
    async def run():
        capture = await experiment.baseline(baseline, "live", ranges, env_file)
        assert capture["training"]["sources"] and capture["latency_valid"]
        assert capture["achieved_http_rps"] > 0 and capture["load"]["requests"] > 0
        return await experiment.sweep(sweep, baseline, "live", ranges, env_file)
    report = asyncio.run(run())
    assert report["completed"] == len(config.matrix())
    for path in sweep.glob("*/manifest.json"):
        info = json.loads(path.read_text())
        assert info["data_kind"] == "real-testbed" and info["telemetry_complete"] and info["latency_valid"]
        assert info["load"]["requests"] > 0 and info["achieved_http_rps"] > 0
        journal = json.loads((path.parent / "enforcement/state.json").read_text())
        assert not journal["rules"]
        if info["comparison"] == "static":
            assert info["static_verification"]["blocked"] and info["static_verification"]["rollback_restored"]
        if info["comparison"] == "siem-emulated":
            assert info["shipping"]["minimum_observed_shipping_seconds"] >= 60
