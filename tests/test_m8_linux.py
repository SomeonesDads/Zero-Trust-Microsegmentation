"""Explicit M8 live acceptance, including the actual LangGraph adapter."""
import asyncio
import os
from pathlib import Path
import platform

import pytest

from app.experiments.config import ExperimentConfig
from app.experiments.runner import Experiments
from app.metrics.analysis import analyze

pytestmark = [pytest.mark.linux_lab, pytest.mark.skipif(
    platform.system() != "Linux" or os.environ.get("ZTM_M8_LINUX_LAB") != "1",
    reason="enable ZTM_M8_LINUX_LAB=1 only on the configured isolated two-host lab")]


def test_live_langgraph_sweep_resources_and_final_report(tmp_path):
    config = ExperimentConfig.model_validate_json(Path(os.environ.get(
        "ZTM_EXPERIMENT_CONFIG", "configs/experiments-dev.json")).read_text())
    config = config.model_copy(update={"orchestrator": "langgraph"})
    runner = Experiments(config)
    ranges = [os.environ.get("ZTM_LAB_RANGE", "10.77.0.0/16")]
    env = Path(os.environ.get("ZTM_LAB_ENV", "data/lab-m6/lab.env"))
    runner.guard(True, True, ranges)
    baseline, sweep = tmp_path / "baseline", tmp_path / "sweep"
    async def run():
        await runner.baseline(baseline, "live", ranges, env)
        await runner.sweep(sweep, baseline, "live", ranges, env)
    asyncio.run(run())
    report = analyze([sweep], tmp_path / "analysis", bootstrap=100)
    assert report["data_kind"] == "real-testbed"
    assert all(trial["orchestrator"] == "langgraph" for trial in report["trials"])
    assert any(process["role"] == "ebpf-collector" for trial in report["trials"] for process in trial["resources"]["processes"])
    assert (tmp_path / "analysis/report.html").is_file()
