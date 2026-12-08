"""Explicit M6 acceptance; needs root, both hosts, SSH keys, and M6 fixtures."""
import os
import platform
from pathlib import Path

import pytest

from app.experiments.harness import Harness, HarnessConfig

pytestmark = [pytest.mark.linux_lab, pytest.mark.skipif(
    platform.system() != "Linux" or os.environ.get("ZTM_M6_LINUX_LAB") != "1",
    reason="set ZTM_M6_LINUX_LAB=1 after deploying fixtures and configuring the Host 2 worker")]


@pytest.mark.parametrize("scenario", ["A11", "A13", "N02", "N03"])
def test_real_labeled_catalog_scenario(tmp_path, scenario):
    config_file = Path(os.environ.get("ZTM_ATTACK_CONFIG", "configs/attacks.json"))
    harness = Harness(HarnessConfig.model_validate_json(config_file.read_text()))
    report = harness.run([scenario], tmp_path / scenario, mode="live", enabled=True,
        allow_ranges=[os.environ.get("ZTM_LAB_RANGE", "10.77.0.0/16")],
        env_file=Path(os.environ.get("ZTM_LAB_ENV", "data/lab-m6/lab.env")))
    assert not report["failed"] and report["completed"] == 1 and report["labels"] > 0
    assert report["latency_valid"]
