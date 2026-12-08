from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator


class SimulationConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    window_seconds: float = Field(default=10.0, gt=0, allow_inf_nan=False)
    false_positive_target: float = Field(default=0.01, gt=0, lt=1)
    enforcement_mode: Literal["dry-run"] = "dry-run"
    seed: int = 7
    simulation_events: int = Field(default=40, ge=10)
    baseline_events: int = Field(default=500, ge=20)

    @classmethod
    def load(cls, path: str | Path) -> "SimulationConfig":
        return cls.model_validate(json.loads(Path(path).read_text(encoding="utf-8")))


class RuntimeConfig(SimulationConfig):
    """Real enforcement requires live telemetry and explicit configuration."""

    enforcement_mode: Literal["dry-run", "manual-approve", "auto-approve"] = "dry-run"
    enforcement_backend: Literal["simulated", "tc-ebpf"] = "simulated"
    enable_real_enforcement: bool = False
    enforcement_state_dir: str | None = None
    enforcement_control: "ControlProbe | None" = None
    enforcement_token_env: str = "ZTM_ENFORCEMENT_TOKEN"
    enforcement_clang: str = "clang"
    source: Literal["simulator", "replay", "live"] = "simulator"
    orchestrator: Literal["asyncio", "langgraph"] = "asyncio"
    experiment_results_path: str | None = None
    replay_path: str | None = None
    model_path: str | None = None
    lab_config: str = "configs/lab.json"
    output_dir: str | None = None
    collector_python: str = "/usr/bin/python3"
    conntrack: bool = True
    queue_size: int = Field(default=4096, ge=1)
    retention: int = Field(default=10000, ge=1)
    max_file_bytes: int = Field(default=32 * 1024 * 1024, ge=1024)
    max_file_parts: int = Field(default=8, ge=1)
    identity_refresh_seconds: float = Field(default=5, gt=0)
    duration_seconds: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def check_source(self):
        if self.source == "replay" and not self.replay_path:
            raise ValueError("replay source requires replay_path")
        if self.source != "simulator" and not self.model_path:
            raise ValueError("live/replay require a model trained with app.training")
        if self.source != "simulator" and not self.output_dir:
            raise ValueError("live/replay require output_dir for audit and telemetry")
        real = self.enforcement_backend == "tc-ebpf"
        if self.enable_real_enforcement != real:
            raise ValueError("tc-ebpf requires enable_real_enforcement=true")
        if real and (self.source != "live" or self.enforcement_mode == "dry-run"):
            raise ValueError("tc-ebpf requires live telemetry and an approval mode")
        if real and (not self.enforcement_state_dir or not self.enforcement_control):
            raise ValueError("tc-ebpf requires enforcement_state_dir and enforcement_control")
        if not real and self.enforcement_mode != "dry-run":
            raise ValueError("runtime approval modes require the explicit tc-ebpf backend")
        return self


class ControlProbe(BaseModel):
    """An essential, known-reachable lab connection to preserve during mitigation."""

    model_config = ConfigDict(extra="forbid")
    source_container: str
    source_ip: str
    destination_ip: str
    port: int = Field(ge=1, le=65535)


RuntimeConfig.model_rebuild()
