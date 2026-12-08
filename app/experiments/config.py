"""Reproducible M7 matrix; reduced configurations are explicitly development runs."""
from hashlib import sha256
import json
import random
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.config import ControlProbe
from app.experiments.harness import HarnessConfig

VARIANTS = ("adaptive", "static", "suricata", "siem-emulated")


class ExperimentConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    harness: HarnessConfig = Field(default_factory=HarnessConfig)
    development: bool = False
    orchestrator: Literal["asyncio", "langgraph"] = "asyncio"
    baseline_seconds: float = Field(default=1800, ge=60, le=86400, allow_inf_nan=False)
    baseline_rps: int = Field(default=100, ge=1, le=2000)
    loads: list[int] = Field(default_factory=lambda: [100, 500, 1000, 2000], min_length=1)
    trials: int = Field(default=10, ge=1, le=1000)
    scenarios: list[str] = Field(default_factory=lambda: [f"A{i:02}" for i in range(1, 21)] + ["N01", "N02", "N03"])
    variants: list[Literal["adaptive", "static", "suricata", "siem-emulated"]] = Field(default_factory=lambda: list(VARIANTS))
    shipping_delay_seconds: float = Field(default=60, ge=60, le=600, allow_inf_nan=False)
    warmup_seconds: float = Field(default=15, ge=0, le=300, allow_inf_nan=False)
    observation_seconds: float = Field(default=15, ge=1, le=300, allow_inf_nan=False)
    users: int = Field(default=100, ge=1, le=2000)
    host2_load_worker: str = Field(default="/opt/ztm/app/experiments/load_worker.py", pattern=r"^/[a-zA-Z0-9_./-]+$")
    host2_locustfile: str = Field(default="/opt/ztm/load/locustfile.py", pattern=r"^/[a-zA-Z0-9_./-]+$")
    host2_lab_config: str = Field(default="/opt/ztm/configs/lab-m6.json", pattern=r"^/[a-zA-Z0-9_./-]+$")
    collector_python: str = "/usr/bin/python3"
    clang: str = "clang"
    window_seconds: float = Field(default=10, ge=1, le=15)
    false_positive_target: float = Field(default=.01, gt=0, lt=1)
    # Capacity is a hard budget, never silently overwrite baseline/trial evidence.
    capture_max_bytes: int = Field(default=8 * 1024**3, ge=1024)
    telemetry_queue_size: int = Field(default=16384, ge=1, le=1000000)
    analysis_queue_size: int = Field(default=100000, ge=1, le=1000000)
    shipping_queue_size: int = Field(default=1000000, ge=1, le=2000000)
    control: ControlProbe = Field(default_factory=lambda: ControlProbe(
        source_container="clab-ztm-api-1", source_ip="10.77.30.31", destination_ip="10.77.30.204", port=8080))

    @model_validator(mode="after")
    def matrix_valid(self):
        for values in (self.loads, self.scenarios, self.variants):
            if not values or len(values) != len(set(values)):
                raise ValueError("matrix axes must be nonempty and unique")
        if any(not 1 <= value <= 2000 for value in self.loads):
            raise ValueError("loads must be in 1..2000 HTTP requests/s")
        valid = {f"A{i:02}" for i in range(1, 21)} | {"N01", "N02", "N03"}
        if not set(self.scenarios) <= valid:
            raise ValueError("unknown scenario")
        if not self.development and (self.baseline_seconds < 1800 or self.trials < 10 or
                set(self.loads) != {100, 500, 1000, 2000} or
                not {f"A{i:02}" for i in range(1, 21)} <= set(self.scenarios) or set(self.variants) != set(VARIANTS)):
            raise ValueError("reduced baseline, trials, loads, scenarios or variants require development=true")
        return self

    def digest(self):
        return sha256(self.model_dump_json().encode()).hexdigest()

    def matrix(self):
        rows = []
        for scenario in self.scenarios:
            for rps in self.loads:
                for repetition in range(self.trials):
                    key = f"{self.harness.seed}:{scenario}:{rps}:{repetition}"
                    seed = int(sha256(key.encode()).hexdigest()[:8], 16) % (2**31)
                    for variant in self.variants:
                        rows.append(dict(id=f"{scenario}-{rps:04}-{repetition:03}-{variant}",
                            scenario=scenario, requested_http_rps=rps, repetition=repetition, seed=seed, variant=variant))
        random.Random(self.harness.seed).shuffle(rows)
        return rows

    def plan(self):
        return {"mode": "plan", "development": self.development, "config_sha256": self.digest(),
            "baseline_seconds": self.baseline_seconds, "baseline_requested_http_rps": self.baseline_rps,
            "trials": len(self.matrix()), "repetitions_per_condition_per_variant": self.trials,
            "scenarios": self.scenarios, "loads_http_rps": self.loads, "variants": self.variants,
            "siem_shipping_delay_seconds": self.shipping_delay_seconds,
            "order": "seeded random; paired scenario/load/repetition seeds across variants"}
