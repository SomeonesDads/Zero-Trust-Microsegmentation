"""M6 CLI: plan (default), synthetic rehearsal, or explicitly enabled lab runs."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from itertools import islice
import ipaddress
import json
import os
from pathlib import Path
import platform
import random
import re
import selectors
import shlex
import signal
import subprocess
import sys
import threading
import time

from pydantic import BaseModel, ConfigDict, Field

from app.experiments.catalog import catalog, operations
from app.experiments.resources import LabResources
from app.experiments.worker import clock_report, validate as validate_job
from app.models import NetworkEvent
from lab.cli import environment
from lab.topology import address, load_config
from lab.validation import parse_clock


class HarnessConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    lab_config: str = "configs/lab-m6.json"
    seed: int = Field(default=7, ge=0, le=2**31 - 1)
    host2_user: str = Field(default="root", pattern=r"^[a-z_][a-z0-9_-]{0,31}$")
    host2_python: str = Field(default="/usr/bin/python3", pattern=r"^/[a-zA-Z0-9_./-]+$")
    host2_worker: str = Field(default="/opt/ztm/app/experiments/worker.py", pattern=r"^/[a-zA-Z0-9_./-]+$")
    host2_interface: str = Field(default="lab0", pattern=r"^[a-zA-Z0-9_.-]{1,15}$")
    connect_timeout: float = Field(default=0.3, ge=0.01, le=3, allow_inf_nan=False)
    max_workers: int = Field(default=32, ge=1, le=32)
    max_actions: int = Field(default=100000, ge=65535, le=200000)
    scenario_timeout: int = Field(default=1800, ge=1, le=1800)
    simulation_samples_per_step: int = Field(default=64, ge=1, le=100000)
    identity_settle_seconds: float = Field(default=6, ge=0, le=60, allow_inf_nan=False)
    observation_seconds: float = Field(default=10, ge=0, le=120, allow_inf_nan=False)


def now():
    return {"wall": datetime.now(timezone.utc).isoformat(), "mono": time.monotonic()}


def write_json(path, value):
    temporary = path.with_suffix(".tmp")
    with temporary.open("w") as handle:
        json.dump(value, handle, indent=2, allow_nan=False)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


class Runner:
    def __init__(self, config, lab):
        self.config, self.lab = config, lab

    def remote(self, *arguments):
        return ["ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ConnectTimeout=5",
            "-o", "ServerAliveInterval=2", "-o", "ServerAliveCountMax=2",
            f"{self.config.host2_user}@{self.lab['host2_ip']}",
            shlex.join([self.config.host2_python, self.config.host2_worker, *arguments])]

    def clocks(self):
        with ThreadPoolExecutor(max_workers=2) as pool:
            local = pool.submit(clock_report)
            def remote_clock():
                try:
                    result = subprocess.run(self.remote("--clock-status"), text=True, capture_output=True, timeout=12)
                    report = json.loads(result.stdout) if result.returncode == 0 else {}
                    if not report.get("host_id") or not report.get("captured"):
                        raise ValueError("missing remote clock identity")
                    return report
                except (OSError, ValueError, subprocess.TimeoutExpired):
                    return {"tracking": "", "error": "Host 2 clock unavailable"}
            remote = pool.submit(remote_clock)
            reports = {"host1": local.result(), "host2": remote.result()}
        for report in reports.values():
            report["clock"] = parse_clock(report.get("tracking", ""))
            report.pop("tracking", None)
        offsets = [report["clock"]["absolute_offset_ms"] for report in reports.values()]
        valid = all(report["clock"]["latency_valid"] for report in reports.values())
        bound = sum(abs(value) for value in offsets) if all(value is not None for value in offsets) else None
        return {"hosts": reports, "pair_offset_bound_ms": bound,
                "latency_valid": valid and bound is not None and bound <= 5}

    def execute(self, job, pid, callback):
        validate_job(job)
        args = (self.remote("--enable-real-attacks") if job["origin"] == "host2" else
            ["nsenter", "-t", str(pid), "-n", "--", sys.executable,
             str(Path(__file__).with_name("worker.py")), "--enable-real-attacks"])
        process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, start_new_session=True)
        deadline = time.monotonic() + self.config.scenario_timeout
        ready, completed, attempts = False, False, 0
        try:
            process.stdin.write(json.dumps(job, allow_nan=False).encode())
            process.stdin.close()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ, "stdout")
                selector.register(process.stderr, selectors.EVENT_READ, "stderr")
                buffered, records = b"", 0
                while selector.get_map():
                    if time.monotonic() >= deadline:
                        raise TimeoutError("scenario worker deadline exceeded")
                    for key, _ in selector.select(0.25):
                        chunk = os.read(key.fd, 65536)
                        if not chunk:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "stderr":
                            continue  # Tool stderr may contain credentials or injected predicates.
                        buffered += chunk
                        if len(buffered) > 1024 * 1024:
                            raise RuntimeError("worker record exceeded limit")
                        while b"\n" in buffered:
                            line, buffered = buffered.split(b"\n", 1)
                            records += 1
                            if records > self.config.max_actions + 20:
                                raise RuntimeError("worker output budget exceeded")
                            record = json.loads(line)
                            ready |= record.get("type") == "ready"
                            completed |= record.get("type") == "completed"
                            attempts += record.get("type") == "attempt"
                            callback(record)
                if buffered:
                    raise RuntimeError("incomplete worker record")
            if process.wait(timeout=3) != 0:
                raise RuntimeError("scenario worker failed; inspect recorded attempt outcomes")
            low, high = job.get("port_range") or (1, 1)
            expected = 1 if job["kind"] == "syn" else job["count"] * len(job["targets"]) * (high - low + 1)
            if not ready or attempts != expected or (job["kind"] != "syn" and not completed):
                raise RuntimeError("worker did not report the complete planned attempt set")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
            process.stdout.close()
            process.stderr.close()


def source_address(lab, origin, data_access=False):
    if origin == "host2":
        return lab["host2_ip"]
    if origin == "web-1":
        return address(lab, "data" if data_access else "application", 111 if data_access else 11)
    if origin == "auth-1":
        return address(lab, "data" if data_access else "application", 121 if data_access else 21)
    return address(lab, "data", 31)


def identity_for_ip(lab, ip):
    mappings = {}
    for replica in (1, 2):
        for tier, offset, role in (("frontend", 10, "web"), ("application", 10, "web"),
            ("application", 20, "auth"), ("application", 30, "api"), ("data", 30, "api"),
            ("data", 40, "redis"), ("data", 50, "postgres")):
            mappings[address(lab, tier, offset + replica)] = (f"{role}-{replica}", role)
    for n in range(1, 5):
        mappings[address(lab, "application" if n <= 2 else "data", 200 + n)] = (f"decoy-{n}", "decoy")
    mappings.update({address(lab, "data", 111): ("web-1", "web"), address(lab, "data", 121): ("auth-1", "auth"),
        address(lab, "application", 131): ("api-m6", "api"), address(lab, "data", 131): ("api-m6", "api"),
        address(lab, "application", 210): ("fixture-api", "fixture_api"),
        address(lab, "data", 210): ("fixture-api", "fixture_api"),
        address(lab, "frontend", 210): ("fixture-ssh", "fixture_ssh")})
    return mappings.get(ip, ("host2", "external") if ip == lab["host2_ip"] else ("unknown", "unknown"))


class Harness:
    def __init__(self, config: HarnessConfig, *, runner=None):
        self.config = config
        self.lab = load_config(Path(config.lab_config))
        self.catalog = catalog(self.lab)
        self.runner = runner or Runner(config, self.lab)

    def select(self, identifiers):
        selected = list(self.catalog) if not identifiers or identifiers == ["all"] else identifiers
        if len(set(selected)) != len(selected) or any(key not in self.catalog for key in selected):
            raise ValueError("select unique catalog IDs A01-A20/N01-N03, or all")
        result = [self.catalog[key] for key in selected]
        for scenario in result:
            count = sum(sum(1 for _ in operations(step)) for step in scenario.steps)
            if count > self.config.max_actions:
                raise ValueError("scenario operation budget exceeded")
        return result

    def guard_live(self, enabled, allow_ranges):
        if not enabled or not allow_ranges:
            raise ValueError("live mode needs --enable-real-attacks and explicit --lab-range CIDRs")
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise PermissionError("live harness runs as root on the isolated Host 1")
        if self.lab.get("attack_fixtures") is not True:
            raise ValueError("live catalog requires the explicitly enabled M6 fixture topology")
        networks = [ipaddress.ip_network(value, strict=True) for value in allow_ranges]
        private = [ipaddress.ip_network(value) for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
        if any(net.version != 4 or not any(net.subnet_of(n) for n in private) for net in networks):
            raise ValueError("allow-list must contain RFC1918 IPv4 lab ranges")
        for name in ("link", "frontend", "application", "data"):
            network = ipaddress.ip_network(self.lab[f"{name}_subnet"])
            if not any(network.subnet_of(net) for net in networks):
                raise ValueError("allow-list must explicitly cover every configured lab subnet")

    def run(self, identifiers, output: Path, *, mode="simulate", enabled=False, allow_ranges=(),
            env_file=None, allow_unsynced=False):
        if mode not in {"simulate", "live"}:
            raise ValueError("run mode must be simulate or live")
        scenarios = self.select(identifiers)
        if mode == "live":
            self.guard_live(enabled, allow_ranges)
        output.mkdir(parents=True, exist_ok=False, mode=0o700)
        manifest = {"schema_version": 1, "mode": mode, "data_kind": "synthetic" if mode == "simulate" else "real-lab",
            "started": now(), "seed": self.config.seed, "config": self.config.model_dump(),
            "config_sha256": sha256(self.config.model_dump_json().encode()).hexdigest(),
            "lab_config": self.lab, "scenarios": [s.scenario_id for s in scenarios],
            "allow_ranges": list(allow_ranges), "allow_unsynced": allow_unsynced,
            "foothold_method": "controlled network-namespace execution; no exploitation claim"}
        try:
            manifest["git_commit"] = subprocess.run(["git", "rev-parse", "HEAD"], text=True, capture_output=True,
                                                     timeout=3).stdout.strip() or None
        except (OSError, subprocess.TimeoutExpired):
            manifest["git_commit"] = None
        write_json(output / "manifest.json", manifest)
        summaries = []
        label_lock = threading.Lock()
        with (output / "labels.jsonl").open("w", buffering=1) as labels, (output / "events.jsonl").open("w", buffering=1) as events:
            def append_label(record):
                with label_lock:
                    labels.write(json.dumps(record, allow_nan=False) + "\n")
                    labels.flush()
            for scenario in scenarios:
                result = {"scenario_id": scenario.scenario_id, "status": "running", "negative": scenario.negative,
                          "started": now(), "labels": 0, "latency_valid": False}
                write_json(output / f"{scenario.scenario_id}.json", result)
                try:
                    if mode == "simulate":
                        result.update(self.simulate(scenario, append_label, events))
                    else:
                        result.update(self.live(scenario, output, append_label, allow_ranges, env_file, allow_unsynced))
                    result["status"] = "completed"
                except (Exception, KeyboardInterrupt) as error:
                    live_file = output / f"{scenario.scenario_id}-live.json"
                    if mode == "live" and live_file.exists():
                        result.update(json.loads(live_file.read_text()))
                    result.update(status="failed", error_type=type(error).__name__)
                    # Never include raw process/HTTP exceptions containing secrets.
                finally:
                    result["ended"] = now()
                    write_json(output / f"{scenario.scenario_id}.json", result)
                    summaries.append(result)
                if result["status"] != "completed":
                    break
            os.fsync(labels.fileno())
            os.fsync(events.fileno())
        summary = {"mode": mode, "data_kind": manifest["data_kind"], "output": str(output),
            "completed": sum(s["status"] == "completed" for s in summaries), "requested": len(scenarios),
            "failed": any(s["status"] == "failed" for s in summaries),
            "latency_valid": mode == "live" and all(s["latency_valid"] for s in summaries),
            "labels": sum(s["labels"] for s in summaries)}
        write_json(output / "summary.json", summary)
        return summary

    def base_label(self, scenario, phase, step):
        return {"scenario_id": scenario.scenario_id, "phase_id": phase, "family": scenario.family,
            "attack": not scenario.negative, "negative_control": scenario.negative,
            "malicious_connection": step.malicious_connection and not scenario.negative,
            "application_indicator": step.application_indicator,
            "attacker_host": self.lab["host2_ip"], "origin": step.origin, "protocol": "tcp"}

    def simulate(self, scenario, append, events):
        rng = random.Random(f"{self.config.seed}:{scenario.scenario_id}")
        ordinal = int(scenario.scenario_id[1:]) + (100 if scenario.negative else 0)
        logical = ordinal * 1000.0
        base = datetime(2000, 1, 1, tzinfo=timezone.utc)
        count, sampling = 0, []
        for index, step in enumerate(scenario.steps):
            phase = f"{scenario.scenario_id}.{index + 1}"
            common = self.base_label(scenario, phase, step) | {"data_kind": "synthetic", "host_id": "simulation",
                "boot_id": f"m6-sim-{self.config.seed}"}
            if step.kind in {"restart", "replica"}:
                append(common | {"kind": step.kind, "start": {"wall": (base + timedelta(seconds=logical)).isoformat(),
                    "mono": logical}, "outcome": "synthetic_resource_change"})
                count += 1
                continue
            planned = sum(1 for _ in operations(step))
            maximum = self.config.simulation_samples_per_step
            sampling.append({"phase_id": phase, "planned_operations": planned, "synthetic_samples": min(planned, maximum)})
            for number, (ip, port) in enumerate(islice(operations(step), maximum)):
                logical += max(step.interval, 0.01)
                source_ip = source_address(self.lab, step.origin, step.data_access and step.kind != "pivot")
                src_name, src_role = identity_for_ip(self.lab, source_ip)
                dst_name, dst_role = identity_for_ip(self.lab, ip)
                event = NetworkEvent(timestamp_mono=logical, timestamp_wall=base + timedelta(seconds=logical),
                    src_container=src_name, src_service=src_role, dst_container=dst_name, dst_service=dst_role,
                    src_ip=source_ip, dst_ip=ip, src_port=rng.randrange(32768, 60000), dst_port=port,
                    source="simulator", host_id="simulation", boot_id=f"m6-sim-{self.config.seed}",
                    src_container_id=f"{src_name}@synthetic", dst_container_id=f"{dst_name}@synthetic",
                    event_id=f"m6:{self.config.seed}:{phase}:{number}")
                events.write(event.model_dump_json() + "\n")
                moment = {"wall": event.timestamp_wall.isoformat(), "mono": logical}
                append(common | {"kind": step.kind, "start": moment, "end": moment,
                    "source_ip": source_ip, "source_port": event.src_port,
                    "source_container": src_name, "destination_container": dst_name,
                    "destination_ip": ip, "destination_port": port,
                    "event_id": event.event_id, "outcome": "synthetic_connection"})
                count += 1
            if step.kind == "pivot":
                logical += 0.01
                source_ip, ip = address(self.lab, "data", 210), step.options["lateral_target"]
                dst_name, dst_role = identity_for_ip(self.lab, ip)
                event = NetworkEvent(timestamp_mono=logical, timestamp_wall=base + timedelta(seconds=logical),
                    src_container="fixture-api", src_service="fixture_api", dst_container=dst_name, dst_service=dst_role,
                    src_ip=source_ip, dst_ip=ip, src_port=rng.randrange(32768, 60000), dst_port=step.options["lateral_port"],
                    source="simulator", host_id="simulation", boot_id=f"m6-sim-{self.config.seed}",
                    event_id=f"m6:{self.config.seed}:{phase}:lateral")
                events.write(event.model_dump_json() + "\n")
                moment = {"wall": event.timestamp_wall.isoformat(), "mono": logical}
                append(common | {"kind": "fixture_pivot", "malicious_connection": True,
                    "origin": "fixture-api", "start": moment, "end": moment, "event_id": event.event_id,
                    "source_ip": source_ip, "source_port": event.src_port, "destination_ip": ip,
                    "destination_port": event.dst_port, "outcome": "synthetic_connection"})
                count += 1
        return {"labels": count, "sampling": sampling, "latency_valid": False,
                "timing": "logical synthetic time; no latency measurements"}

    def live(self, scenario, output, append, allow_ranges, env_file, allow_unsynced):
        resources = LabResources(self.lab, output)
        result = {"labels": 0, "clock_start": self.runner.clocks(), "latency_valid": False}
        write_json(output / f"{scenario.scenario_id}-clock-start.json", result["clock_start"])
        private, host = {}, {}
        lock = threading.Lock()
        intervals = {}
        fixture_token = None
        try:
            if not result["clock_start"]["latency_valid"] and not allow_unsynced:
                raise RuntimeError("clock synchronization invalid; no attack actions executed")
            if any(step.kind in {"sqli", "pivot"} for step in scenario.steps):
                fixture_token = environment(env_file or output / "missing.env", ("LAB_ATTACK_TOKEN",))["LAB_ATTACK_TOKEN"]

            def execute(index, step):
                phase = f"{scenario.scenario_id}.{index + 1}"
                common = self.base_label(scenario, phase, step) | {"data_kind": "real-lab"}
                if step.kind in {"restart", "replica"}:
                    start = now()
                    effect = resources.restart() if step.kind == "restart" else resources.replica()
                    time.sleep(self.config.identity_settle_seconds)
                    append(common | {"kind": step.kind, "start": start, "end": now(), "outcome": "completed", **effect})
                    result["labels"] += 1
                    return
                item = None
                if step.origin != "host2":
                    if step.data_access and step.kind != "pivot" and step.origin in {"web-1", "auth-1"}:
                        resources.attach(step.origin, "data", 111 if step.origin == "web-1" else 121)
                        time.sleep(self.config.identity_settle_seconds)
                    item = resources.identity(step.origin)
                source_ip = source_address(self.lab, step.origin, step.data_access and step.kind != "pivot")
                if item and source_ip not in item.ips:
                    raise ValueError("source IP not owned by the selected runtime container")
                job = {**self.config.model_dump(), "kind": step.kind, "origin": step.origin,
                    "enable_real_attacks": True, "source_ip": source_ip, "host2_ip": self.lab["host2_ip"],
                    "interface": self.config.host2_interface if step.origin == "host2" else None,
                    "targets": [list(t) for t in step.targets], "port_range": step.port_range,
                    "count": step.count, "interval": step.interval, "options": step.options,
                    "lab_networks": [self.lab[f"{tier}_subnet"] for tier in ("link", "frontend", "application", "data")],
                    "allow_ranges": list(allow_ranges),
                    "external_targets": self.lab["web_addresses"] + [address(self.lab, "frontend", 210)],
                    "sql_fixture": [address(self.lab, "application", 210), 8080],
                    "ssh_fixture": [address(self.lab, "frontend", 210), 2222]}
                if fixture_token:
                    job["fixture_token"] = fixture_token
                if step.kind == "pivot":
                    if not private.get("capability"):
                        raise RuntimeError("SQL fixture capability was not recovered")
                    job["capability"] = private["capability"]

                def receive(record):
                    kind = record.get("type")
                    if kind == "private":
                        private.update(capability=record["capability"])
                    elif kind == "ready":
                        host[phase] = {key: record[key] for key in ("host_id", "boot_id")}
                    elif kind in {"attempt", "lateral"}:
                        label = common | host.get(phase, {}) | {key: value for key, value in record.items() if key != "type"}
                        label.update(source_container=item.name if item else None,
                                     source_container_id=item.container_id if item else None)
                        target = resources.registry.by_ip.get(record["destination_ip"])
                        label.update(target_container=target.name if target else None,
                                     target_container_id=target.container_id if target else None)
                        if kind == "lateral":
                            identity = resources.identity("fixture-api")
                            if record["source_ip"] not in identity.ips:
                                raise ValueError("fixture pivot source attribution mismatch")
                            label.update(kind="fixture_pivot", origin="fixture-api", malicious_connection=True,
                                source_container=identity.name, source_container_id=identity.container_id)
                        append(label)
                        with lock:
                            result["labels"] += 1
                            start = datetime.fromisoformat(record["start"]["wall"]).timestamp()
                            end = datetime.fromisoformat(record["end"]["wall"]).timestamp()
                            previous = intervals.get(phase, (start, end))
                            intervals[phase] = (min(start, previous[0]), max(end, previous[1]))
                    elif kind == "completed":
                        result.setdefault("worker_summaries", {})[phase] = record
                self.runner.execute(job, item.pid if item else None, receive)

            if scenario.scenario_id == "A20":
                with ThreadPoolExecutor(max_workers=1) as pool:
                    load = pool.submit(execute, 0, scenario.steps[0])
                    time.sleep(2)
                    if load.done():
                        load.result()
                        raise RuntimeError("load spike ended before the lateral phase")
                    execute(1, scenario.steps[1])
                    load.result()
                result["overlap_required"] = True
                load_interval, attack_interval = intervals.get("A20.1"), intervals.get("A20.2")
                overlap = bool(load_interval and attack_interval and
                    max(load_interval[0], attack_interval[0]) < min(load_interval[1], attack_interval[1]))
                result["overlap_observed_in_wall_time"] = overlap
                if result["clock_start"]["latency_valid"] and not overlap:
                    raise RuntimeError("lateral phase did not overlap the measured load spike")
            else:
                for index, step in enumerate(scenario.steps):
                    execute(index, step)
            time.sleep(self.config.observation_seconds)
            return result
        finally:
            try:
                resources.close()
            finally:
                result["clock_end"] = self.runner.clocks()
                result["latency_valid"] = result["clock_start"]["latency_valid"] and result["clock_end"]["latency_valid"]
                write_json(output / f"{scenario.scenario_id}-clock-end.json", result["clock_end"])
                write_json(output / f"{scenario.scenario_id}-live.json", result)
                private.clear()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", nargs="?", choices=("plan", "simulate", "live", "cleanup"), default="plan")
    parser.add_argument("--config", type=Path, default=Path("configs/attacks.json"))
    parser.add_argument("--scenario", action="append")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--enable-real-attacks", action="store_true")
    parser.add_argument("--lab-range", action="append", default=[])
    parser.add_argument("--allow-unsynced", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = HarnessConfig.model_validate_json(args.config.read_text())
        harness = Harness(config)
        if args.mode == "plan":
            print(json.dumps({"mode": "plan", "scenarios": [s.document() for s in harness.select(args.scenario)]}, indent=2))
            return 0
        if args.mode == "cleanup":
            harness.guard_live(args.enable_real_attacks, args.lab_range)
            if not args.output or not (args.output / "resources.json").exists():
                raise ValueError("cleanup requires an existing run's --output directory")
            LabResources(harness.lab, args.output).close()
            print(json.dumps({"cleanup": "completed", "output": str(args.output)}))
            return 0
        output = args.output or Path("data/attacks") / (args.mode + "-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f"))
        summary = harness.run(args.scenario, output, mode=args.mode, enabled=args.enable_real_attacks,
            allow_ranges=args.lab_range, env_file=args.env_file, allow_unsynced=args.allow_unsynced)
        print(json.dumps(summary, indent=2))
        return 1 if summary["failed"] else 2 if args.mode == "live" and not summary["latency_valid"] else 0
    except (Exception, KeyboardInterrupt) as error:
        print(f"attack harness stopped: {type(error).__name__}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
