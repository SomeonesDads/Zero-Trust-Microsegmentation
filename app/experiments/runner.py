"""M7 baseline capture, paired randomized sweeps and explicit lab execution.

Planning is read-only. Simulation executes detector/dry-run logic, never Locust,
kernel enforcement or an invented IDS. Live mode requires both explicit gates.
"""
import argparse
import asyncio
from contextlib import aclosing, nullcontext
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import time

from app.detection.isolation_forest import IsolationForestDetector
from app.agents.graph_observer import GraphObserver
from app.experiments.config import ExperimentConfig
from app.experiments.delay import DelayedSource
from app.experiments.harness import Harness, Runner, now, write_json, identity_for_ip
from app.experiments.load import LoadSession
from app.experiments.manifest import host_snapshot, manifest, code_digest, probe
from app.experiments.resources import LabResources
from app.experiments.static import StaticBackend, allowlist, artifacts as static_artifacts
from app.experiments.suricata import Suricata, artifacts as ids_artifacts, finding as ids_finding, cleanup as ids_cleanup
from app.orchestration.asyncio_orchestrator import Orchestrator
from app.orchestration.langgraph_adapter import LangGraphOrchestrator
from app.metrics.resources import ResourceSampler
from app.policies.enforcement import DryRunEnforcer
from app.policies.tc_ebpf import TcEBPFBackend, ContainmentNotVerifiable
from app.storage import RunStore, read_events, store_call
from app.telemetry.live import LiveSource
from app.telemetry.identity import IdentityRegistry
from app.telemetry.simulator import SimulatorSource, baseline_events
from app.training import train
from lab.topology import address, build_topology


class Capture:
    """A complete evidence stream: fail at the budget instead of rotating away data."""
    def __init__(self, source, path, budget, callback=None):
        self.source, self.path, self.budget, self.callback = source, path, budget, callback
        self.count = self.connections = self.bytes = 0
        self.first = self.last = None

    async def events(self):
        with self.path.open("x") as handle:
            try:
                async with aclosing(self.source.events()) as stream:
                    async for event in stream:
                        data = event.model_dump_json() + "\n"
                        self.bytes += len(data.encode())
                        if self.bytes > self.budget:
                            raise RuntimeError("capture budget exceeded; evidence was not overwritten")
                        handle.write(data)
                        self.count += 1
                        self.connections += int(event.counts_as_connection)
                        self.first = event.timestamp_mono if self.first is None else self.first
                        self.last = event.timestamp_mono
                        if self.callback:
                            await self.callback(event)
                        yield event
            finally:
                handle.flush()
                os.fsync(handle.fileno())

    def summary(self):
        duration = self.last - self.first if self.first is not None else 0
        return {"events": self.count, "connection_events": self.connections, "bytes": self.bytes,
            "event_coverage_seconds": duration,
            "connection_events_per_second": self.connections / duration if duration > 0 else None}


class LabLock:
    """One experiment supervisor per lab; leave an inert lock file after release."""
    def __init__(self, name):
        self.path = Path("/tmp") / f"ztm-m7-{name}.lock"

    def __enter__(self):
        import fcntl
        descriptor = os.open(self.path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self.handle = os.fdopen(descriptor, "w")
        try:
            info = os.fstat(descriptor)
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise PermissionError("experiment lock must be private and owned by the supervisor")
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            self.handle.close()
            raise
        return self

    def __exit__(self, *_):
        self.handle.close()


async def drain(source):
    async with aclosing(source.events()) as stream:
        async for _ in stream:
            pass


async def stop_task(task):
    if task:
        task.cancel()
        results = await asyncio.gather(task, return_exceptions=True)
        if isinstance(results[0], BaseException) and not isinstance(results[0], asyncio.CancelledError):
            raise results[0]


async def pause(seconds, tasks=(), load=None):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        for task in tasks:
            if task.done():
                await task
                raise RuntimeError("experiment pipeline stopped unexpectedly")
        if load:
            load.check()
        await asyncio.sleep(min(.25, max(0, until - time.monotonic())))


async def ready(source, task):
    until = time.monotonic() + 60
    while not source.health()["ebpf_ready"]:
        if time.monotonic() > until:
            raise TimeoutError("eBPF collector readiness timed out")
        await pause(.1, (task,))


def telemetry_valid(health, collector_was_ready=False):
    ebpf = health.get("ebpf", {})
    return (health.get("ebpf_ready", False) or collector_was_ready) and bool(ebpf) and not any(health.get(key, 0) for key in
        ("queue_dropped", "invalid", "conntrack_overruns")) and not any(ebpf.get(key, 0) for key in
        ("perf_lost", "submit_failed", "entry_map_failed"))


class ExperimentOrchestrator(Orchestrator):
    """Continue after rejected proposals; unexpected kernel/rollback failures stop the run."""
    async def policy_action(self, action, argument):
        try:
            return await super().policy_action(action, argument)
        except (ValueError, ContainmentNotVerifiable):
            if action != "propose":
                raise
            self.metrics["rejected_proposals"] = self.metrics.get("rejected_proposals", 0) + 1
            return None


class LangGraphExperimentOrchestrator(LangGraphOrchestrator, ExperimentOrchestrator):
    """Same experiment proposal rejection semantics with LangGraph scheduling."""


class Experiments:
    def __init__(self, config):
        self.config = config
        self.harness = Harness(config.harness)
        self.lab = self.harness.lab

    def guard(self, attacks, enforcement, ranges):
        self.harness.guard_live(attacks, ranges)
        if not enforcement:
            raise ValueError("live comparisons require --enable-real-enforcement as well as --enable-real-attacks")

    def _new(self, output):
        output.mkdir(parents=True, mode=0o700, exist_ok=False)

    def preflight(self):
        registry = IdentityRegistry(self.lab["name"])
        registry.refresh()
        expected = {f"clab-{self.lab['name']}-{name}" for name, node in build_topology(self.lab)["topology"]["nodes"].items()
            if node["kind"] == "linux"}
        if {item.name for item in registry.containers.values()} != expected:
            raise RuntimeError("running lab does not match fixture topology; recover leftovers before experiments")
        host_ns = Path("/proc/self/ns/net").stat().st_ino
        if any(item.netns_id == host_ns for item in registry.containers.values()):
            raise RuntimeError("lab source unexpectedly shares the host network namespace")
        return registry.snapshot()

    async def baseline(self, output, mode, ranges=(), env_file=None):
        self._new(output)
        live = mode == "live"
        info = manifest(self.config, self.lab, "real-testbed" if live else "synthetic", "baseline", live=live)
        info.update(requested_http_rps=self.config.baseline_rps, requested_duration_seconds=self.config.baseline_seconds,
            timing="measured" if live else "logical synthetic time; no load/performance measurements")
        write_json(output / "manifest.json", info)
        source = capture = task = load = resource_task = None
        failure = None
        started = time.monotonic()
        try:
            if live:
                info["identities_start"] = await asyncio.to_thread(self.preflight)
                info["clock_start"] = await asyncio.to_thread(self.harness.runner.clocks)
                if not info["clock_start"]["latency_valid"]:
                    raise RuntimeError("both hosts need valid synchronized clocks before baseline capture")
                source = LiveSource(self.config.harness.lab_config, self.config.collector_python,
                    queue_size=self.config.telemetry_queue_size)
                capture = Capture(source, output / "events.jsonl", self.config.capture_max_bytes)
                task = asyncio.create_task(drain(capture))
                sampler = ResourceSampler(output / "resources.jsonl", source)
                resource_task = asyncio.create_task(sampler.run())
                await ready(source, task)
                info["collector_was_ready"] = True
                load = LoadSession(self.config, self.lab, output / "load", self.config.baseline_rps,
                    self.config.harness.seed, ranges, env_file)
                await asyncio.to_thread(load.start)
                info["measurement_start"] = now()
                await pause(self.config.baseline_seconds, (task,), load)
                info["measurement_end"] = now()
            else:
                events = baseline_events(self.config.harness.seed, 2000)
                first, span = events[0].timestamp_mono, events[-1].timestamp_mono - events[0].timestamp_mono
                base = datetime(2000, 1, 1, tzinfo=timezone.utc)
                with (output / "events.jsonl").open("x") as handle:
                    for event in events:
                        src = address(self.lab, "data" if event.src_service == "api" else "application",
                            {"web": 11, "api": 31}[event.src_service])
                        dst = address(self.lab, "data" if event.dst_service in {"redis", "postgres"} else "application",
                            {"api": 31, "auth": 21, "redis": 41, "postgres": 51}[event.dst_service])
                        logical = (event.timestamp_mono - first) / span * self.config.baseline_seconds
                        handle.write(event.model_copy(update={"src_ip": src, "dst_ip": dst,
                            "timestamp_mono": logical, "timestamp_wall": base + timedelta(seconds=logical)}).model_dump_json() + "\n")
            # Stop measurements before training; no attacks or policies during baseline.
        except BaseException as error:
            failure = error
        finally:
            for action in ([lambda: asyncio.to_thread(load.stop)] if load else []) + ([lambda: stop_task(task)] if task else []):
                try:
                    result = await action()
                    if isinstance(result, dict):
                        info["load"] = result
                        info["achieved_http_rps"] = result["achieved_http_rps"]
                except BaseException as error:
                    failure = failure or error
            if resource_task:
                try:
                    await stop_task(resource_task)
                    await store_call(sampler.sample)
                except BaseException as error:
                    failure = failure or error
            if source:
                info["telemetry"] = source.health()
                info["capture"] = capture.summary()
                info["connection_events_per_second"] = capture.summary()["connection_events_per_second"]
                if not telemetry_valid(source.health(), info.get("collector_was_ready", False)):
                    failure = failure or RuntimeError("baseline telemetry loss/unready collector; do not train on incomplete capture")
            if live:
                info["clock_end"] = await asyncio.to_thread(self.harness.runner.clocks)
                info["latency_valid"] = info.get("clock_start", {}).get("latency_valid", False) and info["clock_end"]["latency_valid"]
                if not info["latency_valid"]:
                    failure = failure or RuntimeError("baseline clocks invalid")
            info["host_end"] = host_snapshot(self.lab["name"], live)
            info["elapsed_wall_seconds"] = time.monotonic() - started
            info["status"] = "failed" if failure else "captured"
            if failure:
                info["error_type"] = type(failure).__name__
            write_json(output / "manifest.json", info)
        if failure:
            raise failure
        try:
            training = await asyncio.to_thread(train, str(output / "events.jsonl"), str(output / "model.json"),
                self.config.window_seconds, self.config.false_positive_target, self.config.harness.seed)
            if live and "ebpf" not in training["sources"]:
                raise RuntimeError("baseline has no eBPF observations")
            def graph_artifacts():
                observer = GraphObserver()
                def observed():
                    for event in read_events(output / "events.jsonl"):
                        observer.observe(event)
                        yield event
                pairs, essential = allowlist(observed(), self.lab, self.config.control)
                static_artifacts(output / "static", pairs, essential, self.lab["name"])
                ids_artifacts(output / "suricata", self.lab)
                write_json(output / "graph.json", observer.snapshot())
                write_json(output / "instances.json", observer.snapshot("instances"))
            await asyncio.to_thread(graph_artifacts)
            info.update(training=training, detector_threshold=training["threshold"],
                model_sha256=sha256((output / "model.json").read_bytes()).hexdigest(), status="completed")
        except BaseException as error:
            info.update(status="failed", error_type=type(error).__name__)
            raise
        finally:
            write_json(output / "manifest.json", info)
        return info

    def check_baseline(self, path, mode):
        info = json.loads((path / "manifest.json").read_text())
        kind = "real-testbed" if mode == "live" else "synthetic"
        if info["data_kind"] != kind or info["status"] != "completed":
            raise ValueError("baseline must be completed and use the same real/synthetic data kind")
        if info["lab_sha256"] != sha256(Path(self.config.harness.lab_config).read_bytes()).hexdigest():
            raise ValueError("baseline lab topology differs")
        if info["model_sha256"] != sha256((path / "model.json").read_bytes()).hexdigest():
            raise ValueError("baseline model hash changed")
        model = IsolationForestDetector.load(path / "model.json")
        if model.window_seconds != self.config.window_seconds or model.false_positive_target != self.config.false_positive_target:
            raise ValueError("model calibration/window differs from experiment config")
        if mode == "live" and (not info["latency_valid"] or "ebpf" not in model.metadata["sources"] or "simulator" in model.metadata["sources"]):
            raise ValueError("live experiments require valid clocks and a real eBPF-trained baseline")
        if not self.config.development and (info["development"] or info["requested_duration_seconds"] < 1800):
            raise ValueError("production sweep requires a full 30-minute baseline")
        return info

    async def sweep(self, output, baseline, mode, ranges=(), env_file=None, resume=False):
        baseline_info = self.check_baseline(baseline, mode)
        rows = self.config.matrix()
        if not resume:
            self._new(output)
            write_json(output / "matrix.json", {**self.config.plan(), "data_kind": baseline_info["data_kind"],
                "baseline": str(baseline.resolve()), "model_sha256": baseline_info["model_sha256"], "rows": rows,
                "code_sha256": code_digest(), "git_commit": probe(["git", "rev-parse", "HEAD"])})
        else:
            previous = json.loads((output / "matrix.json").read_text())
            if any(previous[key] != value for key, value in {"config_sha256": self.config.digest(),
                "data_kind": baseline_info["data_kind"], "model_sha256": baseline_info["model_sha256"], "rows": rows}.items()):
                raise ValueError("resume requires identical config, matrix, data kind and model")
            if previous.get("code_sha256") != code_digest() or previous.get("git_commit") != probe(["git", "rev-parse", "HEAD"]):
                raise ValueError("resume requires identical implementation and git commit")
        completed = 0
        for row in rows:
            trial = output / row["id"]
            if trial.exists():
                previous = json.loads((trial / "manifest.json").read_text())
                if resume and previous["status"] == "completed":
                    completed += 1
                    continue
                raise RuntimeError("incomplete trial exists; recover its resources and use a fresh sweep directory")
            try:
                await self.trial(trial, baseline, row, mode, ranges, env_file)
            except BaseException:
                write_json(output / "summary.json", {"completed": completed, "planned": len(rows),
                    "data_kind": baseline_info["data_kind"], "status": "failed", "failed_trial": row["id"]})
                raise
            completed += 1
            write_json(output / "summary.json", {"completed": completed, "planned": len(rows),
                "data_kind": baseline_info["data_kind"], "status": "completed" if completed == len(rows) else "running"})
        return {"completed": completed, "planned": len(rows), "data_kind": baseline_info["data_kind"]}

    async def trial(self, output, baseline, row, mode, ranges, env_file):
        self._new(output)
        live = mode == "live"
        info = manifest(self.config, self.lab, "real-testbed" if live else "synthetic", "trial", live=live)
        model = IsolationForestDetector.load(baseline / "model.json")
        info.update(condition=row, seed=row["seed"], requested_http_rps=row["requested_http_rps"],
            orchestrator=self.config.orchestrator,
            detector_threshold=model.threshold, model_sha256=sha256((baseline / "model.json").read_bytes()).hexdigest(),
            baseline_manifest_sha256=sha256((baseline / "manifest.json").read_bytes()).hexdigest(),
            enforcement_mode="auto-approve" if live else "dry-run", comparison=row["variant"],
            shipping_delay_seconds=self.config.shipping_delay_seconds if row["variant"] == "siem-emulated" else 0)
        write_json(output / "manifest.json", info)
        try:
            if live:
                await self.live_trial(output, baseline, row, model, info, ranges, env_file)
            else:
                await self.simulate_trial(output, baseline, row, model, info)
            info["status"] = "completed"
        except BaseException as error:
            info.update(status="failed", error_type=type(error).__name__)
            raise
        finally:
            info["host_end"] = host_snapshot(self.lab["name"], live)
            write_json(output / "manifest.json", info)

    async def simulate_trial(self, output, baseline, row, model, info):
        harness = Harness(self.config.harness.model_copy(update={"seed": row["seed"]}))
        result = await asyncio.to_thread(harness.run, [row["scenario"]], output / "attacks", mode="simulate")
        if result["failed"]:
            raise RuntimeError("synthetic attack rehearsal failed")
        events = list(read_events(output / "attacks" / "events.jsonl"))
        variant = row["variant"]
        if variant == "suricata":
            ids_artifacts(output / "suricata", self.lab)
            info["comparison_execution"] = "rules/config generated; Suricata not executed in simulation"
            info["engine_executed"] = False
        elif variant == "static":
            pairs = {tuple(pair) for pair in json.loads((baseline / "static" / "allowlist.json").read_text())["pairs"]}
            with (output / "static-decisions.jsonl").open("x") as handle:
                for event in events:
                    handle.write(json.dumps({"event_id": event.stable_id(), "would_permit":
                        (event.src_ip, event.dst_ip, event.dst_port) in pairs, "data_kind": "synthetic"}) + "\n")
            info["comparison_execution"] = "fixed allow-list projection only; no kernel enforcement"
        else:
            store = RunStore(output / "pipeline", self.config.capture_max_bytes, 1)
            # Rehearse detector warm-up with declared synthetic benign context.
            # This sample count does not represent the configured HTTP RPS.
            template = list(read_events(baseline / "events.jsonl"))[:120]
            first = min(event.timestamp_mono for event in events) if events else self.config.window_seconds * 3
            context = []
            for index, event in enumerate(template):
                moment = first - self.config.window_seconds * 2 + index / len(template) * self.config.window_seconds * 2
                context.append(event.model_copy(update={"timestamp_mono": moment,
                    "timestamp_wall": datetime(2000, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=moment),
                    "event_id": f"m7-context:{row['seed']}:{index}",
                    "src_container_id": event.src_container + "@synthetic", "dst_container_id": event.dst_container + "@synthetic"}))
            with (output / "background-events.jsonl").open("x") as handle:
                for event in context:
                    handle.write(event.model_dump_json() + "\n")
            info["synthetic_background"] = {"events": len(context), "malicious": False,
                "scope": "detector warm-up samples; no HTTP load measurement"}
            controller_class = LangGraphOrchestrator if self.config.orchestrator == "langgraph" else Orchestrator
            controller = controller_class(SimulatorSource(context + events), detector=model, store=store,
                enforcer=DryRunEnforcer(store=store))
            await controller.run()
            info["pipeline"] = controller.metrics
            info["comparison_execution"] = ("SIEM correlation dry-run; configured shipping delay not wall-clock simulated"
                if variant == "siem-emulated" else "adaptive detector and dry-run policy agent")
        info.update(latency_valid=False, timing="synthetic rehearsal; no measured load, containment or latency",
            attack_summary=result, clocks={"status": "not sampled for synthetic data"})

    async def live_trial(self, output, baseline, row, model, info, ranges, env_file):
        resources = LabResources(self.lab, output)
        live_source = LiveSource(self.config.harness.lab_config, self.config.collector_python,
            queue_size=self.config.telemetry_queue_size)
        capture = Capture(live_source, output / "events.jsonl", self.config.capture_max_bytes)
        task = auxiliary = attack_task = resource_task = None
        backend = enforcer = ids = load = delayed = controller = None
        sampler = None
        store = RunStore(output / "pipeline", self.config.capture_max_bytes, 1)
        failure = None
        try:
            info["identities_start"] = await asyncio.to_thread(self.preflight)
            info["clock_start"] = await asyncio.to_thread(self.harness.runner.clocks)
            if not info["clock_start"]["latency_valid"]:
                raise RuntimeError("invalid clock synchronization; trial aborted before attacks")
            # Keep attack paths alive until detector response and rollback finish.
            await asyncio.to_thread(resources.attach, "web-1", "data", 111)
            await asyncio.to_thread(resources.attach, "auth-1", "data", 121)
            variant = row["variant"]
            if variant == "static":
                pairs = [tuple(pair) for pair in json.loads((baseline / "static" / "allowlist.json").read_text())["pairs"]]
                backend = StaticBackend(output / "enforcement", self.config.control,
                    self.config.harness.lab_config, pairs, self.config.clang)
                await asyncio.to_thread(backend.start)
                await asyncio.to_thread(backend.registry.refresh)
                web = resources.identity("web-1")
                redis = backend.registry.by_ip[address(self.lab, "data", 41)]
                probe = (web.pid, address(self.lab, "data", 111), address(self.lab, "data", 41), 6379)
                if not await asyncio.to_thread(backend._probe, *probe):
                    raise RuntimeError("static denied-path preflight was not initially reachable")
                await asyncio.to_thread(backend.refresh)
                info["static_verification"] = dict(
                    blocked=not await asyncio.to_thread(backend._probe, *probe),
                    target_healthy=await asyncio.to_thread(backend._probe, redis.pid, probe[2], probe[2], 6379),
                    benign=await asyncio.to_thread(backend._control_reachable),
                    verified_at=now(), scope="preflight web-to-Redis; not attack-specific containment latency")
                if not all(info["static_verification"][key] for key in ("blocked", "target_healthy", "benign")):
                    raise RuntimeError("static blocking/benign-path verification failed")
                allowed = set(pairs)
                async def decision(event):
                    if event.counts_as_connection:
                        await store_call(store.append, "static-decisions", {"event_id": event.stable_id(),
                            "timestamp_mono": event.timestamp_mono, "policy_verdict": "allow" if
                            (event.src_ip, event.dst_ip, event.dst_port) in allowed else "deny",
                            "scope": "fixed policy projection; individual packet drop not verified"})
                capture.callback = decision
                async def maintain():
                    while True:
                        await asyncio.sleep(1)
                        await store_call(backend.refresh)
                auxiliary = asyncio.create_task(maintain())
                task = asyncio.create_task(drain(capture))
            else:
                backend = TcEBPFBackend(output / "enforcement", self.config.control,
                    self.config.harness.lab_config, self.config.clang)
                await asyncio.to_thread(backend.start)
                enforcer = DryRunEnforcer("auto-approve", backend, store)
                if variant == "suricata":
                    ids = Suricata(self.lab, output / "suricata")
                    info["suricata"] = await asyncio.to_thread(ids.start)
                    async def signatures():
                        refreshed = checked = 0
                        while True:
                            if time.monotonic() - refreshed >= 5:
                                await store_call(backend.registry.refresh)
                                refreshed = time.monotonic()
                            if time.monotonic() - checked >= 1:
                                await asyncio.to_thread(ids.check)
                                checked = time.monotonic()
                            for record in await asyncio.to_thread(ids.poll):
                                found = ids_finding(record, backend.registry)
                                if found:
                                    await store_call(store.append, "findings", found)
                                    if found.attribution == "resolved" and found.evidence_layer == "connection":
                                        try:
                                            await store_call(enforcer.propose, found)
                                        except (ValueError, ContainmentNotVerifiable):
                                            info["ids_rejected_proposals"] = info.get("ids_rejected_proposals", 0) + 1
                            await asyncio.sleep(.25)
                    auxiliary = asyncio.create_task(signatures())
                    task = asyncio.create_task(drain(capture))
                else:
                    source = capture
                    if variant == "siem-emulated":
                        source = delayed = DelayedSource(capture, self.config.shipping_delay_seconds,
                            self.config.shipping_queue_size)
                    controller_class = LangGraphExperimentOrchestrator if self.config.orchestrator == "langgraph" else ExperimentOrchestrator
                    controller = controller_class(source, detector=model, enforcer=enforcer, store=store,
                        queue_size=self.config.analysis_queue_size, sample_resources=False)
                    task = asyncio.create_task(controller.run())
            await ready(live_source, task)
            sampler = ResourceSampler(output / "resources.jsonl", live_source, ids)
            resource_task = asyncio.create_task(sampler.run())
            info["collector_was_ready"] = True
            load = LoadSession(self.config, self.lab, output / "load", row["requested_http_rps"],
                row["seed"], ranges, env_file)
            await asyncio.to_thread(load.start)
            tasks = tuple(t for t in (task, auxiliary) if t)
            await pause(max(self.config.warmup_seconds, self.config.harness.identity_settle_seconds,
                self.config.window_seconds), tasks, load)
            info["attack_start"] = now()
            harness = Harness(self.config.harness.model_copy(update={"seed": row["seed"]}))
            attack_task = asyncio.create_task(asyncio.to_thread(harness.run, [row["scenario"]], output / "attacks",
                mode="live", enabled=True, allow_ranges=ranges, env_file=env_file))
            # Keep supervision active while the blocking attack worker runs.
            while not attack_task.done():
                await pause(.25, tasks, load)
            info["attack_summary"] = await attack_task
            # A response can prevent later stages. Retain partial truth without
            # automatically crediting containment for an incomplete recipe.
            info["attack_execution_completed"] = not bool(info["attack_summary"]["failed"])
            await pause(self.config.observation_seconds + (self.config.shipping_delay_seconds
                if variant == "siem-emulated" else 0), tasks, load)
            info["observation_end"] = now()
        except BaseException as error:
            failure = error
        finally:
            # to_thread cannot cancel a subprocess harness safely: wait for its
            # bounded worker and scoped cleanup before removing shared wiring.
            if attack_task and not attack_task.done():
                try:
                    await asyncio.shield(attack_task)
                except BaseException as error:
                    failure = failure or error
            actions = []
            if resource_task:
                actions.append(("resource-sampler", lambda: stop_task(resource_task)))
            if auxiliary:
                actions.append(("auxiliary", lambda: stop_task(auxiliary)))
            if task:
                actions.append(("pipeline", lambda: stop_task(task)))
            if backend:
                actions.append(("enforcement", lambda: store_call(enforcer.close if enforcer and not controller else backend.close)))
            if load:
                actions.append(("load", lambda: asyncio.to_thread(load.stop)))
            if ids:
                actions.append(("ids", lambda: asyncio.to_thread(ids.close)))
            actions.append(("resources", lambda: asyncio.to_thread(resources.close)))
            for name, action in actions:
                try:
                    value = await action()
                    if name == "load" and value:
                        info.update(load=value, achieved_http_rps=value["achieved_http_rps"])
                    if name == "enforcement" and isinstance(backend, StaticBackend) and info.get("static_verification"):
                        source = resources.identity("web-1")
                        restored = await asyncio.to_thread(backend._probe, source.pid, address(self.lab, "data", 111),
                            address(self.lab, "data", 41), 6379)
                        info["static_verification"]["rollback_restored"] = restored
                        if not restored:
                            raise RuntimeError("static rollback removed filters but connectivity did not restore")
                except BaseException as error:
                    info.setdefault("cleanup_errors", []).append({"stage": name, "error_type": type(error).__name__})
                    failure = failure or error
            store.close()
            info["telemetry"] = live_source.health()
            info["capture"] = capture.summary()
            info["connection_events_per_second"] = capture.summary()["connection_events_per_second"]
            info["telemetry_complete"] = telemetry_valid(live_source.health(), info.get("collector_was_ready", False))
            info["pipeline_rotations"] = store.rotations
            if sampler:
                info["resource_sampling"] = {"samples": sampler.samples, "read_errors": sampler.errors}
            info["telemetry_complete"] &= not any(store.rotations.values())
            if controller:
                info["pipeline"] = controller.metrics
                info["agent_resources"] = controller.stage_meter.snapshot()
                info["telemetry_complete"] &= not controller.metrics["analysis_queue_dropped"]
            if delayed:
                info["shipping"] = delayed.stats
                info["telemetry_complete"] &= not delayed.stats["shipping_dropped"]
            if ids:
                info["suricata_stats"] = ids.stats
                capture_stats = ids.stats.get("capture", {})
                info["telemetry_complete"] &= bool(ids.stats) and not capture_stats.get("kernel_drops", 0)
            info["clock_end"] = await asyncio.to_thread(self.harness.runner.clocks)
            info["latency_valid"] = bool(info.get("clock_start", {}).get("latency_valid") and
                info["clock_end"]["latency_valid"] and info.get("attack_summary", {}).get("latency_valid"))
            info["measurement_eligible"] = bool(info["latency_valid"] and info["telemetry_complete"] and
                info.get("attack_execution_completed") and not failure)
        if failure:
            raise failure


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("plan", "baseline", "sweep", "cleanup"), nargs="?", default="plan")
    parser.add_argument("--config", type=Path, default=Path("configs/experiments.json"))
    parser.add_argument("--mode", choices=("simulate", "live"), default="simulate")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--env-file", type=Path)
    parser.add_argument("--lab-range", action="append", default=[])
    parser.add_argument("--enable-real-attacks", action="store_true")
    parser.add_argument("--enable-real-enforcement", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    try:
        config = ExperimentConfig.model_validate_json(args.config.read_text())
        experiment = Experiments(config)
        if args.command == "plan":
            print(json.dumps(config.plan(), indent=2))
            return 0
        if args.mode == "live" or args.command == "cleanup":
            experiment.guard(args.enable_real_attacks, args.enable_real_enforcement, args.lab_range)
        if not args.output:
            raise ValueError("--output must name a new experiment directory")
        if args.command == "cleanup":
            if not args.output.is_dir():
                raise ValueError("cleanup needs an existing trial directory")
            # Use after a hard crash, before starting another controller.
            with LabLock(experiment.lab["name"]):
                backend = TcEBPFBackend(args.output / "enforcement", config.control,
                    config.harness.lab_config, config.clang)
                backend.start()
                backend.close()
                ids_cleanup(args.output / "suricata")
                if (args.output / "resources.json").exists():
                    LabResources(experiment.lab, args.output).close()
            print(json.dumps({"cleanup": "completed"}))
            return 0
        if args.command == "sweep" and not args.baseline:
            raise ValueError("sweep requires --baseline")
        with LabLock(experiment.lab["name"]) if args.mode == "live" else nullcontext():
            result = asyncio.run(experiment.baseline(args.output, args.mode, args.lab_range, args.env_file) if args.command == "baseline"
                else experiment.sweep(args.output, args.baseline, args.mode, args.lab_range, args.env_file, args.resume))
        print(json.dumps(result, indent=2))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print(f"experiment stopped: {type(error).__name__}: {error}" if isinstance(error, ValueError)
            else f"experiment stopped: {type(error).__name__}; inspect the run manifest", file=os.sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
