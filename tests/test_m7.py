"""M7 data integrity, actual packet matcher, protocol and failure supervision."""
import asyncio
import base64
import ctypes
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import platform
import shutil
import struct
import subprocess
from types import SimpleNamespace

import pytest

from app.experiments.config import ExperimentConfig
from app.experiments.delay import DelayedSource
from app.experiments.harness import HarnessConfig
from app.experiments.load import LoadSession
from app.experiments.load_worker import stats, validate
from app.experiments.runner import Capture, Experiments, ExperimentOrchestrator, LabLock, main, telemetry_valid
from app.experiments.static import StaticBackend, c_program, allowlist, artifacts
from app.experiments.suricata import finding, rules, configuration, Suricata, cleanup
from app.models import NetworkEvent
from app.policies.enforcement import DryRunEnforcer, EnforcementBackend
from app.policies.tc_ebpf import TcEBPFBackend, ContainmentNotVerifiable, PREFERENCE
from app.telemetry.identity import ContainerIdentity, IdentityRegistry
from app.telemetry.simulator import SimulatorSource


def dev(**changes):
    return ExperimentConfig(development=True, baseline_seconds=60, loads=[100], trials=1,
        scenarios=["A11", "N01"], **changes)


def event(**changes):
    return NetworkEvent(timestamp_mono=1, src_container="web-1", src_service="web", dst_container="api-1",
        dst_service="api", src_ip="10.77.20.11", dst_ip="10.77.20.31", dst_port=8080, **changes)


def test_full_matrix_reproducible_balanced_and_paired():
    config = ExperimentConfig()
    rows = config.matrix()
    assert len(rows) == 23 * 4 * 10 * 4 == 3680
    assert rows == ExperimentConfig().matrix()
    assert len({row["id"] for row in rows}) == len(rows)
    groups = {}
    for row in rows:
        key = (row["scenario"], row["requested_http_rps"], row["repetition"])
        groups.setdefault(key, []).append(row)
    assert all(len({r["seed"] for r in group}) == 1 and len(group) == 4 for group in groups.values())
    assert config.plan()["baseline_seconds"] == 1800
    changed = ExperimentConfig(harness=HarnessConfig(seed=99)).matrix()
    assert [r["id"] for r in rows] != [r["id"] for r in changed]


@pytest.mark.parametrize("changes", [dict(baseline_seconds=60), dict(trials=9), dict(loads=[100]),
    dict(variants=["adaptive"]), dict(scenarios=["A01"]), dict(shipping_delay_seconds=59),
    dict(loads=[100, 100]), dict(scenarios=["A21"])])
def test_incomplete_or_invalid_production_conditions_rejected(changes):
    with pytest.raises(ValueError):
        ExperimentConfig(**changes)


def test_plan_is_read_only_and_live_needs_both_gates(tmp_path, monkeypatch, capsys):
    config = tmp_path / "config.json"
    config.write_text(dev().model_dump_json())
    monkeypatch.setattr("subprocess.Popen", lambda *a, **kw: pytest.fail("plan launched a process"))
    assert main(["plan", "--config", str(config)]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "plan"
    output = tmp_path / "no-live"
    assert main(["baseline", "--config", str(config), "--mode", "live", "--output", str(output)]) == 1
    assert not output.exists()
    experiment = Experiments(dev())
    monkeypatch.setattr(experiment.harness, "guard_live", lambda *a: None)
    with pytest.raises(ValueError, match="enforcement"):
        experiment.guard(True, False, ["10.77.0.0/16"])


@pytest.mark.asyncio
async def test_baseline_training_sweep_resume_and_no_fabricated_measurements(tmp_path):
    experiment = Experiments(dev())
    baseline = tmp_path / "baseline"
    report = await experiment.baseline(baseline, "simulate")
    assert report["status"] == "completed" and report["data_kind"] == "synthetic"
    assert report["training"]["duration_seconds"] == 60
    assert report["model_sha256"] and report["code_sha256"] and report["git_commit"]
    policies = json.loads((baseline / "static/networkpolicies.json").read_text())
    assert policies["items"] and policies["kind"] == "List"
    output = tmp_path / "sweep"
    result = await experiment.sweep(output, baseline, "simulate")
    assert result["completed"] == 8
    for path in output.glob("*/manifest.json"):
        info = json.loads(path.read_text())
        assert info["status"] == "completed" and info["detector_threshold"] is not None
        assert info["achieved_http_rps"] is None and info["connection_events_per_second"] is None
        assert not info["latency_valid"] and info["data_kind"] == "synthetic"
        if info["comparison"] == "suricata":
            assert info["engine_executed"] is False
    assert await experiment.sweep(output, baseline, "simulate", resume=True) == result
    with pytest.raises(ValueError, match="same real/synthetic"):
        experiment.check_baseline(baseline, "live")
    (baseline / "model.json").write_text("changed")
    with pytest.raises(ValueError, match="hash changed"):
        experiment.check_baseline(baseline, "simulate")


@pytest.mark.asyncio
async def test_failed_trial_manifest_and_sweep_checkpoint(tmp_path, monkeypatch):
    experiment = Experiments(dev(variants=["adaptive"]))
    baseline = tmp_path / "baseline"
    await experiment.baseline(baseline, "simulate")
    async def broken(*args):
        raise RuntimeError("injected failure")
    monkeypatch.setattr(experiment, "simulate_trial", broken)
    with pytest.raises(RuntimeError):
        await experiment.sweep(tmp_path / "sweep", baseline, "simulate")
    summary = json.loads((tmp_path / "sweep/summary.json").read_text())
    assert summary["status"] == "failed" and summary["completed"] == 0
    info = json.loads((tmp_path / "sweep" / summary["failed_trial"] / "manifest.json").read_text())
    assert info["status"] == "failed" and info["error_type"] == "RuntimeError"
    with pytest.raises(RuntimeError, match="incomplete trial"):
        await experiment.sweep(tmp_path / "sweep", baseline, "simulate", resume=True)


@pytest.mark.asyncio
async def test_capture_budget_keeps_partial_evidence_instead_of_rotating(tmp_path):
    sample = event()
    capture = Capture(SimulatorSource([sample, sample]), tmp_path / "events.jsonl", len(sample.model_dump_json()) + 5)
    with pytest.raises(RuntimeError, match="budget"):
        async for _ in capture.events():
            pass
    assert len((tmp_path / "events.jsonl").read_text().splitlines()) == 1
    assert capture.summary()["events"] == 1


@pytest.mark.asyncio
async def test_siem_shipping_delays_ingestion_without_changing_event_timestamps():
    current = [0.0]
    async def sleep(seconds):
        current[0] += seconds
        await asyncio.sleep(0)
    source = DelayedSource(SimulatorSource([event()]), delay=60,
        clock=lambda: current[0], sleep=sleep)
    result = [sample async for sample in source.events()]
    assert result[0].timestamp_mono == 1
    assert current[0] >= 60 and source.stats["minimum_observed_shipping_seconds"] >= 60
    assert source.stats["shipped"] == 1 and not source.stats["shipping_dropped"]
    with pytest.raises(ValueError):
        DelayedSource(SimulatorSource([]), delay=1)


@pytest.mark.asyncio
async def test_siem_overflow_is_loss_and_reader_failure_propagates():
    current = [0.0]
    async def sleep(seconds):
        current[0] += seconds
        await asyncio.sleep(0)
    source = DelayedSource(SimulatorSource([event() for _ in range(10)]), capacity=1,
        clock=lambda: current[0], sleep=sleep)
    result = [sample async for sample in source.events()]
    assert source.stats["shipping_dropped"] > 0
    assert len(result) + source.stats["shipping_dropped"] == 10
    class Broken:
        async def events(self):
            raise RuntimeError("collector failed")
            yield
    with pytest.raises(RuntimeError, match="collector failed"):
        async for _ in DelayedSource(Broken()).events():
            pass


def load_job():
    return dict(enable_real_load=True, source_ip="10.77.0.2", target="10.77.10.11", port=8080,
        interface="lab0", web_addresses=["10.77.10.11"], allow_ranges=["10.77.0.0/16"],
        users=100, rps=2000, max_seconds=3000, locustfile="/opt/ztm/load/locustfile.py",
        lab_config="/opt/ztm/configs/lab-m6.json", SHOP_USERNAME="shopper", SHOP_PASSWORD="secret", seed=7)


@pytest.mark.parametrize("changes", [dict(enable_real_load=False), dict(target="8.8.8.8"), dict(port=80),
    dict(allow_ranges=["0.0.0.0/0"]), dict(source_ip="192.168.1.5"), dict(rps=2001), dict(interface="lab0;id")])
def test_load_worker_rejects_unsafe_jobs(changes):
    validate(load_job())
    with pytest.raises(ValueError):
        validate(load_job() | changes)


def test_locust_csv_uses_measured_rate_and_failure_counts(tmp_path):
    path = tmp_path / "stats.csv"
    path.write_text("Type,Name,Request Count,Failure Count,Requests/s,Failures/s\nGET,/api/products,40,1,8,0.2\n,Aggregated,50,2,10,0.4\n")
    assert stats(path) == dict(requests=50, failures=2, achieved_http_rps=10, http_failures_per_second=.4)


def packet(src, dst, sport, dport, proto=6):
    ethernet = b"\x00" * 12 + b"\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 40, 0, 0, 64, proto, 0,
        ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed)
    return ethernet + ip + struct.pack("!HH", sport, dport) + b"\x00" * 16


def test_static_actual_c_allows_known_both_directions_blocks_unknown_and_compiles_bpf(tmp_path):
    compiler = shutil.which("clang")
    if not compiler or platform.system() != "Linux":
        pytest.skip("native/BPF compiler checks require Linux clang")
    lab = Experiments(dev()).lab
    source = tmp_path / "fixed.c"
    source.write_text(c_program([("10.77.20.11", "10.77.20.31", 8080)], lab))
    library = tmp_path / "fixed.so"
    subprocess.run([compiler, "-shared", "-fPIC", "-DNATIVE_TEST", "-O2", str(source), "-o", str(library)], check=True, capture_output=True)
    function = ctypes.CDLL(str(library)).test_packet
    function.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    def verdict(data):
        return function(ctypes.create_string_buffer(data), len(data))
    assert verdict(packet("10.77.20.11", "10.77.20.31", 45000, 8080)) == -1
    assert verdict(packet("10.77.20.31", "10.77.20.11", 8080, 45000)) == -1
    assert verdict(packet("10.77.20.11", "10.77.20.31", 45000, 8081)) == 2
    assert verdict(packet("10.77.20.11", "10.77.30.41", 45000, 6379)) == 2
    assert verdict(packet("192.168.1.1", "192.168.1.2", 45000, 8080)) == -1
    assert verdict(packet("10.77.20.11", "10.77.20.31", 45000, 8080, proto=17)) == -1
    assert verdict(b"short") == -1
    obj = tmp_path / "fixed.o"
    subprocess.run([compiler, "-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-I",
        f"/usr/include/{platform.machine()}-linux-gnu", "-c", str(source), "-o", str(obj)], check=True, capture_output=True)
    assert obj.read_bytes().startswith(b"\x7fELF")


def test_static_artifact_contains_only_benign_graph_and_explicit_essentials(tmp_path):
    config = dev()
    lab = Experiments(config).lab
    pairs, essential = allowlist([event(), event(failed=True)], lab, config.control)
    assert ("10.77.20.11", "10.77.20.31", 8080) in pairs
    assert (config.control.source_ip, config.control.destination_ip, config.control.port) in essential
    artifacts(tmp_path, pairs, essential)
    content = json.loads((tmp_path / "allowlist.json").read_text())
    assert "artifact only" in content["networkpolicy"]
    policies = json.loads((tmp_path / "networkpolicies.json").read_text())["items"]
    assert any(p["spec"]["ingress"] for p in policies)
    assert any(p["spec"]["egress"] for p in policies)


def test_ids_rules_are_scoped_and_alerts_require_current_container_generations():
    lab = Experiments(dev()).lab
    assert "any any -> any any" not in rules(lab)
    assert "ztm-app" in configuration(lab) and "interface: any" not in configuration(lab)
    registry = IdentityRegistry()
    registry.replace([
        ContainerIdentity("web@2025-01-01T00:00:00Z", "web-1", "web", 1, 1, None, ("10.77.30.111",)),
        ContainerIdentity("redis@2025-01-01T00:00:00Z", "redis-1", "redis", 2, 2, None, ("10.77.30.41",))])
    record = dict(event_type="alert", proto="TCP", src_ip="10.77.30.111", dest_ip="10.77.30.41", dest_port=6379,
        timestamp="2026-01-01T00:00:00+0000", flow_id=123, alert=dict(signature_id=7700005, signature="unexpected Redis"))
    assert finding(record, registry).attribution == "resolved"
    assert finding(record | {"src_ip": lab["host2_ip"]}, registry).attribution == "external"
    assert finding(record | {"timestamp": "2024-01-01T00:00:00Z"}, registry).attribution == "external"
    assert finding(dict(event_type="stats"), registry) is None


def test_ids_tail_retains_incomplete_line_and_stats(tmp_path):
    ids = Suricata(Experiments(dev()).lab, tmp_path)
    path = tmp_path / "eve.json"
    path.write_text('{"event_type":"stats","stats":{"capture":{"kernel_drops":2}}}\n{"event_type":"alert"')
    assert ids.poll() == []
    with path.open("a") as handle:
        handle.write('}\n')
    assert ids.poll() == [{"event_type": "alert"}]
    assert ids.stats["capture"]["kernel_drops"] == 2
    assert ids.poll() == []


def test_ids_cleanup_refuses_foreign_container(tmp_path, monkeypatch):
    owner = "a" * 32
    (tmp_path / "container.json").write_text(json.dumps(dict(name="ztm-m7-ids-" + owner[:12], owner=owner)))
    calls = []
    def command(argv, **kwargs):
        calls.append(argv)
        return "id" if argv[:3] == ["docker", "ps", "-aq"] else "someone-else"
    monkeypatch.setattr("app.experiments.suricata.command", command)
    with pytest.raises(RuntimeError, match="ownership"):
        cleanup(tmp_path)
    assert not any(argv[1] in {"stop", "rm"} for argv in calls)


def test_loss_validity_checks_real_bcc_keys_even_after_graceful_shutdown():
    good = dict(ebpf_ready=False, ebpf=dict(perf_lost=0, submit_failed=0, entry_map_failed=0))
    assert telemetry_valid(good, True)
    assert not telemetry_valid(good, False)
    for key in ("perf_lost", "submit_failed", "entry_map_failed"):
        assert not telemetry_valid(good | {"ebpf": {key: 1}}, True)
    assert not telemetry_valid(good | {"conntrack_overruns": 1}, True)


def test_experiment_lock_refuses_concurrent_supervisor(tmp_path):
    if platform.system() != "Linux":
        pytest.skip("flock requires Linux")
    first, second = LabLock("test"), LabLock("test")
    first.path = second.path = tmp_path / "lab.lock"
    with first:
        with pytest.raises(BlockingIOError):
            with second:
                pass
    with second:
        pass


@pytest.mark.parametrize("fail_egress", [False, True])
def test_static_filters_use_m5_journal_and_remove_only_owned_handles(tmp_path, monkeypatch, fail_egress):
    if platform.system() != "Linux":
        pytest.skip("flock journal requires Linux")
    link = dict(ifindex=101, ifname="lab-veth", link_index=11, linkinfo=dict(info_kind="veth"))
    unrelated = dict(kind="flower", pref=1000, protocol="ip", options=dict(handle=1))
    filters = {"ingress": [unrelated], "egress": []}
    commands = []
    def command(argv):
        commands.append(argv)
        if argv[0] == "clang":
            Path(argv[-1]).write_bytes(b"mock ELF; actual compiler tested separately")
            return ""
        if argv[0] == "ip":
            return json.dumps([link])
        if argv[:4] == ["tc", "-j", "qdisc", "show"]:
            return '[{"kind":"clsact"}]'
        if argv[:4] == ["tc", "-j", "filter", "show"]:
            return json.dumps(filters[argv[6]])
        if argv[:3] == ["tc", "filter", "add"]:
            direction = argv[5]
            if fail_egress and direction == "egress":
                raise RuntimeError("injected egress attachment failure")
            output = argv[argv.index("object-file") + 1]
            filters[direction].append(dict(kind="bpf", pref=PREFERENCE, protocol="ip", options=dict(
                handle=argv[argv.index("handle") + 1], bpf_name=Path(output).name + ":[classifier]",
                **{"direct-action": True}, prog=dict(id=10 if direction == "ingress" else 11, tag="abcdef"))))
            return ""
        if argv[:3] == ["tc", "filter", "delete"]:
            filters[argv[5]] = [f for f in filters[argv[5]] if f["options"]["handle"] != argv[argv.index("handle") + 1]]
            return ""
        raise AssertionError(argv)
    identity = ContainerIdentity("web@generation", "web-1", "web", 11, 11, None, ("10.77.20.11",),
        (dict(name="eth1", ifindex=11, host_ifindex=101, host_veth="lab-veth", ips=["10.77.20.11"]),))
    monkeypatch.setattr("app.experiments.static.command", command)
    monkeypatch.setattr("app.policies.tc_ebpf.command", command)
    monkeypatch.setattr(TcEBPFBackend, "_check_prerequisites", lambda self: None)
    monkeypatch.setattr(IdentityRegistry, "refresh", lambda self: self.replace([identity]))
    config = dev()
    backend = StaticBackend(tmp_path / "state", config.control, config.harness.lab_config,
        [("10.77.20.11", "10.77.20.31", 8080)])
    backend.start()
    if fail_egress:
        with pytest.raises(RuntimeError, match="injected egress"):
            backend.refresh()
    else:
        backend.refresh()
        backend.refresh()
        assert len([a for a in commands if a[:3] == ["tc", "filter", "add"]]) == 2
    assert json.loads((backend.path / "state.json").read_text())["rules"]
    # A new instance recovers static entries using the shared M5 ownership format.
    backend._unlock()
    recovered = StaticBackend(tmp_path / "state", config.control, config.harness.lab_config, backend.pairs)
    recovered.start()
    recovered.close()
    assert filters == {"ingress": [unrelated], "egress": []}
    assert not json.loads((backend.path / "state.json").read_text())["rules"]
    assert not any(a[:3] == ["tc", "qdisc", "delete"] for a in commands)


def test_load_session_protocol_preserves_csv_and_sends_shutdown_without_credentials_in_argv(tmp_path, monkeypatch):
    import io
    import threading
    config = dev()
    lab = Experiments(config).lab
    monkeypatch.setenv("SHOP_USERNAME", "shopper")
    monkeypatch.setenv("SHOP_PASSWORD", "private-password")
    payload = base64.b64encode(b"Name,Requests/s\nAggregated,42\n").decode()
    # A blocking fake stream mirrors the real SSH handshake: completion waits
    # until stop is sent through stdin.
    release = threading.Event()
    class Input(io.BytesIO):
        def write(self, value):
            if value == b"stop\n":
                release.set()
            return super().write(value)
        def close(self):
            release.set()
    class Output:
        def __init__(self):
            self.index = 0
        def readline(self, _):
            records = [dict(type="ready", locust_version="2.32.4"),
                dict(type="artifact", name="stats.csv", data=payload),
                dict(type="completed", requests=50, failures=2, achieved_http_rps=42)]
            if self.index:
                release.wait(2)
            if self.index == len(records):
                return b""
            record = records[self.index]
            self.index += 1
            return (json.dumps(record) + "\n").encode()
        def close(self):
            pass
    process = SimpleNamespace(stdin=Input(), stdout=Output(), poll=lambda: None, wait=lambda **kw: 0)
    calls = []
    def popen(argv, **kwargs):
        calls.append(argv)
        return process
    monkeypatch.setattr("app.experiments.load.subprocess.Popen", popen)
    session = LoadSession(config, lab, tmp_path / "load", 100, 7, ["10.77.0.0/16"], None)
    session.start()
    result = session.stop()
    assert result["achieved_http_rps"] == 42 and result["failures"] == 2
    assert "private-password" not in json.dumps(calls)
    assert "SHOP_PASSWORD" not in session.job
    assert (tmp_path / "load/stats.csv").read_text().endswith("Aggregated,42\n")


@pytest.mark.asyncio
async def test_experiment_keeps_collecting_after_unactionable_proposal_but_kernel_fault_stops():
    class Rejecting(EnforcementBackend):
        def validate(self, policy):
            raise ContainmentNotVerifiable("closed port")
    finding_value = SimpleNamespace()  # Use a real Finding below to exercise policy agent auditing.
    from app.models import Finding
    finding_value = Finding(source="web", destination="api", score=1, features={}, explanation="test", dst_port=8080)
    class Detector:
        def observe(self, sample):
            return finding_value
    controller = ExperimentOrchestrator(SimulatorSource([event()]), detector=Detector(),
        enforcer=DryRunEnforcer("auto-approve", Rejecting()))
    await controller.run()
    assert controller.metrics["events_total"] == 1 and controller.metrics["rejected_proposals"] == 1
    assert controller.enforcer.audit[-1]["transition"] == "failed"
    class Fault(Rejecting):
        def validate(self, policy):
            raise RuntimeError("unknown kernel fault")
    with pytest.raises(RuntimeError, match="unknown kernel fault"):
        await ExperimentOrchestrator(SimulatorSource([event()]), detector=Detector(),
            enforcer=DryRunEnforcer("auto-approve", Fault())).run()


@pytest.mark.asyncio
@pytest.mark.parametrize("fail_load", [False, True])
async def test_live_supervisor_cleanup_order_and_final_clock_on_failure(tmp_path, monkeypatch, fail_load):
    calls = []
    class Resources:
        def __init__(self, *a):
            pass
        def attach(self, name, *a):
            calls.append("attach:" + name)
        def close(self):
            calls.append("resources-close")
    class Source:
        def __init__(self, *a, **kw):
            self.running = False
        def health(self):
            return dict(ebpf_ready=self.running, ebpf=dict(perf_lost=0, submit_failed=0, entry_map_failed=0))
        async def events(self):
            self.running = True
            count = 0
            try:
                while True:
                    yield event(event_id=str(count), source="ebpf")
                    count += 1
                    await asyncio.sleep(.001)
            finally:
                self.running = False
                calls.append("collector-close")
    class Backend(EnforcementBackend):
        real = True
        def __init__(self, *a):
            super().__init__()
        def start(self):
            calls.append("backend-start")
        def close(self):
            calls.append("backend-close")
    class Load:
        def __init__(self, *a):
            pass
        def start(self):
            calls.append("load-start")
            if fail_load:
                raise RuntimeError("injected load startup failure")
        def check(self):
            pass
        def stop(self):
            calls.append("load-stop")
            return dict(achieved_http_rps=42, requests=100, failures=0)
    class Detector:
        def observe(self, event):
            return None
    async def fast_pause(seconds, tasks=(), load=None):
        for task in tasks:
            if task.done():
                await task
        if load:
            load.check()
        await asyncio.sleep(.01)
    monkeypatch.setattr("app.experiments.runner.LabResources", Resources)
    monkeypatch.setattr("app.experiments.runner.LiveSource", Source)
    monkeypatch.setattr("app.experiments.runner.TcEBPFBackend", Backend)
    monkeypatch.setattr("app.experiments.runner.LoadSession", Load)
    monkeypatch.setattr("app.experiments.runner.pause", fast_pause)
    monkeypatch.setattr("app.experiments.runner.Harness.run", lambda *a, **kw:
        dict(failed=0, labels=1, latency_valid=True))
    experiment = Experiments(dev())
    monkeypatch.setattr(experiment, "preflight", lambda: [])
    def clocks():
        calls.append("clocks")
        return dict(latency_valid=True)
    monkeypatch.setattr(experiment.harness.runner, "clocks", clocks)
    info = {}
    row = dict(variant="adaptive", requested_http_rps=100, seed=7, scenario="A13")
    if fail_load:
        with pytest.raises(RuntimeError, match="load startup"):
            await experiment.live_trial(tmp_path, tmp_path, row, Detector(), info, ["10.77.0.0/16"], None)
        assert not info["measurement_eligible"]
    else:
        await experiment.live_trial(tmp_path, tmp_path, row, Detector(), info, ["10.77.0.0/16"], None)
        assert info["measurement_eligible"] and info["telemetry_complete"] and info["achieved_http_rps"] == 42
    assert calls.count("clocks") == 2
    assert calls.index("backend-close") < calls.index("load-stop") < calls.index("resources-close")
    assert "collector-close" in calls
