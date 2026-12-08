from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
from types import SimpleNamespace
import threading

import pytest

from app.experiments.catalog import catalog, operations
from app.experiments.ground_truth import classify, read_labels
from app.experiments.harness import Harness, HarnessConfig, Runner, main
from app.experiments.resources import LabResources, OWNER
from app.experiments import worker
from app.models import NetworkEvent
from app.storage import read_events
from app.telemetry.identity import ContainerIdentity
from lab.network import OWNER as BRIDGE_OWNER, rules
from lab.topology import build_topology, load_config
from services.fixture_api.server import Handler, inject


def config(**changes):
    return HarnessConfig(**changes)


def job(**changes):
    values = dict(kind="connect", origin="web-1", source_ip="10.77.20.11", host2_ip="10.77.0.2",
        enable_real_attacks=True, targets=[["10.77.20.31", 8080]], count=1, interval=0, port_range=None,
        connect_timeout=0.1, max_workers=2, scenario_timeout=30, seed=7, interface=None,
        lab_networks=["10.77.0.0/30", "10.77.10.0/24", "10.77.20.0/24", "10.77.30.0/24"],
        allow_ranges=["10.77.0.0/16"], external_targets=["10.77.10.11", "10.77.10.12", "10.77.10.210"],
        sql_fixture=["10.77.20.210", 8080], ssh_fixture=["10.77.10.210", 2222], options={})
    return values | changes


def test_catalog_exactly_covers_specs_and_full_api_scan():
    harness = Harness(config())
    expected = {f"A{n:02}" for n in range(1, 21)} | {f"N{n:02}" for n in range(1, 4)}
    assert set(harness.catalog) == expected
    full = list(operations(harness.catalog["A05"].steps[0]))
    assert len(full) == 65535 and full[0][1] == 1 and full[-1][1] == 65535
    assert harness.catalog["A19"].steps[0].interval * 5 >= 60
    assert all(s.negative for s in harness.select(["N01", "N02", "N03"]))


def test_default_plan_executes_no_commands_or_network(monkeypatch, capsys):
    def unexpected(*args, **kwargs):
        raise AssertionError("planning executed a command")
    monkeypatch.setattr("subprocess.run", unexpected)
    assert main(["--scenario", "A13"]) == 0
    assert json.loads(capsys.readouterr().out)["mode"] == "plan"


def test_synthetic_catalog_reproducible_with_separate_labels(tmp_path):
    harness = Harness(config(simulation_samples_per_step=4))
    first, second = tmp_path / "one", tmp_path / "two"
    report = harness.run(None, first)
    assert report["completed"] == report["requested"] == 23 and not report["failed"]
    assert report["data_kind"] == "synthetic" and report["latency_valid"] is False
    harness.run(None, second)
    assert (first / "events.jsonl").read_bytes() == (second / "events.jsonl").read_bytes()
    assert (first / "labels.jsonl").read_bytes() == (second / "labels.jsonl").read_bytes()
    labels, events = list(read_labels(first / "labels.jsonl")), list(read_events(first))
    assert len({event.stable_id() for event in events}) == len(events)
    assert all(classify(event, labels)["malicious_connection"] is not None for event in events)
    assert all(not label["malicious_connection"] for label in labels if label["negative_control"])
    assert all(not label["malicious_connection"] for label in labels if label["scenario_id"] == "A10")
    lateral = [label for label in labels if label["kind"] == "fixture_pivot"]
    assert {l["destination_port"] for l in lateral} == {5432, 6379}
    assert all(label["malicious_connection"] for label in lateral)
    sample = json.loads((first / "A05.json").read_text())["sampling"][0]
    assert sample == {"phase_id": "A05.1", "planned_operations": 65535, "synthetic_samples": 4}
    with pytest.raises(FileExistsError):
        harness.run(["A13"], first)


@pytest.mark.parametrize("changes", [
    {"enable_real_attacks": False}, {"targets": [["8.8.8.8", 80]]}, {"source_ip": "127.0.0.1"},
    {"allow_ranges": ["0.0.0.0/0"]}, {"targets": [["10.77.20.31", 0]]},
    {"count": 1001}, {"port_range": [1, 65536]}, {"max_workers": 100},
    {"kind": "shell"}, {"kind": "sqli"}, {"kind": "ssh"},
    {"origin": "host2", "source_ip": "10.77.0.2", "interface": "lab0"},
    {"interface": "eth0;bad"},
])
def test_worker_rejects_unsafe_jobs_before_execution(changes):
    with pytest.raises(ValueError):
        worker.validate(job(**changes))


def test_live_mode_requires_explicit_enablement_and_private_ranges(tmp_path, monkeypatch):
    harness = Harness(config())
    with pytest.raises(ValueError, match="enable-real-attacks"):
        harness.run(["A13"], tmp_path / "none", mode="live")
    assert not (tmp_path / "none").exists()
    monkeypatch.setattr("os.geteuid", lambda: 0)
    for ranges in (["0.0.0.0/0"], ["10.77.10.0/24"]):
        with pytest.raises(ValueError):
            harness.guard_live(True, ranges)


def test_optional_fixture_topology_preserves_base_lab():
    base = load_config()
    extra = load_config(Path("configs/lab-m6.json"))
    original = build_topology(base)["topology"]["nodes"]
    extended = build_topology(extra)["topology"]["nodes"]
    assert len([v for v in original.values() if v["kind"] == "linux"]) == 15
    assert len([v for v in extended.values() if v["kind"] == "linux"]) == 17
    assert "fixture-api" not in original and "fixture-ssh" not in original
    assert extended["fixture-api"]["env"]["ZTM_ENABLE_ATTACK_FIXTURES"] == "1"
    assert all("ports" not in value for value in extended.values())
    assert "tcp dport 2222 accept" not in rules(base, "lab0")
    firewall = rules(extra, "lab0")
    assert "10.77.10.210 tcp dport 2222 accept" in firewall
    assert "10.77.30.0/24" in firewall and "flush ruleset" not in firewall


def test_worker_connect_reports_real_local_port(monkeypatch):
    class Socket:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def getsockname(self): return ("10.77.20.11", 45678)
        def connect_ex(self, target):
            assert target == ("10.77.20.31", 8080)
            return 111
    monkeypatch.setattr(worker, "open_socket", lambda job: Socket())
    report = worker.attempt(job(), ("10.77.20.31", 8080), 0)
    assert report["source_port"] == 45678 and report["outcome"] == "connection_failed"
    assert report["start"]["mono"] <= report["end"]["mono"]


def test_ssh_guesses_use_private_fd_and_do_not_fabricate_source_port(monkeypatch):
    captured = {}
    def run(argv, **kwargs):
        captured["argv"] = argv
        captured["password"] = os.read(kwargs["pass_fds"][0], 100).decode()
        return SimpleNamespace(returncode=5)
    monkeypatch.setattr(worker.subprocess, "run", run)
    report = worker.attempt(job(kind="ssh"), ("10.77.10.210", 2222), 2)
    assert "ztm-invalid-7-2" in captured["password"]
    assert all("ztm-invalid" not in arg for arg in captured["argv"])
    assert report["outcome"] == "authentication_rejected" and report["source_port"] is None


def test_syn_recipe_uses_literal_frontend_target_and_packet_scope(monkeypatch):
    captured, output = [], []
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    def run(argv, **kwargs):
        captured.extend(argv)
        return SimpleNamespace(returncode=0, stdout="<nmaprun/>")
    monkeypatch.setattr(worker.subprocess, "run", run)
    worker.run(job(kind="syn", origin="host2", source_ip="10.77.0.2", interface="lab0",
                   targets=[["10.77.10.11", 8080]], port_range=(1, 10)), output.append)
    assert "-sS" in captured and "-n" in captured and captured[-1] == "10.77.10.11"
    assert output[-1]["scope"] == "packet_probe_set" and output[-1]["port_range"] == [1, 10]


def test_sqli_fixture_leaks_only_controlled_capability_and_gates_pivot(monkeypatch):
    assert inject("0", "private-capability") == []
    assert inject("0 OR 1=1", "private-capability") == ["private-capability"]
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.fixture_token, server.capability = "fixture-token", "private-capability"
    monkeypatch.setattr("services.fixture_api.server.pivot", lambda backend: {"backend": backend, "outcome": "connected"})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = HTTPConnection("127.0.0.1", server.server_port)
        connection.request("GET", "/search?id=0%20OR%201=1")
        assert connection.getresponse().status == 403
        connection.close()
        connection = HTTPConnection("127.0.0.1", server.server_port)
        connection.request("GET", "/search?id=0%20OR%201=1", headers={"Authorization": "Bearer fixture-token"})
        response = connection.getresponse()
        assert json.loads(response.read())["capabilities"] == ["private-capability"]
        connection.close()
        connection = HTTPConnection("127.0.0.1", server.server_port)
        connection.request("POST", "/pivot", body='{"backend":"redis"}', headers={"Authorization": "Bearer fixture-token"})
        assert connection.getresponse().status == 403
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)


class FakeResources:
    closed = 0
    def __init__(self, lab, output):
        self.registry = SimpleNamespace(by_ip={})
    def identity(self, name):
        addresses = {"web-1": ("10.77.20.11", "10.77.30.111"), "fixture-api": ("10.77.20.210", "10.77.30.210"),
                     "api-1": ("10.77.20.31", "10.77.30.31")}
        return ContainerIdentity(name + "@generation", "clab-ztm-" + name, name.split("-")[0], 100, 100, 100,
                                 addresses.get(name, ("10.77.20.21",)))
    def attach(self, *args, **kwargs): pass
    def close(self): type(self).closed += 1


class FakeRunner:
    def __init__(self, valid=True, fail=False): self.valid, self.fail, self.executions, self.clock_calls = valid, fail, 0, 0
    def clocks(self):
        self.clock_calls += 1
        return {"latency_valid": self.valid}
    def execute(self, job, pid, receive):
        self.executions += 1
        receive({"type": "ready", "host_id": "mini-pc", "boot_id": "boot"})
        if job["kind"] == "sqli": receive({"type": "private", "capability": "must-not-persist"})
        start = datetime.now(timezone.utc).isoformat()
        receive({"type": "attempt", "kind": job["kind"], "start": {"wall": start, "mono": 1},
            "end": {"wall": start, "mono": 1.1}, "source_ip": job["source_ip"], "source_port": 41000,
            "destination_ip": job["targets"][0][0], "destination_port": job["targets"][0][1], "outcome": "connected"})
        if self.fail: raise RuntimeError("private-token=should-not-be-logged")


def test_bad_clock_aborts_before_actions_and_records_both_checks(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr("app.experiments.harness.LabResources", FakeResources)
    runner = FakeRunner(valid=False)
    result = Harness(config(identity_settle_seconds=0), runner=runner).run(["A13"], tmp_path / "run",
        mode="live", enabled=True, allow_ranges=["10.77.0.0/16"])
    assert result["failed"] and runner.executions == 0 and runner.clock_calls == 2
    assert (tmp_path / "run" / "A13-clock-end.json").exists()


def test_failed_worker_preserves_partial_truth_and_cleanup(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr("app.experiments.harness.LabResources", FakeResources)
    runner = FakeRunner(fail=True)
    result = Harness(config(identity_settle_seconds=0), runner=runner).run(["A13"], tmp_path / "run",
        mode="live", enabled=True, allow_ranges=["10.77.0.0/16"])
    assert result["failed"] and result["labels"] == 1 and runner.clock_calls == 2
    assert FakeResources.closed > 0
    assert "should-not-be-logged" not in "".join(p.read_text() for p in (tmp_path / "run").iterdir())


def test_fixture_capability_never_persisted(tmp_path, monkeypatch):
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr("app.experiments.harness.LabResources", FakeResources)
    monkeypatch.setenv("LAB_ATTACK_TOKEN", "must-also-not-persist")
    result = Harness(config(observation_seconds=0), runner=FakeRunner()).run(["A10"], tmp_path / "run", mode="live",
        enabled=True, allow_ranges=["10.77.0.0/16"])
    assert not result["failed"]
    contents = "".join(p.read_text() for p in (tmp_path / "run").iterdir())
    assert "must-not-persist" not in contents and "must-also-not-persist" not in contents


def test_clock_checks_both_hosts_and_rejects_combined_offset(monkeypatch):
    tracking = "System time : 0.003 seconds slow of NTP time\nStratum : 2\nLeap status : Normal"
    monkeypatch.setattr("app.experiments.harness.clock_report", lambda: {"tracking": tracking})
    monkeypatch.setattr("app.experiments.harness.subprocess.run", lambda *a, **kw:
        SimpleNamespace(returncode=0, stdout=json.dumps({"tracking": tracking, "host_id": "host2", "captured": {"mono": 1}})))
    runner = Runner(config(), load_config(Path("configs/lab-m6.json")))
    report = runner.clocks()
    assert report["pair_offset_bound_ms"] == 6 and not report["latency_valid"]
    assert set(report["hosts"]) == {"host1", "host2"}


def test_truth_unknown_is_not_benign_and_ambiguous_is_preserved():
    event = NetworkEvent(timestamp_mono=1, timestamp_wall=datetime.now(timezone.utc), src_container="a", src_service="a",
        dst_container="b", dst_service="b", dst_port=8080, src_ip="10.77.20.11", dst_ip="10.77.20.31", src_port=40000,
        source="ebpf")
    label = {"data_kind": "real-lab", "kind": "connect", "phase_id": "A13.1", "malicious_connection": True,
        "source_ip": event.src_ip, "source_port": event.src_port, "destination_ip": event.dst_ip,
        "destination_port": event.dst_port, "start": {"wall": event.timestamp_wall.isoformat()},
        "end": {"wall": (event.timestamp_wall + timedelta(seconds=1)).isoformat()}}
    assert classify(event, [])["malicious_connection"] is None
    assert classify(event, [label])["malicious_connection"] is True
    assert classify(event, [label, label | {"malicious_connection": False}])["ambiguous"]
    assert classify(event.model_copy(update={"source": "simulator"}), [label])["malicious_connection"] is None


def test_resource_cleanup_refuses_foreign_links(tmp_path, monkeypatch):
    resources = LabResources(load_config(Path("configs/lab-m6.json")), tmp_path)
    resources.state["links"] = [{"host": "m6h123456789", "owner": resources.state["owner"]}]
    resources.save()
    commands = []
    def command(argv, **kwargs):
        commands.append(argv)
        return json.dumps([{"ifname": "m6h123456789", "ifalias": "foreign"}])
    monkeypatch.setattr("app.experiments.resources.command", command)
    with pytest.raises(RuntimeError, match="cleanup failed"):
        resources.close()
    assert not any("delete" in argv for argv in commands)
    assert json.loads(resources.path.read_text())["links"]
@pytest.mark.parametrize("backend,protocol_error,expected", [
    ("redis", False, "redis_pong"), ("redis", True, "protocol_error"),
    ("postgres", False, "postgres_handshake")])
def test_fixture_pivot_protocol_and_partial_tcp_evidence(monkeypatch, backend, protocol_error, expected):
    from services.fixture_api import server
    sent = []
    class Client:
        def __enter__(self):
            return self
        def __exit__(self, *args):
            pass
        def settimeout(self, seconds):
            pass
        def bind(self, value):
            assert value == ("10.77.30.210", 0)
        def getsockname(self):
            return ("10.77.30.210", 43210)
        def connect_ex(self, target):
            return 0
        def sendall(self, data):
            sent.append(data)
        def recv(self, size):
            if protocol_error:
                raise TimeoutError("controlled protocol timeout")
            return b"N" if backend == "postgres" else b"+OK\r\n" if len(sent) == 1 else b"+PONG\r\n"
    monkeypatch.setattr(server.socket, "socket", lambda *args: Client())
    for name, value in dict(FIXTURE_DATA_IP="10.77.30.210", REDIS_HOST="10.77.30.41",
        POSTGRES_HOST="10.77.30.51", LAB_REDIS_PASSWORD="private-fixture-password").items():
        monkeypatch.setenv(name, value)
    result = server.pivot(backend)
    assert result["application_outcome"] == expected
    assert result["outcome"] == "connected" and result["source_port"] == 43210
    assert "private-fixture-password" not in json.dumps(result)


def test_auth_repair_promotes_only_the_actual_repaired_veth(tmp_path, monkeypatch):
    resources = LabResources(load_config(Path("configs/lab-m6.json")), tmp_path)
    base = dict(permanent=True, container="clab-ztm-auth-1", ip="10.77.20.21")
    resources.state["links"] = [base | {"host": "m6h111111111"}, base | {"host": "m6h222222222"}]
    resources.state["repairs"] = [{"container": "clab-ztm-auth-1"}]
    monkeypatch.setattr(resources, "attach", lambda *a, **kw: SimpleNamespace(interfaces=[
        dict(host_veth="m6h222222222", ips=["10.77.20.21"])]))
    resources.repair_auth()
    assert resources.state["links"] == [base | {"host": "m6h111111111"}]
    assert not resources.state["repairs"]
