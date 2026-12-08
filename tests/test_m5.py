from __future__ import annotations

import ctypes
import asyncio
import ipaddress
import json
from pathlib import Path
import shutil
import struct
import subprocess
import platform
import threading

from httpx import ASGITransport, AsyncClient
import pytest

from app.config import ControlProbe, RuntimeConfig
from app.main import build_app
from app.models import Finding
from app.orchestration.asyncio_orchestrator import Orchestrator
from app.policies.enforcement import DryRunEnforcer
from app.policies.enforcement import EnforcementBackend
from app.policies.tc_ebpf import PREFERENCE, PROGRAM, TcEBPFBackend, compile_filter
from app.storage import RunStore
from app.telemetry.identity import ContainerIdentity
from app.telemetry.simulator import SimulatorSource

SOURCE, TARGET, CONTROL = "10.77.30.31", "10.77.30.203", "10.77.30.204"


def finding(**changes):
    values = dict(source="api", destination="decoy", src_container="clab-ztm-api-1",
        dst_container="clab-ztm-decoy-3", src_container_id="api@old", dst_container_id="decoy@old",
        src_ip=SOURCE, dst_ip=TARGET, dst_port=8080, score=1, features={}, explanation="lab test")
    return Finding(**(values | changes))


def control():
    return ControlProbe(source_container="clab-ztm-api-1", source_ip=SOURCE, destination_ip=CONTROL, port=8080)


class Kernel:
    """In-memory command boundary; packet matcher is tested separately in C."""
    def __init__(self):
        self.commands, self.filters, self.programs = [], {"ingress": [], "egress": []}, {}
        self.qdiscs, self.fail_direction = [], None
        self.link = {"ifindex": 101, "ifname": "ztmv-api", "link_index": 11,
                     "address": "02:00:00:00:00:01", "linkinfo": {"info_kind": "veth"}}
        self.identities = [
            ContainerIdentity("api@old", "clab-ztm-api-1", "api", 11, 11, 111, (SOURCE,),
                ({"name": "eth2", "ifindex": 11, "host_ifindex": 101, "host_veth": "ztmv-api", "ips": [SOURCE]},)),
            ContainerIdentity("decoy@old", "clab-ztm-decoy-3", "decoy", 33, 33, 133, (TARGET,)),
            ContainerIdentity("control@old", "clab-ztm-decoy-4", "decoy", 44, 44, 144, (CONTROL,))]

    def compile(self, output, source, destination, port, clang):
        self.programs[str(output)] = (source, destination, port)
        output.write_bytes(b"test")

    def command(self, argv):
        self.commands.append(argv)
        if argv[:4] == ["ip", "-j", "-d", "link"]:
            return json.dumps([self.link])
        if argv[:4] == ["tc", "-j", "filter", "show"]:
            return json.dumps(self.filters[argv[6]])
        if argv[:4] == ["tc", "-j", "qdisc", "show"]:
            return json.dumps(self.qdiscs)
        if argv[:3] == ["tc", "qdisc", "add"]:
            self.qdiscs.append({"kind": "clsact"})
            return ""
        if argv[:3] == ["tc", "filter", "add"]:
            direction = argv[5]
            if direction == self.fail_direction:
                raise RuntimeError("injected attachment failure")
            output = argv[argv.index("object-file") + 1]
            self.filters[direction].append({"kind": "bpf", "pref": PREFERENCE, "protocol": "ip",
                "options": {"handle": argv[argv.index("handle") + 1],
                    "bpf_name": Path(output).name + ":[classifier]", "direct-action": True,
                    "prog": {"id": 123 if direction == "ingress" else 124, "tag": "abcdef1234567890"},
                    "flow": self.programs[output]}})
            return ""
        if argv[:3] == ["tc", "filter", "delete"]:
            handle = argv[argv.index("handle") + 1]
            self.filters[argv[5]] = [f for f in self.filters[argv[5]] if f["options"]["handle"] != handle]
            return ""
        if argv[0] == "nsenter":
            source, destination, port = argv[-3:]
            flow = (source, destination, int(port))
            allowed = {(SOURCE, TARGET, 8080), (SOURCE, CONTROL, 8080), (TARGET, TARGET, 8080)}
            blocked = any(tuple(item.get("options", {}).get("flow", ())) == flow
                          for items in self.filters.values() for item in items)
            return str(int(flow in allowed and not blocked))
        raise AssertionError(f"unexpected command: {argv}")

    def mutations(self):
        return [a for a in self.commands if a[:3] in
                (["tc", "qdisc", "add"], ["tc", "filter", "add"], ["tc", "filter", "delete"])]


@pytest.fixture
def lab(tmp_path, monkeypatch):
    if platform.system() != "Linux":
        pytest.skip("Linux flock/fsync journal checks")
    kernel = Kernel()
    monkeypatch.setattr("app.policies.tc_ebpf.command", kernel.command)
    monkeypatch.setattr("app.policies.tc_ebpf.compile_filter", kernel.compile)
    monkeypatch.setattr(TcEBPFBackend, "_check_prerequisites", lambda self: None)
    monkeypatch.setattr("app.telemetry.identity.IdentityRegistry.refresh", lambda self: self.replace(kernel.identities))
    backend = TcEBPFBackend(tmp_path / "state", control())
    backend.start()
    yield kernel, backend
    # Only release the test lock; each failure test inspects its own journal.
    backend._unlock()


def test_default_and_explicit_real_enforcement_configuration():
    assert RuntimeConfig().enforcement_mode == "dry-run"
    assert not RuntimeConfig().enable_real_enforcement
    real = dict(source="live", model_path="baseline.json", output_dir="run", enforcement_mode="manual-approve",
        enforcement_backend="tc-ebpf", enable_real_enforcement=True, enforcement_state_dir="state",
        enforcement_control=control())
    assert RuntimeConfig(**real).enable_real_enforcement
    for changes in ({"source": "simulator"}, {"source": "replay", "replay_path": "events"},
                    {"enable_real_enforcement": False}, {"enforcement_mode": "dry-run"},
                    {"enforcement_control": None}, {"enforcement_state_dir": None}):
        with pytest.raises(ValueError):
            RuntimeConfig(**(real | changes))


def test_runtime_wires_real_backend_only_after_explicit_config(tmp_path, monkeypatch):
    class Model:
        window_seconds, false_positive_target = 10, 0.01
        metadata = {"sources": ["ebpf", "conntrack"]}
    monkeypatch.setattr("app.main.IsolationForestDetector.load", lambda path: Model())
    config = tmp_path / "config.json"
    config.write_text(json.dumps(dict(source="live", model_path="baseline.json", output_dir=str(tmp_path / "run"),
        enforcement_mode="auto-approve", enforcement_backend="tc-ebpf", enable_real_enforcement=True,
        enforcement_state_dir=str(tmp_path / "state"), enforcement_control=control().model_dump())))
    monkeypatch.delenv("ZTM_ENFORCEMENT_TOKEN", raising=False)
    with pytest.raises(ValueError, match="ZTM_ENFORCEMENT_TOKEN"):
        build_app(config)
    assert not (tmp_path / "run").exists()
    monkeypatch.setenv("ZTM_ENFORCEMENT_TOKEN", "test-token")
    application = build_app(config)
    agent = application.state.orchestrator.enforcer
    assert agent.mode == "auto-approve" and isinstance(agent.backend, TcEBPFBackend)
    assert not (tmp_path / "state").exists(), "building an app must not mutate kernel or backend state"
    application.state.orchestrator.store.close()


def test_apply_verify_and_rollback_preserve_unrelated_filters(lab, tmp_path):
    kernel, backend = lab
    unrelated = {"kind": "flower", "pref": 1200, "protocol": "ip", "options": {"handle": "0x1"}}
    kernel.filters["ingress"].append(unrelated)
    store = RunStore(tmp_path / "run")
    agent = DryRunEnforcer("manual-approve", backend, store)
    proposed = agent.propose(finding())
    assert proposed.state == "proposed" and not kernel.mutations()
    verified = agent.approve(proposed.policy_id)
    assert verified.state == "verified" and backend.verify(verified)
    count = len(kernel.mutations())
    assert agent.propose(finding()) == verified
    assert agent.approve(verified.policy_id) == verified
    assert len(kernel.mutations()) == count
    rolled = agent.rollback(verified.policy_id)
    assert rolled.state == "rolled_back"
    assert backend.evidence[rolled.policy_id]["flow_restored"]
    assert kernel.filters == {"ingress": [unrelated], "egress": []}
    assert kernel.qdiscs == [{"kind": "clsact"}]
    assert not json.loads((backend.path / "state.json").read_text())["rules"]
    assert [a["transition"] for a in agent.audit] == [
        "proposed", "validated", "approved", "applied", "verified", "rolled_back"]
    audit = [json.loads(line) for line in (store.path / "audit.jsonl").read_text().splitlines()]
    assert audit[-2]["verification"]["blocked_probe"]
    assert audit[-2]["verification"]["target_healthy"]
    assert audit[-1]["verification"]["flow_restored"]
    assert agent.rollback(rolled.policy_id) == rolled
    store.close()


def test_second_attachment_failure_removes_first_and_records_failure(lab):
    kernel, backend = lab
    kernel.fail_direction = "egress"
    agent = DryRunEnforcer("auto-approve", backend)
    with pytest.raises(RuntimeError, match="injected"):
        agent.propose(finding())
    assert kernel.filters == {"ingress": [], "egress": []}
    assert not backend.rules and not backend.active
    assert agent.audit[-1]["transition"] == "failed"
    assert "partial_apply_rolled_back" in (backend.path / "recovery-audit.jsonl").read_text()


def test_failed_verification_rolls_back_and_audits(lab, monkeypatch):
    kernel, backend = lab
    monkeypatch.setattr(backend, "verify", lambda policy: False)
    agent = DryRunEnforcer("auto-approve", backend)
    with pytest.raises(RuntimeError, match="verification"):
        agent.propose(finding())
    assert not backend.rules and all(not items for items in kernel.filters.values())
    assert [a["transition"] for a in agent.audit][-2:] == ["rolled_back", "failed"]


@pytest.mark.parametrize("changes", [
    {"src_container_id": "api@restarted"}, {"dst_container_id": None},
    {"src_ip": "192.0.2.1"}, {"dst_ip": "8.8.8.8"}, {"src_ip": "10.77.30.99"},
    {"protocol": "udp"}, {"dst_port": None}, {"dst_ip": CONTROL, "dst_container_id": "control@old",
     "dst_container": "clab-ztm-decoy-4"},
])
def test_unsafe_or_unresolved_policies_fail_before_mutation(lab, changes):
    kernel, backend = lab
    with pytest.raises(ValueError):
        DryRunEnforcer("auto-approve", backend).propose(finding(**changes))
    assert not kernel.mutations()


def test_veth_peer_mismatch_fails_before_mutation(lab):
    kernel, backend = lab
    kernel.link["link_index"] = 999
    with pytest.raises(ValueError, match="host-side veth"):
        DryRunEnforcer("auto-approve", backend).propose(finding())
    assert not kernel.mutations()


def test_filter_collision_does_not_replace_existing_rule(lab):
    kernel, backend = lab
    agent = DryRunEnforcer("manual-approve", backend)
    policy = agent.propose(finding())
    kernel.filters["egress"].append({"kind": "bpf", "pref": PREFERENCE, "protocol": "ip",
                                    "options": {"handle": hex(int(policy.policy_id[:8], 16))}})
    with pytest.raises(RuntimeError, match="conflicts"):
        agent.approve(policy.policy_id)
    assert not kernel.mutations()


def test_crash_journal_recovers_only_owned_filters(lab):
    kernel, backend = lab
    policy = DryRunEnforcer("auto-approve", backend).propose(finding())
    assert policy.state == "verified"
    backend._unlock()  # Simulate process exit without graceful cleanup.
    recovered = TcEBPFBackend(backend.path, control())
    try:
        recovered.start()
        assert not recovered.rules and all(not items for items in kernel.filters.values())
        assert "recovered_rollback" in (backend.path / "recovery-audit.jsonl").read_text()
    finally:
        recovered.close()


def test_changed_program_ownership_is_never_deleted(lab):
    kernel, backend = lab
    policy = DryRunEnforcer("auto-approve", backend).propose(finding())
    kernel.filters["ingress"][0]["options"]["prog"]["id"] = 999
    count = len(kernel.mutations())
    with pytest.raises(RuntimeError, match="ownership changed"):
        backend.rollback(policy)
    assert len(kernel.mutations()) == count
    assert policy.policy_id in json.loads((backend.path / "state.json").read_text())["rules"]


def test_veth_recreated_during_attachment_cannot_orphan_owned_filters(lab):
    kernel, backend = lab
    policy = DryRunEnforcer("auto-approve", backend).propose(finding())
    kernel.link["ifindex"] = 202
    kernel.link["address"] = "02:00:00:00:00:02"
    assert backend.rollback(policy).state == "rolled_back"
    assert all(not items for items in kernel.filters.values())
    assert not backend.rules


def test_shutdown_rolls_back_active_policy(lab):
    kernel, backend = lab
    agent = DryRunEnforcer("auto-approve", backend)
    policy = agent.propose(finding())
    agent.close()
    assert agent.policies[policy.policy_id].state == "rolled_back"
    assert not backend._lock_file and all(not items for items in kernel.filters.values())


@pytest.mark.asyncio
async def test_policy_api_requires_token_and_persists_manual_transitions(tmp_path):
    application = build_app()
    state = application.state.orchestrator
    store = RunStore(tmp_path / "run")
    state.enforcer = DryRunEnforcer("manual-approve", store=store)
    state.status = "running"
    application.state.control_token = "test-token"
    policy = state.enforcer.propose(finding())
    async with AsyncClient(transport=ASGITransport(app=application), base_url="http://lab") as client:
        path = f"/policies/{policy.policy_id}"
        assert (await client.post(path + "/approve")).status_code == 401
        headers = {"Authorization": "Bearer test-token"}
        assert (await client.post(path + "/approve", headers=headers)).json()["state"] == "verified"
        assert (await client.post(path + "/rollback", headers=headers)).json()["state"] == "rolled_back"
        state.status = "completed"
        assert (await client.post(path + "/approve", headers=headers)).status_code == 409
    assert json.loads((store.path / "audit.jsonl").read_text().splitlines()[-1])["transition"] == "rolled_back"
    store.close()


def packet(source=SOURCE, destination=TARGET, sport=40000, dport=8080, protocol=6, options=0, fragment=0):
    ethernet = b"\0" * 12 + b"\x08\x00"
    ip = struct.pack("!BBHHHBBH4s4s", 0x45 + options, 0, 40 + options * 4, 1, fragment, 64, protocol, 0,
                     ipaddress.ip_address(source).packed, ipaddress.ip_address(destination).packed)
    return ethernet + ip + b"\0" * (options * 4) + struct.pack("!HH", sport, dport) + b"\0" * 16


def test_actual_c_classifier_scopes_ports_addresses_and_reverse_traffic(tmp_path):
    clang = shutil.which("clang")
    if not clang or not Path("/usr/include/linux/bpf.h").exists():
        pytest.skip("clang required to execute the native packet matcher")
    library = tmp_path / "matcher.so"
    subprocess.run([clang, "-shared", "-fPIC", "-O2", "-DNATIVE_TEST", f"-DSOURCE_IP={int(ipaddress.ip_address(SOURCE))}U",
        f"-DDESTINATION_IP={int(ipaddress.ip_address(TARGET))}U", "-DDESTINATION_PORT=8080", str(PROGRAM),
        "-o", str(library)], check=True, capture_output=True)
    matcher = ctypes.CDLL(str(library)).test_packet
    matcher.argtypes, matcher.restype = [ctypes.c_void_p, ctypes.c_uint], ctypes.c_int
    for data in (packet(), packet(source=TARGET, destination=SOURCE, sport=8080, dport=40000), packet(options=2)):
        assert matcher(data, len(data)) == 2  # TC_ACT_SHOT
    for data in (packet(dport=8081), packet(source=CONTROL), packet(destination=CONTROL), packet(protocol=17),
                 packet(source=TARGET, destination=SOURCE, sport=8081), packet(fragment=1), b"", packet()[:30]):
        assert matcher(data, len(data)) == -1  # Continue through other filters.


def test_actual_bpf_object_compiles(tmp_path):
    if not shutil.which("clang") or not Path("/usr/include/linux/bpf.h").exists():
        pytest.skip("Linux headers and a clang BPF target required")
    output = tmp_path / "filter.o"
    compile_filter(output, SOURCE, TARGET, 8080)
    assert output.read_bytes()[:4] == b"\x7fELF"


def test_controller_state_directory_excludes_concurrent_writers(lab):
    _, backend = lab
    other = TcEBPFBackend(backend.path, control())
    with pytest.raises(BlockingIOError):
        other.start()
    assert not other._lock_file
    assert backend._lock_file


def test_missing_baseline_reachability_does_not_change_network(lab, monkeypatch):
    kernel, backend = lab
    monkeypatch.setattr(backend, "_probe", lambda *args: False)
    with pytest.raises(RuntimeError, match="not reachable"):
        DryRunEnforcer("auto-approve", backend).propose(finding())
    assert not kernel.mutations()


@pytest.mark.asyncio
async def test_cancelled_enforcement_finishes_worker_before_rollback(tmp_path):
    started, release = threading.Event(), threading.Event()

    class Backend(EnforcementBackend):
        real = True
        def apply(self, policy):
            started.set()
            assert release.wait(3)
            return super().apply(policy)

    backend = Backend()
    store = RunStore(tmp_path / "run")
    agent = DryRunEnforcer("auto-approve", backend, store)
    state = Orchestrator(SimulatorSource([]), enforcer=agent, store=store)
    state.status = "running"
    task = asyncio.create_task(state.policy_action("propose", finding()))
    try:
        for _ in range(100):
            if started.is_set():
                break
            await asyncio.sleep(0.005)
        assert started.is_set()
        task.cancel()
        await asyncio.sleep(0.01)
        assert not task.done(), "cancelled action abandoned a mutating worker"
    finally:
        release.set()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(task, 5)
        await state.policy_action("rollback", next(iter(agent.policies)))
        store.close()
    assert not backend.active
    assert agent.audit[-1]["transition"] == "rolled_back"
