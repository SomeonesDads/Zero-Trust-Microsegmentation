"""Opt-in M5 acceptance against an already deployed isolated Containerlab lab."""
import os
import platform

import pytest

from app.config import ControlProbe
from app.models import Finding
from app.policies.enforcement import DryRunEnforcer
from app.policies.tc_ebpf import TcEBPFBackend
from lab.topology import address, load_config

pytestmark = [pytest.mark.linux_lab, pytest.mark.skipif(
    platform.system() != "Linux" or os.environ.get("ZTM_M5_LINUX_LAB") != "1",
    reason="set ZTM_M5_LINUX_LAB=1 on the deployed isolated Linux lab for real packet blocking")]


def test_real_same_bridge_containment_benign_flow_and_rollback(tmp_path):
    assert os.geteuid() == 0, "run with sudo and the project venv Python"
    config = load_config()
    source_ip, target_ip, control_ip = [address(config, "data", n) for n in (31, 203, 204)]
    backend = TcEBPFBackend(tmp_path / "enforcement", ControlProbe(
        source_container="clab-ztm-api-1", source_ip=source_ip, destination_ip=control_ip, port=8080))
    backend.start()
    agent = DryRunEnforcer("manual-approve", backend)
    try:
        backend.registry.refresh()
        source, target = backend.registry.by_ip[source_ip], backend.registry.by_ip[target_ip]
        finding = Finding(source=source.service, destination=target.service, src_container=source.name,
            dst_container=target.name, src_container_id=source.container_id, dst_container_id=target.container_id,
            src_ip=source_ip, dst_ip=target_ip, dst_port=8080, score=1, features={},
            explanation="controlled M5 connection test; no exploit traffic")
        proposed = agent.propose(finding)
        resolved = backend.validate(proposed)
        before = {direction: backend._filters(resolved["device"], direction) for direction in ("ingress", "egress")}
        assert backend._probe(source.pid, source_ip, target_ip, 8080)
        assert backend._control_reachable()
        applied = agent.approve(proposed.policy_id)
        assert applied.state == "verified"
        assert not backend._probe(source.pid, source_ip, target_ip, 8080)
        assert backend._control_reachable()
        assert backend.evidence[applied.policy_id]["target_healthy"]
        # The same-bridge path crosses the source host veth and must be blocked.
        assert backend.rules[applied.policy_id]["device"] == resolved["device"]
        assert agent.rollback(applied.policy_id).state == "rolled_back"
        assert backend._probe(source.pid, source_ip, target_ip, 8080)
        assert backend._control_reachable()
        after = {direction: backend._filters(resolved["device"], direction) for direction in ("ingress", "egress")}
        assert after == before, "rollback changed an unrelated filter"
    finally:
        agent.close()
