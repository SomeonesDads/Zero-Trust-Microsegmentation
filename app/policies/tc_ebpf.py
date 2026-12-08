"""Owned clsact/tc-bpf filters on Containerlab host veths (IPv4/TCP).

No qdisc/filter replacement or flushing. Empty clsact qdiscs are deliberately
retained on rollback: another process may have attached its own filters.
"""
from __future__ import annotations

from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys

from app.config import ControlProbe
from app.models import Policy
from app.policies.enforcement import EnforcementBackend
from app.telemetry.identity import IdentityRegistry
from lab.topology import load_config

PREFERENCE = 49152
PROGRAM = Path(__file__).with_name("drop_flow.c")


class ContainmentNotVerifiable(RuntimeError):
    """No filter was attached because a required pre-enforcement probe failed."""


def command(argv: list[str]) -> str:
    result = subprocess.run(argv, text=True, capture_output=True, timeout=20)
    if result.returncode:
        raise RuntimeError(f"{argv[0]} failed: {result.stderr.strip()}")
    return result.stdout


def compile_filter(output: Path, source: str, destination: str, port: int, clang: str = "clang") -> None:
    """Only validated numeric constants enter the C compiler command."""
    source_ip, destination_ip = ipaddress.IPv4Address(source), ipaddress.IPv4Address(destination)
    if not 1 <= port <= 65535:
        raise ValueError("invalid TCP destination port")
    includes = Path("/usr/include") / f"{platform.machine()}-linux-gnu"
    command([clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-I", str(includes),
             f"-DSOURCE_IP={int(source_ip)}U", f"-DDESTINATION_IP={int(destination_ip)}U",
             f"-DDESTINATION_PORT={port}", "-c", str(PROGRAM), "-o", str(output)])


class TcEBPFBackend(EnforcementBackend):
    name = "tc-ebpf"
    real = True

    def __init__(self, state_dir: str | Path, control: ControlProbe, lab_config: str = "configs/lab.json",
                 clang: str = "clang") -> None:
        super().__init__()
        self.path = Path(state_dir).resolve()
        self.control, self.clang = control, clang
        self.config = load_config(Path(lab_config))
        self.registry = IdentityRegistry(self.config["name"])
        self.rules: dict[str, dict] = {}
        self.evidence: dict[str, dict] = {}
        self._lock_file = None
        self.boot_id = ""

    def _check_prerequisites(self) -> None:
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise PermissionError("real tc/eBPF enforcement requires Linux root (BPF/NET_ADMIN privileges)")
        missing = [name for name in (self.clang, "tc", "ip", "docker", "nsenter") if not shutil.which(name)]
        if missing:
            raise RuntimeError("enforcement prerequisites missing: " + ", ".join(missing))

    def start(self) -> None:
        if self._lock_file:
            return
        self._check_prerequisites()
        import fcntl
        self.path.mkdir(parents=True, exist_ok=True, mode=0o700)
        info = self.path.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise PermissionError("enforcement state directory must be owned by the controller with mode 0700")
        descriptor = os.open(self.path / "controller.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        self._lock_file = os.fdopen(descriptor, "w")
        try:
            fcntl.flock(self._lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            state_file = self.path / "state.json"
            if state_file.exists():
                state = json.loads(state_file.read_text())
                if state.get("version") != 1:
                    raise RuntimeError("unsupported enforcement journal version")
                # Kernel filters cannot survive a host reboot.
                if state["boot_id"] == self.boot_id:
                    self.rules = state["rules"]
            for policy_id in list(self.rules):
                self._remove(policy_id)
                self._log(policy_id, "recovered_rollback")
            self._save()
        except BaseException:
            self._unlock()
            raise

    def _save(self) -> None:
        temporary = self.path / "state.tmp"
        with temporary.open("w") as handle:
            json.dump({"version": 1, "boot_id": self.boot_id, "rules": self.rules}, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(self.path / "state.json")
        descriptor = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def _log(self, policy_id: str, transition: str) -> None:
        with (self.path / "recovery-audit.jsonl").open("a") as handle:
            handle.write(json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(),
                "policy_id": policy_id, "transition": transition, "backend": self.name}) + "\n")
            handle.flush()
            os.fsync(handle.fileno())

    def _require_started(self) -> None:
        if not self._lock_file:
            raise RuntimeError("start the enforcement backend before changing policies")

    def _lab_ip(self, address: str | None) -> str:
        ip = ipaddress.IPv4Address(address or "0.0.0.0")
        networks = [ipaddress.ip_network(self.config[f"{tier}_subnet"])
                    for tier in ("frontend", "application", "data")]
        if not any(ip in net and ip not in (net.network_address, net.broadcast_address) for net in networks):
            raise ValueError("enforcement targets must be inside the configured lab service subnets")
        return str(ip)

    def _links(self) -> list[dict]:
        return json.loads(command(["ip", "-j", "-d", "link", "show"]))

    def validate(self, policy: Policy) -> dict:
        self._require_started()
        if not re.fullmatch(r"[0-9a-f]{16}", policy.policy_id):
            raise ValueError("invalid deterministic policy ID")
        if policy.mode not in {"manual-approve", "auto-approve"}:
            raise ValueError("real enforcement requires an explicit approval mode")
        if policy.protocol != "tcp" or policy.action != "drop" or policy.port is None or not 1 <= policy.port <= 65535:
            raise ValueError("real enforcement requires an exact IPv4/TCP destination port and drop action")
        source_ip, destination_ip = self._lab_ip(policy.src_ip), self._lab_ip(policy.dst_ip)
        self.registry.refresh()
        source = self.registry.containers.get(policy.src_container_id)
        destination = self.registry.containers.get(policy.dst_container_id)
        if (not source or not destination or source.name != policy.source or destination.name != policy.destination
                or source_ip not in source.ips or destination_ip not in destination.ips
                or source.container_id == destination.container_id):
            raise ValueError("policy requires current, unambiguous container generations and IP attribution")
        interfaces = [i for i in source.interfaces if source_ip in i["ips"]]
        if len(interfaces) != 1:
            raise ValueError("source address must resolve to exactly one container interface")
        interface = interfaces[0]
        links = [link for link in self._links() if link["ifindex"] == interface["host_ifindex"]]
        if (len(links) != 1 or links[0]["ifname"] != interface["host_veth"]
                or links[0].get("linkinfo", {}).get("info_kind") != "veth"
                or links[0].get("link_index") != interface["ifindex"]):
            raise ValueError("cannot confidently identify the source container's host-side veth")
        control_source, control_ip = self._control()
        if (control_source.container_id == source.container_id and control_ip == source_ip
                and self.control.destination_ip == destination_ip and self.control.port == policy.port):
            raise ValueError("refusing to quarantine the configured essential control flow")
        return {"device": links[0]["ifname"], "ifindex": links[0]["ifindex"],
                "address": links[0].get("address"), "peer_ifindex": interface["ifindex"], "source_pid": source.pid}

    def _control(self):
        source_ip = self._lab_ip(self.control.source_ip)
        destination_ip = self._lab_ip(self.control.destination_ip)
        sources = [item for item in self.registry.containers.values()
                   if item.name == self.control.source_container and source_ip in item.ips]
        if (len(sources) != 1 or destination_ip not in self.registry.by_ip
                or self.registry.by_ip[destination_ip].container_id == sources[0].container_id):
            raise ValueError("control probe requires attributed, running lab containers")
        return sources[0], source_ip

    def _probe(self, pid: int, source_ip: str, destination_ip: str, port: int) -> bool:
        script = ("import socket,sys; s=socket.socket(); s.settimeout(1); "
                  "s.bind((sys.argv[1],0)); print(int(s.connect_ex((sys.argv[2],int(sys.argv[3])))==0)); s.close()")
        result = command(["nsenter", "-t", str(pid), "-n", "--", sys.executable, "-c", script,
                          source_ip, destination_ip, str(port)])
        if result.strip() not in {"0", "1"}:
            raise RuntimeError("invalid TCP probe result")
        return result.strip() == "1"

    def _control_reachable(self) -> bool:
        source, source_ip = self._control()
        return self._probe(source.pid, source_ip, self.control.destination_ip, self.control.port)

    def _filters(self, device: str, direction: str) -> list[dict]:
        return json.loads(command(["tc", "-j", "filter", "show", "dev", device, direction, "chain", "0"]))

    @staticmethod
    def _handle(item: dict) -> int:
        value = item.get("options", {}).get("handle", -1)
        return int(value, 0) if isinstance(value, str) else value

    def _filter(self, entry: dict, direction: str) -> dict | None:
        matches = [item for item in self._filters(entry["device"], direction)
                   if item.get("pref") == PREFERENCE and self._handle(item) == entry["handle"]]
        if len(matches) > 1:
            raise RuntimeError("ambiguous tc filter ownership")
        return matches[0] if matches else None

    @staticmethod
    def _owned(item: dict, entry: dict, attachment: dict) -> bool:
        options = item.get("options", {})
        name = options.get("bpf_name", options.get("name", ""))
        program = options.get("prog", options)
        return (item.get("kind") == "bpf" and item.get("protocol") == "ip"
                and name == Path(entry["object"]).name + ":[classifier]" and options.get("direct-action") is True
                and (not attachment.get("id") or program.get("id") == attachment["id"])
                and (not attachment.get("tag") or program.get("tag") == attachment["tag"]))

    def apply(self, policy: Policy) -> Policy:
        resolved = self.validate(policy)
        if policy.policy_id in self.rules:
            if not self.verify(policy):
                raise RuntimeError("existing policy no longer verifies; roll it back first")
            return policy.model_copy(update={"state": "applied"})
        if not self._probe(resolved["source_pid"], policy.src_ip, policy.dst_ip, policy.port):
            raise ContainmentNotVerifiable("offending path is not reachable before enforcement; cannot verify containment")
        if not self._control_reachable():
            raise ContainmentNotVerifiable("essential control flow is not reachable before enforcement")
        owner = sha256(str(self.path).encode()).hexdigest()[:12]
        output = self.path / f"ztm-{owner}-{policy.policy_id}.o"
        compile_filter(output, policy.src_ip, policy.dst_ip, policy.port, self.clang)
        current = self.validate(policy)
        if current != resolved:
            raise ValueError("container/veth identity changed during enforcement preparation")
        entry = {**resolved, "object": str(output), "handle": int(policy.policy_id[:8], 16) or 1,
                 "policy": policy.model_dump(mode="json"), "attachments": []}
        for direction in ("ingress", "egress"):
            filters = self._filters(entry["device"], direction)
            if any(item.get("pref") == PREFERENCE and
                   (item.get("kind") != "bpf" or self._handle(item) == entry["handle"]) for item in filters):
                raise RuntimeError("tc preference/handle conflicts with an existing filter; refusing replacement")
        self.rules[policy.policy_id] = entry
        self._save()
        try:
            qdiscs = json.loads(command(["tc", "-j", "qdisc", "show", "dev", entry["device"]]))
            if not any(q.get("kind") == "clsact" for q in qdiscs):
                if any(q.get("kind") == "ingress" for q in qdiscs):
                    raise RuntimeError("existing ingress qdisc conflicts with clsact; refusing replacement")
                command(["tc", "qdisc", "add", "dev", entry["device"], "clsact"])
            for direction in ("ingress", "egress"):
                if self.validate(policy) != resolved:
                    raise ValueError("container/veth identity changed during attachment")
                attachment = {"direction": direction}
                entry["attachments"].append(attachment)
                self._save()
                command(["tc", "filter", "add", "dev", entry["device"], direction,
                    "chain", "0", "protocol", "ip", "pref", str(PREFERENCE), "handle", hex(entry["handle"]),
                    "bpf", "direct-action", "object-file", str(output), "section", "classifier", "skip_hw"])
                item = self._filter(entry, direction)
                if not item or not self._owned(item, entry, attachment):
                    raise RuntimeError("installed filter ownership could not be verified")
                options = item["options"].get("prog", item["options"])
                if not options.get("id") or not options.get("tag"):
                    raise RuntimeError("tc did not expose program ID/tag for ownership verification")
                attachment.update({key: options[key] for key in ("id", "tag") if key in options})
                self._save()
            applied = policy.model_copy(update={"state": "applied"})
            self.active[policy.policy_id] = applied
            return applied
        except BaseException:
            self._remove(policy.policy_id)
            self._log(policy.policy_id, "partial_apply_rolled_back")
            raise

    def verify(self, policy: Policy) -> bool:
        resolved = self.validate(policy)
        entry = self.rules.get(policy.policy_id)
        if not entry or resolved["ifindex"] != entry["ifindex"] or len(entry["attachments"]) != 2:
            return False
        attached = all((item := self._filter(entry, a["direction"])) is not None and self._owned(item, entry, a)
                       for a in entry["attachments"])
        blocked = attached and not self._probe(resolved["source_pid"], policy.src_ip, policy.dst_ip, policy.port)
        destination = self.registry.containers[policy.dst_container_id]
        target_healthy = self._probe(destination.pid, policy.dst_ip, policy.dst_ip, policy.port)
        benign = self._control_reachable()
        self.evidence[policy.policy_id] = {"filters_attached": attached, "blocked_probe": blocked,
                                          "target_healthy": target_healthy, "benign_probe": benign}
        return bool(attached and blocked and target_healthy and benign)

    def _remove(self, policy_id: str) -> None:
        entry = self.rules.get(policy_id)
        if not entry:
            return
        # A veth may have been renamed, or recreated between the last identity
        # check and tc's name lookup. Program identity still determines what we
        # may remove; never discard the journal while our filter could survive.
        links = [link for link in self._links() if link["ifname"] == entry["device"]
                 or link["ifindex"] == entry["ifindex"]]
        for link in links:
            actual = entry | {"device": link["ifname"]}
            for attachment in list(entry["attachments"]):
                direction = attachment["direction"]
                item = self._filter(actual, direction)
                if item:
                    if not self._owned(item, entry, attachment):
                        raise RuntimeError("refusing to remove a tc filter whose ownership changed")
                    command(["tc", "filter", "delete", "dev", actual["device"], direction, "chain", "0",
                        "protocol", "ip", "pref", str(PREFERENCE), "handle", hex(entry["handle"]), "bpf"])
                    if self._filter(actual, direction):
                        raise RuntimeError("tc filter removal did not verify")
        del self.rules[policy_id]
        self.active.pop(policy_id, None)
        self._save()
        output = Path(entry["object"])
        if output.parent == self.path:
            output.unlink(missing_ok=True)

    def rollback(self, policy: Policy) -> Policy:
        self._require_started()
        self._remove(policy.policy_id)
        self.evidence[policy.policy_id] = {"filters_removed": True}
        try:
            resolved = self.validate(policy)
        except ValueError as error:
            self.evidence[policy.policy_id]["restoration"] = f"unverified: {error}"
        else:
            restored = self._probe(resolved["source_pid"], policy.src_ip, policy.dst_ip, policy.port)
            benign = self._control_reachable()
            self.evidence[policy.policy_id].update(flow_restored=restored, benign_probe=benign)
            if not restored or not benign:
                raise RuntimeError("filters removed, but restored traffic could not be verified")
        return policy.model_copy(update={"state": "rolled_back"})

    def _unlock(self) -> None:
        if self._lock_file:
            self._lock_file.close()
            self._lock_file = None

    def close(self) -> None:
        if not self._lock_file:
            return
        try:
            for policy_id in list(self.rules):
                self._remove(policy_id)
                self._log(policy_id, "shutdown_rollback")
        finally:
            self._unlock()


__all__ = ["EnforcementBackend", "TcEBPFBackend", "compile_filter"]

