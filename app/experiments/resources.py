"""Scoped lab wiring, restart, and disposable replica lifecycle for M6."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
import subprocess
import time
from uuid import uuid4

from app.telemetry.identity import IdentityRegistry
from lab.network import OWNER as LAB_OWNER
from lab.topology import address

OWNER = "managed-by-ztm-m6"


def command(argv, *, timeout=20, input=None):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, input=input)
    if result.returncode:
        raise RuntimeError(f"lab resource command failed: {argv[0]}")
    return result.stdout


class LabResources:
    def __init__(self, config: dict, output: Path):
        self.config, self.path = config, output / "resources.json"
        self.registry = IdentityRegistry(config["name"])
        self.state = json.loads(self.path.read_text()) if self.path.exists() else {
            "owner": uuid4().hex, "links": [], "containers": [], "repairs": []}

    def save(self):
        temporary = self.path.with_suffix(".tmp")
        with temporary.open("w") as handle:
            json.dump(self.state, handle, indent=2)
            handle.flush()
            os.fsync(handle.fileno())
        temporary.replace(self.path)

    def identity(self, short_name):
        if short_name not in {"web-1", "auth-1", "api-1", "api-m6", "fixture-api"}:
            raise ValueError("container outside the M6 source allow-list")
        self.registry.refresh()
        found = [item for item in self.registry.containers.values()
                 if item.name == f"clab-{self.config['name']}-{short_name}"]
        if len(found) != 1:
            raise ValueError("lab source container missing or ambiguous")
        if found[0].netns_id == Path("/proc/self/ns/net").stat().st_ino:
            raise ValueError("refusing namespace execution in the host network namespace")
        return found[0]

    def attach(self, short_name, tier, offset, *, interface="m6data", permanent=False):
        item = self.identity(short_name)
        ip = address(self.config, tier, offset)
        if ip in item.ips:
            return item
        if ip in self.registry.by_ip:
            raise ValueError("M6 interface/address conflicts with existing lab wiring")
        bridge = self.config["bridges"][tier]
        links = json.loads(command(["ip", "-j", "-d", "link", "show"]))
        owned = [link for link in links if link["ifname"] == bridge and link.get("ifalias") == LAB_OWNER
                 and link.get("linkinfo", {}).get("info_kind") == "bridge"]
        if len(owned) != 1:
            raise ValueError("refusing to attach to an unowned lab bridge")
        existing = [link for link in item.interfaces if link["name"] == interface]
        if existing:
            peers = [link for link in links if link["ifindex"] == existing[0]["host_ifindex"]
                     and link.get("master") in (bridge, owned[0]["ifindex"])]
            if not permanent or len(peers) != 1:
                raise ValueError("M6 interface conflicts with existing lab wiring")
            prefix = ["nsenter", "-t", str(item.pid), "-n", "--", "ip"]
            command(prefix + ["address", "add", ip + "/24", "dev", interface])
            command(prefix + ["link", "set", "dev", interface, "up"])
            return self.identity(short_name)
        suffix = uuid4().hex[:9]
        host, peer = "m6h" + suffix, "m6p" + suffix
        entry = {"host": host, "peer": peer, "owner": self.state["owner"], "container": item.name,
                 "generation": item.container_id, "ip": ip, "permanent": permanent}
        self.state["links"].append(entry)
        self.save()
        alias = OWNER + ":" + self.state["owner"]
        command(["ip", "link", "add", "name", host, "alias", alias, "type", "veth", "peer", "name", peer])
        # Some kernels ignore IFLA_IFALIAS on RTM_NEWLINK; set it explicitly so cleanup can prove ownership.
        command(["ip", "link", "set", "dev", host, "alias", alias])
        command(["ip", "link", "set", "dev", host, "master", bridge])
        command(["ip", "link", "set", "dev", host, "up"])
        command(["ip", "link", "set", "dev", peer, "netns", str(item.pid)])
        prefix = ["nsenter", "-t", str(item.pid), "-n", "--", "ip"]
        command(prefix + ["link", "set", "dev", peer, "name", interface])
        command(prefix + ["address", "add", ip + "/24", "dev", interface])
        command(prefix + ["link", "set", "dev", interface, "up"])
        if permanent:
            self.state["links"].remove(entry)
            self.save()
        return self.identity(short_name)

    def restart(self):
        item = self.identity("auth-1")
        record = {"container": item.name, "generation": item.container_id}
        self.state["repairs"].append(record)
        self.save()
        command(["docker", "restart", "--timeout", "3", item.name], timeout=30)
        self.repair_auth()
        return {"old_generation": item.container_id, "new_generation": self.identity("auth-1").container_id}

    def repair_auth(self):
        # Docker network-mode=none may lose Containerlab veths after restart.
        item = self.attach("auth-1", "application", 21, interface="eth1", permanent=True)
        # A crash can leave a successfully wired permanent repair in the intent
        # journal. Promote it before generic temporary-link cleanup.
        repaired_peers = {interface["host_veth"] for interface in item.interfaces
            if address(self.config, "application", 21) in interface["ips"]}
        self.state["links"] = [entry for entry in self.state["links"]
            if not (entry.get("permanent") and entry.get("container") ==
                    f"clab-{self.config['name']}-auth-1" and
                    entry.get("ip") == address(self.config, "application", 21) and
                    entry.get("host") in repaired_peers)]
        self.state["repairs"] = []
        self.save()

    def replica(self):
        source = self.identity("api-1")
        name = f"clab-{self.config['name']}-api-m6"
        existing = command(["docker", "ps", "-aq", "--filter", f"name=^/{name}$"]).strip()
        if existing:
            raise ValueError("M6 replica name already exists; clean the prior run first")
        environment = json.loads(command(["docker", "inspect", "--format", "{{json .Config.Env}}", source.name]))
        keys = {"LAB_APP_SECRET", "LAB_REDIS_PASSWORD", "LAB_POSTGRES_PASSWORD", "REDIS_HOST", "POSTGRES_HOST"}
        values = [value for value in environment if value.split("=", 1)[0] in keys]
        if {v.split("=", 1)[0] for v in values} != keys or any("\n" in v or "\r" in v for v in values):
            raise ValueError("source API is missing its required environment")
        self.state["containers"].append(name)
        self.save()
        command(["docker", "create", "--network", "none", "--label", f"containerlab={self.config['name']}",
            "--label", "ztm.role=api", "--label", f"ztm.m6.owner={self.state['owner']}",
            "--name", name, "--env-file", "/dev/stdin", "ztm-api:m2"], input="\n".join(values) + "\n")
        command(["docker", "start", name])
        self.attach("api-m6", "application", 131, interface="eth1")
        replica = self.attach("api-m6", "data", 131, interface="eth2")
        check = "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=3).read()"
        for _ in range(10):
            try:
                command(["nsenter", "-t", str(replica.pid), "-n", "--", os.sys.executable, "-c", check], timeout=5)
                return {"container": replica.name, "generation": replica.container_id}
            except RuntimeError:
                time.sleep(0.25)
        raise RuntimeError("new replica did not become ready")

    def close(self):
        if not re.fullmatch(r"[0-9a-f]{32}", self.state["owner"]):
            raise ValueError("invalid resource owner journal")
        errors = []
        if self.state["repairs"]:
            try:
                self.repair_auth()
            except Exception:
                errors.append("auth restart connectivity repair failed")
        for entry in list(self.state["links"]):
            try:
                if not re.fullmatch(r"m6h[0-9a-f]{9}", entry["host"]):
                    raise ValueError("invalid owned interface name")
                links = json.loads(command(["ip", "-j", "-d", "link", "show"]))
                found = [link for link in links if link["ifname"] == entry["host"]]
                if found:
                    if found[0].get("ifalias") != OWNER + ":" + entry["owner"]:
                        raise ValueError("M6 link ownership changed")
                    command(["ip", "link", "delete", "dev", entry["host"]])
                self.state["links"].remove(entry)
                self.save()
            except Exception:
                errors.append("owned link cleanup failed")
        for name in list(self.state["containers"]):
            try:
                if name != f"clab-{self.config['name']}-api-m6":
                    raise ValueError("container outside the disposable replica allow-list")
                ids = command(["docker", "ps", "-aq", "--filter", f"name=^/{name}$"]).split()
                if ids:
                    label = json.loads(command(["docker", "inspect", "--format", '{{json .Config.Labels}}', name]))
                    if (label.get("ztm.m6.owner") != self.state["owner"] or
                            label.get("containerlab") != self.config["name"]):
                        raise ValueError("M6 replica ownership changed")
                    command(["docker", "rm", "-f", name])
                self.state["containers"].remove(name)
                self.save()
            except Exception:
                errors.append("owned replica cleanup failed")
        if errors:
            raise RuntimeError("; ".join(errors) + "; keep resources.json and run explicit cleanup")
