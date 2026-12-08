"""Containerized signature comparison, with scoped capture and common M5 response."""
from datetime import datetime, timezone
import ipaddress
import json
import re
from pathlib import Path
import time
from uuid import uuid4

from app.experiments.harness import write_json
from app.experiments.resources import command
from app.models import Finding
from lab.network import OWNER
from lab.topology import address


def rules(lab):
    front, app, data = (lab[f"{tier}_subnet"] for tier in ("frontend", "application", "data"))
    unexpected = f"[{address(lab, 'data', 111)},{address(lab, 'data', 121)},{address(lab, 'data', 210)}]"
    return "\n".join([
        f'alert tcp any any -> [{front},{app}] any (msg:"ZTM scan connection burst"; flags:S; detection_filter:track by_src,count 20,seconds 10; sid:7700001; rev:1;)',
        f'alert tcp {lab["host2_ip"]} any -> {address(lab,"frontend",210)} 2222 (msg:"ZTM SSH connection burst"; flags:S; detection_filter:track by_src,count 5,seconds 30; sid:7700002; rev:1;)',
        f'alert http any any -> {app} 3000 (msg:"ZTM login request burst"; flow:established,to_server; http.uri; content:"/login"; detection_filter:track by_src,count 5,seconds 10; sid:7700003; rev:1;)',
        f'alert http any any -> {address(lab,"application",210)} 8080 (msg:"ZTM fixture SQL injection"; flow:established,to_server; http.uri; content:"OR"; nocase; content:"1=1"; distance:0; sid:7700004; rev:1;)',
        f'alert tcp {unexpected} any -> {data} [6379,5432] (msg:"ZTM unexpected data-tier access"; flags:S; sid:7700005; rev:1;)',
        f'alert tcp any any -> [{address(lab,"application",201)},{address(lab,"application",202)},{address(lab,"data",203)}] 8080 (msg:"ZTM decoy access"; flags:S; sid:7700006; rev:1;)',
    ]) + "\n"


def configuration(lab):
    # A minimal config uses Suricata defaults for unspecified engine parameters.
    interfaces = "\n".join(f"  - interface: {name}\n    cluster-id: {index}\n    cluster-type: cluster_flow\n    defrag: yes"
        for index, name in enumerate(lab["bridges"].values(), 77))
    return f'''%YAML 1.1
---
vars:
  address-groups:
    HOME_NET: "[{lab['frontend_subnet']},{lab['application_subnet']},{lab['data_subnet']}]"
    EXTERNAL_NET: "any"
af-packet:
{interfaces}
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert
        - stats:
            totals: yes
  - fast:
      enabled: no
stats:
  enabled: yes
  interval: 1
logging:
  default-log-level: notice
  outputs:
    - file:
        enabled: yes
        filename: suricata.log
app-layer:
  protocols:
    http:
      enabled: yes
'''


def artifacts(output, lab):
    output.mkdir(parents=True, exist_ok=True)
    (output / "ztm.rules").write_text(rules(lab))
    (output / "suricata.yaml").write_text(configuration(lab))
    write_json(output / "coverage.json", {
        "engine": "Suricata signatures, not an ML detector",
        "signals": {"7700001": "SYN connection rate", "7700002": "SSH connection rate; passwords encrypted",
            "7700003": "login HTTP request rate", "7700004": "fixture SQLi URI pattern",
            "7700005": "unexpected source IP to Redis/Postgres", "7700006": "selected decoy access"},
        "limits": ["Low-and-slow scans/SSH may evade rate thresholds (A03/A07).",
            "SSH password correctness and encrypted payloads are invisible.",
            "A16 API-to-Redis hop is a normal authorized tuple; compromise is not inferred.",
            "A18 depends on rate and destination; coverage is not guaranteed.",
            "A19 data access uses an explicit address signature, not temporal correlation.",
            "A20 load overlap does not by itself create an IDS alert.",
            "Host 2 alerts are retained but cannot use container-only M5 quarantine.",
            "Mirrored bridge capture can duplicate packets; retain EVE/capture statistics."]})


def finding(record, registry):
    if record.get("event_type") != "alert" or record.get("proto") != "TCP":
        return None
    src = str(ipaddress.IPv4Address(record["src_ip"]))
    dst = str(ipaddress.IPv4Address(record["dest_ip"]))
    port = int(record["dest_port"])
    if not 1 <= port <= 65535:
        raise ValueError("invalid EVE port")
    source, destination = registry.by_ip.get(src), registry.by_ip.get(dst)
    def timestamp(value):
        value = re.sub(r"(\.\d{6})\d+", r"\1", value).replace("Z", "+00:00")
        value = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", value)
        return datetime.fromisoformat(value)
    stamp = timestamp(record["timestamp"])
    if stamp.tzinfo is None:
        raise ValueError("EVE timestamp needs timezone")
    resolved = bool(source and destination and source != destination)
    for item in (source, destination):
        if item and "@" in item.container_id:
            # Docker StartedAt uses nanoseconds; datetime accepts truncation.
            started = timestamp(item.container_id.split("@", 1)[1])
            resolved &= stamp >= started
    return Finding(timestamp=datetime.now(timezone.utc), source=source.service if source else "external",
        destination=destination.service if destination else "unknown", score=1,
        features={"signature_id": float(record["alert"]["signature_id"])},
        explanation=record["alert"]["signature"], src_container=source.name if source else None,
        dst_container=destination.name if destination else None, dst_port=port,
        attribution="resolved" if resolved else "external", src_container_id=source.container_id if resolved else None,
        dst_container_id=destination.container_id if resolved else None, src_ip=src, dst_ip=dst,
        src_port=record.get("src_port"), indicator_timestamp=stamp, detected_mono=time.monotonic(),
        evidence_layer="application" if record["alert"]["signature_id"] == 7700004 else "connection",
        event_id=f"eve:{record.get('flow_id')}:{record['timestamp']}:{record['alert']['signature_id']}")


class Suricata:
    def __init__(self, lab, output):
        self.lab, self.output = lab, output.resolve()
        self.owner = uuid4().hex
        self.name = "ztm-m7-ids-" + self.owner[:12]
        self.container_id, self.offset, self.stats = None, 0, {}

    def start(self):
        artifacts(self.output, self.lab)
        links = json.loads(command(["ip", "-j", "-d", "link", "show"]))
        for bridge in self.lab["bridges"].values():
            if not any(item["ifname"] == bridge and item.get("ifalias") == OWNER and
                item.get("linkinfo", {}).get("info_kind") == "bridge" for item in links):
                raise ValueError("IDS capture requires owned lab bridges")
        # No containerlab label: a host-netns IDS must never enter the identity registry.
        argv = ["docker", "create", "--name", self.name, "--network", "host", "--cap-drop", "ALL",
            "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN", "--cap-add", "SYS_NICE",
            "--label", f"ztm.m7.owner={self.owner}", "--mount", f"type=bind,src={self.output},dst=/experiment",
            "ztm-suricata:m7", "-c", "/experiment/suricata.yaml", "-S", "/experiment/ztm.rules",
            "-l", "/experiment", "--af-packet", "-k", "none"]
        # Intent exists before create, so a hard crash can be cleaned up by exact label/name.
        write_json(self.output / "container.json", {"name": self.name, "owner": self.owner})
        self.container_id = command(argv).strip()
        command(["docker", "start", self.name])
        for _ in range(120):
            alive = command(["docker", "inspect", "--format", "{{.State.Running}}", self.name]).strip() == "true"
            log = self.output / "suricata.log"
            if not alive:
                raise RuntimeError("Suricata failed startup; inspect its scoped log")
            if log.exists() and "engine started" in log.read_text().lower():
                self.pid = int(command(["docker", "inspect", "--format", "{{.State.Pid}}", self.name]).strip())
                return {"container_id": self.container_id, "image_id": command(["docker", "inspect", "--format", "{{.Image}}", self.name]).strip(),
                    "version": command(["docker", "exec", self.name, "suricata", "-V"]).strip(), "pid": self.pid}
            time.sleep(.5)
        raise TimeoutError("Suricata readiness timed out")

    def poll(self):
        path = self.output / "eve.json"
        if not path.exists():
            return []
        result = []
        with path.open() as handle:
            handle.seek(self.offset)
            while True:
                line = handle.readline()
                if not line.endswith("\n"):
                    break
                self.offset = handle.tell()
                record = json.loads(line)
                if record.get("event_type") == "stats":
                    self.stats = record["stats"]
                elif record.get("event_type") == "alert":
                    result.append(record)
        return result

    def check(self):
        if command(["docker", "inspect", "--format", "{{.State.Running}}", self.name]).strip() != "true":
            raise RuntimeError("Suricata stopped before the observation period ended")

    def close(self):
        cleanup(self.output)
        self.poll()


def cleanup(output):
    path = output / "container.json"
    if not path.exists():
        return
    state = json.loads(path.read_text())
    if not re.fullmatch(r"[0-9a-f]{32}", state["owner"]) or state["name"] != "ztm-m7-ids-" + state["owner"][:12]:
        raise ValueError("invalid IDS owner journal")
    existing = command(["docker", "ps", "-aq", "--filter", f"name=^/{state['name']}$"]).split()
    if existing:
        owner = command(["docker", "inspect", "--format", '{{index .Config.Labels "ztm.m7.owner"}}', state["name"]]).strip()
        if owner != state["owner"]:
            raise RuntimeError("IDS ownership changed; refusing removal")
        command(["docker", "stop", "--time", "10", state["name"]], timeout=20)
        command(["docker", "rm", state["name"]])
