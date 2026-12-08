"""Standalone, stdlib-only worker copied to Host 2; accepts bounded JSON jobs.

No arbitrary commands, URLs, payloads, or external targets are accepted.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import http.client
import ipaddress
from itertools import islice
import json
import os
from pathlib import Path
import platform
import signal
import socket
import subprocess
import sys
import time


def stamp() -> dict:
    return {"wall": datetime.now(timezone.utc).isoformat(), "mono": time.monotonic()}


def emit(value: dict) -> None:
    print(json.dumps(value, allow_nan=False), flush=True)


def clock_report() -> dict:
    try:
        result = subprocess.run(["chronyc", "tracking"], capture_output=True, text=True, timeout=5)
        tracking = result.stdout if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired):
        tracking = ""
    return {"host_id": platform.node(), "boot_id": boot_id(), "captured": stamp(), "tracking": tracking}


def boot_id() -> str:
    path = Path("/proc/sys/kernel/random/boot_id")
    return path.read_text().strip() if path.exists() else "unavailable"


def validate(job: dict) -> None:
    if job.get("enable_real_attacks") is not True:
        raise ValueError("worker needs explicit real-attack enablement")
    if job["kind"] not in {"connect", "syn", "ssh", "login", "sqli", "pivot", "spike"}:
        raise ValueError("unsupported worker operation")
    networks = [ipaddress.ip_network(n, strict=True) for n in job["lab_networks"]]
    allowed = [ipaddress.ip_network(n, strict=True) for n in job["allow_ranges"]]
    private = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    for net in networks + allowed:
        if net.version != 4 or not any(net.subnet_of(n) for n in private):
            raise ValueError("only RFC1918 IPv4 lab ranges are permitted")
    addresses = [job["source_ip"]] + [t[0] for t in job["targets"]]
    for address in addresses:
        ip = ipaddress.IPv4Address(address)
        if (str(ip) != address or not any(ip in n for n in networks) or not any(ip in n for n in allowed)
                or any(ip in (n.network_address, n.broadcast_address) for n in networks)):
            raise ValueError("worker address outside the explicitly allow-listed lab")
    if not 1 <= len(job["targets"]) <= 254 or not all(1 <= p <= 65535 for _, p in job["targets"]):
        raise ValueError("invalid target/port list")
    low, high = job.get("port_range") or (1, 1)
    if not 1 <= low <= high <= 65535 or not 1 <= job["count"] <= 1000:
        raise ValueError("invalid operation count or port range")
    if len(job["targets"]) * (high - low + 1) * job["count"] > 100000:
        raise ValueError("worker operation budget exceeded")
    if not 0 <= job["interval"] <= 60 or not 0.01 <= job["connect_timeout"] <= 3:
        raise ValueError("invalid timing limits")
    if not 1 <= job["max_workers"] <= 32 or not 1 <= job["scenario_timeout"] <= 1800:
        raise ValueError("invalid worker/deadline limits")
    if not 1 <= job.get("options", {}).get("rps", 100) <= 2000:
        raise ValueError("invalid workload rate")
    if job.get("interface") and (len(job["interface"]) > 15 or
            any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-" for c in job["interface"])):
        raise ValueError("invalid dedicated interface")
    if job["origin"] == "host2":
        if job["source_ip"] != job["host2_ip"] or not job.get("interface"):
            raise ValueError("Host 2 jobs must bind the configured dedicated interface/address")
        if any(ip not in job["external_targets"] for ip, _ in job["targets"]):
            raise ValueError("Host 2 can target only the configured frontend fixtures")
    if job["kind"] in {"sqli", "pivot"} and any(tuple(t) != tuple(job["sql_fixture"]) for t in job["targets"]):
        raise ValueError("SQL exercises can target only the dedicated fixture")
    if job["kind"] == "ssh" and any(tuple(t) != tuple(job["ssh_fixture"]) for t in job["targets"]):
        raise ValueError("password guesses can target only the dedicated SSH fixture")


def sequence(job):
    for _ in range(job["count"]):
        for address, port in job["targets"]:
            for selected in range(job["port_range"][0], job["port_range"][1] + 1) if job.get("port_range") else (port,):
                yield address, selected


def open_socket(job):
    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        client.settimeout(job["connect_timeout"])
        if job.get("interface"):
            client.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, job["interface"].encode() + b"\0")
        client.bind((job["source_ip"], 0))
        return client
    except BaseException:
        client.close()
        raise


def attempt(job, target, index):
    start = stamp()
    record = {"type": "attempt", "kind": job["kind"], "start": start, "source_ip": job["source_ip"],
              "destination_ip": target[0], "destination_port": target[1], "source_port": None}
    if job["kind"] == "ssh":
        read_fd, write_fd = os.pipe()
        try:
            os.write(write_fd, f"ztm-invalid-{job['seed']}-{index}\n".encode())
            os.close(write_fd)
            write_fd = None
            args = ["sshpass", "-d", str(read_fd), "ssh", "-F", "/dev/null", "-p", str(target[1]),
                "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
                "-o", "PreferredAuthentications=password", "-o", "PubkeyAuthentication=no",
                "-o", "NumberOfPasswordPrompts=1", "-o", "ConnectTimeout=3", "-b", job["source_ip"]]
            if job.get("interface"):
                args += ["-o", "BindInterface=" + job["interface"]]
            args += ["lab@" + target[0], "true"]
            result = subprocess.run(args, pass_fds=(read_fd,), stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=8)
            record["outcome"] = "authentication_accepted" if result.returncode == 0 else (
                "authentication_rejected" if result.returncode == 5 else "ssh_transport_error")
            if result.returncode not in (0, 5):
                record["end"] = stamp()
                emit(record)
                raise RuntimeError("SSH fixture or sshpass unavailable; no successful brute-force run claimed")
        finally:
            os.close(read_fd)
            if write_fd is not None:
                os.close(write_fd)
    else:
        with open_socket(job) as client:
            record["source_port"] = client.getsockname()[1]
            if job["kind"] == "connect":
                record["outcome"] = "connected" if client.connect_ex(target) == 0 else "connection_failed"
            else:
                client.connect(target)
                client.settimeout(4)
                connection = http.client.HTTPConnection(target[0], target[1], timeout=3)
                connection.sock = client
                headers = {"Connection": "close"}
                path, method, body = "/api/products", "GET", None
                if job["kind"] == "login":
                    path, method = "/auth/login", "POST"
                    body = json.dumps({"username": f"lab-{index % 5}", "password": f"ztm-invalid-{job['seed']}"})
                    headers["Content-Type"] = "application/json"
                elif job["kind"] in {"sqli", "pivot"}:
                    headers["Authorization"] = "Bearer " + job["fixture_token"]
                    path = "/search?id=0%20OR%201=1"
                    if job["kind"] == "pivot":
                        path, method = "/pivot", "POST"
                        headers["X-Capability"] = job["capability"]
                        headers["Content-Type"] = "application/json"
                        body = json.dumps({"backend": job["options"]["backend"]})
                connection.request(method, path, body=body, headers=headers)
                response = connection.getresponse()
                raw = response.read(65537)
                if len(raw) > 65536:
                    raise RuntimeError("fixture response exceeded limit")
                record["outcome"], record["http_status"] = "http_response", response.status
                if job["kind"] in {"sqli", "pivot"}:
                    if response.status != 200:
                        raise RuntimeError("SQL fixture did not complete the requested controlled exercise")
                    result = json.loads(raw)
                    if job["kind"] == "sqli":
                        capabilities = result.get("capabilities", [])
                        if len(capabilities) != 1 or not isinstance(capabilities[0], str):
                            raise RuntimeError("SQL injection did not recover the fixture capability")
                        emit({"type": "private", "capability": capabilities[0]})
                        record["outcome"] = "fixture_capability_recovered"
                    else:
                        lateral = result["connection"]
                        if (lateral["destination_ip"] != job["options"]["lateral_target"] or
                                lateral["destination_port"] != job["options"]["lateral_port"]):
                            raise RuntimeError("fixture reported an unexpected lateral target")
                        emit({"type": "lateral", **lateral})
                connection.close()
    record["end"] = stamp()
    return record


def run(job, output=emit):
    validate(job)
    output({"type": "ready", "host_id": platform.node(), "boot_id": boot_id(), "start": stamp()})
    if job["kind"] == "syn":
        if os.geteuid() != 0:
            raise PermissionError("SYN scans require root on the isolated Host 2 runner")
        start = stamp()
        source_port = 40000 + job["seed"] % 10000
        low, high = job["port_range"]
        target = job["targets"][0][0]
        args = ["nmap", "-sS", "-Pn", "-n", "-e", job["interface"], "-S", job["source_ip"],
                "-g", str(source_port), "--max-retries", "0", "--max-rate", "200",
                "-p", f"{low}-{high}", "-oX", "-", target]
        result = subprocess.run(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                text=True, timeout=job["scenario_timeout"])
        if result.returncode or "<nmaprun" not in result.stdout:
            raise RuntimeError("nmap SYN scan did not complete")
        output({"type": "attempt", "kind": "syn_probe_set", "start": start, "end": stamp(),
            "source_ip": job["source_ip"], "source_port": source_port, "destination_ip": target,
            "port_range": [low, high], "outcome": "nmap_completed", "scope": "packet_probe_set"})
        return
    iterator = iter(enumerate(sequence(job)))
    started, submitted = time.monotonic(), 0
    workers = 1 if job["interval"] or job["kind"] in {"ssh", "sqli", "pivot"} else job["max_workers"]
    with ThreadPoolExecutor(max_workers=workers) as executor:
        while batch := list(islice(iterator, workers)):
            pending = []
            for index, target in batch:
                due = started + (submitted / job.get("options", {}).get("rps", 100) if job["kind"] == "spike"
                                 else submitted * job["interval"])
                time.sleep(max(0, due - time.monotonic()))
                pending.append(executor.submit(attempt, job, target, index))
                submitted += 1
            for future in as_completed(pending):
                output(future.result())
    output({"type": "completed", "attempts": submitted, "end": stamp(),
            "achieved_operations_per_second": submitted / max(time.monotonic() - started, 1e-9)})


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--clock-status", action="store_true")
    parser.add_argument("--enable-real-attacks", action="store_true")
    args = parser.parse_args(argv)
    if args.clock_status:
        emit(clock_report())
        return 0
    if not args.enable_real_attacks:
        parser.error("worker execution requires --enable-real-attacks")
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise ValueError("job exceeds size limit")
        job = json.loads(raw)
        validate(job)
        if hasattr(signal, "alarm"):
            signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("worker deadline")))
            signal.alarm(job["scenario_timeout"])
        run(job)
        return 0
    except (Exception, KeyboardInterrupt) as error:
        # Errors can contain process commands; do not serialize payloads/secrets.
        emit({"type": "failed", "error_type": type(error).__name__, "end": stamp()})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
