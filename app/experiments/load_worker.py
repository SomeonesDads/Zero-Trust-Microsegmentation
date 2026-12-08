"""Host 2 Locust supervisor. Stdlib only; credentials arrive over stdin.

The SSH owner must keep stdin open and send 'stop'; EOF also stops Locust.
"""
import argparse
import base64
import csv
import importlib.metadata
import ipaddress
import json
import os
import platform
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time

SUFFIXES = ("stats", "failures", "exceptions", "stats_history")


def emit(record):
    print(json.dumps(record, allow_nan=False), flush=True)


def validate(job):
    if job.get("enable_real_load") is not True:
        raise ValueError("real load disabled")
    target = ipaddress.IPv4Address(job["target"])
    source = ipaddress.IPv4Address(job["source_ip"])
    private = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
    allowed = [ipaddress.ip_network(n, strict=True) for n in job["allow_ranges"]]
    if not allowed or any(n.version != 4 or not any(n.subnet_of(p) for p in private) for n in allowed):
        raise ValueError("private allow-list required")
    if any(not any(ip in n for n in allowed) for ip in (source, target)):
        raise ValueError("address outside explicit lab ranges")
    if str(target) not in job["web_addresses"] or job["port"] != 8080:
        raise ValueError("load only targets the configured lab web tier on 8080")
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", job["interface"]):
        raise ValueError("invalid interface")
    if not 1 <= job["rps"] <= 2000 or not 1 <= job["users"] <= 2000:
        raise ValueError("load budget exceeded")
    if not 1 <= job["max_seconds"] <= 90000:
        raise ValueError("duration budget exceeded")
    for key in ("locustfile", "lab_config"):
        if not re.fullmatch(r"/[a-zA-Z0-9_./-]+", job[key]):
            raise ValueError("invalid worker file path")
    for key in ("SHOP_USERNAME", "SHOP_PASSWORD"):
        if not job.get(key) or "\x00" in job[key]:
            raise ValueError("shopping credentials required")


def stats(path):
    with path.open(newline="") as handle:
        rows = list(csv.DictReader(handle))
    row = next(row for row in rows if row.get("Name") == "Aggregated")
    return {"requests": int(row["Request Count"]), "failures": int(row["Failure Count"]),
        "achieved_http_rps": float(row["Requests/s"]), "http_failures_per_second": float(row["Failures/s"])}


def tool_versions():
    values = {}
    for name, argv in {"nmap": ["nmap", "--version"], "sshpass": ["sshpass", "-V"],
        "chrony": ["chronyc", "--version"], "iproute2": ["ip", "-V"]}.items():
        try:
            result = subprocess.run(argv, capture_output=True, text=True, timeout=5)
            values[name] = (result.stdout or result.stderr).splitlines()[0] if result.returncode == 0 else None
        except (OSError, subprocess.TimeoutExpired, IndexError):
            values[name] = None
    return values


def run(job):
    validate(job)
    route = subprocess.run(["ip", "-j", "route", "get", job["target"], "from", job["source_ip"]],
        check=True, capture_output=True, text=True, timeout=5)
    routes = json.loads(route.stdout)
    if not routes or any(row.get("dev") != job["interface"] for row in routes):
        raise ValueError("route is not the dedicated lab interface")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    def reader():
        sys.stdin.readline()  # stop, malformed control, or disconnect all terminate the load.
        stop.set()
    threading.Thread(target=reader, daemon=True).start()
    with tempfile.TemporaryDirectory(prefix="ztm-load-") as temporary:
        prefix = Path(temporary) / "locust"
        env = {**os.environ, "SHOP_USERNAME": job["SHOP_USERNAME"], "SHOP_PASSWORD": job["SHOP_PASSWORD"],
            "ZTM_RPS_PER_USER": str(job["rps"] / job["users"]), "ZTM_CONFIG": job["lab_config"],
            "ZTM_LOAD_SOURCE_IP": job["source_ip"], "ZTM_LOAD_INTERFACE": job["interface"],
            "ZTM_LOAD_SEED": str(job["seed"])}
        args = [sys.executable, "-m", "locust", "-f", job["locustfile"], "--headless",
            "--host", f"http://{job['target']}:8080", "--users", str(job["users"]),
            "--spawn-rate", str(job["users"]), "--csv", str(prefix), "--csv-full-history",
            "--exit-code-on-error", "0", "--stop-timeout", "5"]
        process = subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        started = time.monotonic()
        try:
            # A stats file proves Locust imported the shopping script and initialized its runner.
            while not Path(str(prefix) + "_stats.csv").exists():
                if process.poll() is not None or time.monotonic() - started > 30 or stop.is_set():
                    raise RuntimeError("Locust did not become ready")
                stop.wait(.1)
            emit({"type": "ready", "locust_version": importlib.metadata.version("locust"),
                "requested_http_rps": job["rps"], "seed": job["seed"], "kernel": platform.release(),
                "python": platform.python_version(), "tools": tool_versions(), "host_load_start": list(os.getloadavg())})
            while not stop.wait(.25):
                if process.poll() is not None:
                    raise RuntimeError("Locust stopped before controller requested it")
                if time.monotonic() - started >= job["max_seconds"]:
                    raise TimeoutError("load session exceeded duration budget")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGINT)
                try:
                    process.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    process.wait()
        result = stats(Path(str(prefix) + "_stats.csv"))
        if process.returncode != 0 or result["requests"] == 0:
            raise RuntimeError("load session failed or issued zero requests")
        for suffix in SUFFIXES:
            path = Path(str(prefix) + f"_{suffix}.csv")
            if not path.exists():
                continue
            if path.stat().st_size > 64 * 1024**2:
                raise RuntimeError("Locust artifact exceeded storage budget")
            with path.open("rb") as handle:
                while chunk := handle.read(32768):
                    emit({"type": "artifact", "name": suffix + ".csv", "data": base64.b64encode(chunk).decode()})
        emit({"type": "completed", "elapsed_seconds": time.monotonic() - started,
            "host_load_end": list(os.getloadavg()), **result})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enable-real-load", action="store_true")
    args = parser.parse_args()
    try:
        if not args.enable_real_load:
            raise ValueError("real load disabled")
        line = sys.stdin.readline(65537)
        if len(line) > 65536:
            raise ValueError("job too large")
        run(json.loads(line))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        emit({"type": "error", "error_type": type(error).__name__})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
