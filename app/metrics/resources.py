"""Thread CPU accounting and Linux process measurements with explicit ownership."""
import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
import time


class StageMeter:
    def __init__(self):
        self._lock = threading.Lock()
        self.values = {}

    def call(self, stage, function, *args):
        started = time.thread_time_ns()
        try:
            return function(*args)
        finally:
            elapsed = (time.thread_time_ns() - started) / 1e9
            with self._lock:
                entry = self.values.setdefault(stage, {"calls": 0, "cpu_seconds": 0})
                entry["calls"] += 1
                entry["cpu_seconds"] += elapsed

    def snapshot(self):
        with self._lock:
            return {"agents": {key: dict(value, rss_bytes=None) for key, value in self.values.items()},
                "cpu_scope": "active calling thread; excludes child commands and async waits",
                "memory_scope": "agents share controller address space; use process samples or isolated replay profiler"}


def process_sample(pid, role, root=Path("/proc")):
    """Read identities as well as counters so PID reuse never joins two processes."""
    path = root / str(pid)
    fields = (path / "stat").read_text().rsplit(")", 1)[1].split()
    ticks, page = os.sysconf("SC_CLK_TCK"), os.sysconf("SC_PAGE_SIZE")
    result = {"pid": pid, "role": role, "start_ticks": int(fields[19]),
        "cpu_seconds": (int(fields[11]) + int(fields[12])) / ticks,
        "rss_bytes": int(fields[21]) * page, "pss_bytes": None}
    try:
        for line in (path / "smaps_rollup").read_text().splitlines():
            if line.startswith("Pss:"):
                result["pss_bytes"] = int(line.split()[1]) * 1024
    except (OSError, ValueError):
        pass
    # Re-read identity after the two proc reads.
    if (path / "stat").read_text().rsplit(")", 1)[1].split()[19] != fields[19]:
        raise ProcessLookupError("PID reused during sample")
    return result


class ResourceSampler:
    def __init__(self, path, source=None, ids=None, interval=1):
        while hasattr(source, "source") and not hasattr(source, "ebpf"):
            source = source.source
        self.path, self.source, self.ids, self.interval = path, source, ids, interval
        self.samples, self.errors = 0, 0

    def sample(self):
        desired = {os.getpid(): "controller-shared"}
        ebpf = getattr(getattr(self.source, "ebpf", None), "process", None)
        if ebpf and ebpf.returncode is None:
            desired[ebpf.pid] = "ebpf-collector"
        for reader in list(getattr(self.source, "readers", {}).values()):
            process = getattr(reader, "process", None)
            if process and process.returncode is None:
                desired[process.pid] = "conntrack-reader"
        if getattr(self.ids, "pid", None):
            desired[self.ids.pid] = "suricata"
        processes = []
        for pid, role in desired.items():
            try:
                processes.append(process_sample(pid, role))
            except (OSError, ValueError, IndexError):
                self.errors += 1
        record = {"timestamp_mono": time.monotonic(), "timestamp_wall": datetime.now(timezone.utc).isoformat(),
            "processes": processes, "scope": "controller, collector, conntrack and IDS; excludes workloads/Host 2"}
        with self.path.open("a") as handle:
            handle.write(json.dumps(record, allow_nan=False) + "\n")
        self.samples += 1

    async def run(self):
        from app.storage import store_call
        while True:
            await store_call(self.sample)
            await asyncio.sleep(self.interval)


def summarize_samples(records):
    entries, total_rss, total_pss = {}, [], []
    for record in records:
        processes = record.get("processes", [])
        if processes:
            total_rss.append(sum(p["rss_bytes"] for p in processes))
            if all(p.get("pss_bytes") is not None for p in processes):
                total_pss.append(sum(p["pss_bytes"] for p in processes))
        for process in processes:
            key = (process["role"], process["pid"], process["start_ticks"])
            stamp = record["timestamp_mono"]
            entry = entries.setdefault(key, {"role": key[0], "pid": key[1], "samples": 0,
                "first": stamp, "last": stamp, "first_cpu": process["cpu_seconds"],
                "last_cpu": process["cpu_seconds"], "peak_rss_bytes": 0, "peak_pss_bytes": None})
            entry["samples"] += 1
            entry.update(last=stamp, last_cpu=process["cpu_seconds"],
                peak_rss_bytes=max(entry["peak_rss_bytes"], process["rss_bytes"]))
            if process.get("pss_bytes") is not None:
                entry["peak_pss_bytes"] = max(entry["peak_pss_bytes"] or 0, process["pss_bytes"])
    result = []
    for entry in entries.values():
        elapsed = entry["last"] - entry["first"]
        cpu = entry["last_cpu"] - entry["first_cpu"]
        result.append({**entry, "cpu_seconds_delta": max(cpu, 0),
            "mean_cpu_percent_one_core": cpu / elapsed * 100 if elapsed > 0 and cpu >= 0 else None})
    return {"processes": result, "peak_sampled_total_rss_bytes": max(total_rss) if total_rss else None,
        "peak_sampled_total_pss_bytes": max(total_pss) if total_pss else None,
        "rss_scope": "simultaneous process RSS sum; shared pages may be counted more than once",
        "cpu_scope": "100% equals one fully occupied CPU core"}
