"""Only observed machine facts and explicitly typed requested/measured values."""
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import PackageNotFoundError, version
import os
from pathlib import Path
import platform
import subprocess


def probe(argv, limit=2048):
    try:
        result = subprocess.run(argv, capture_output=True, text=True, timeout=10)
        return (result.stdout or result.stderr).strip()[:limit] if result.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def host_snapshot(lab_name, live=False):
    ids = probe(["docker", "ps", "-q", "--filter", f"label=containerlab={lab_name}"]) if live else None
    return {"captured": datetime.now(timezone.utc).isoformat(), "load_average": list(os.getloadavg()),
        "lab_container_count": len(ids.split()) if ids is not None else None}


def code_digest():
    """Include uncommitted code/config changes without serializing file contents."""
    files = probe(["git", "ls-files", "--cached", "--others", "--exclude-standard"], limit=None)
    if files is None:
        return None
    digest = sha256()
    for name in sorted(set(files.splitlines())):
        path = Path(name)
        if path.is_file() and (path.suffix in {".py", ".c", ".toml", ".json", ".yaml", ".rules"} or path.name == "Dockerfile"):
            digest.update(name.encode() + b"\x00" + path.read_bytes() + b"\x00")
    return digest.hexdigest()


def manifest(config, lab, kind, phase, *, live=False):
    packages = {}
    for name in ("scikit-learn", "numpy", "pydantic", "locust", "langgraph", "matplotlib"):
        try:
            packages[name] = version(name)
        except PackageNotFoundError:
            packages[name] = None
    tools = {"python": platform.python_version(), **packages}
    if live:
        for name, argv in {"docker": ["docker", "--version"], "tc": ["tc", "-V"],
            "clang": [config.clang, "--version"], "containerlab": ["containerlab", "version"],
            "chrony": ["chronyc", "--version"], "conntrack": ["conntrack", "-V"]}.items():
            tools[name] = probe(argv)
    return {"schema_version": 1, "data_kind": kind, "phase": phase,
        "git_commit": probe(["git", "rev-parse", "HEAD"]),
        "git_dirty": bool(probe(["git", "status", "--porcelain"])),
        "code_sha256": code_digest(),
        "config_sha256": config.digest(), "config": config.model_dump(),
        "lab_sha256": sha256(Path(config.harness.lab_config).read_bytes()).hexdigest(),
        "seed": config.harness.seed, "kernel": platform.release(), "tools": tools,
        "host_start": host_snapshot(lab["name"], live), "development": config.development,
        "latency_valid": False, "achieved_http_rps": None, "connection_events_per_second": None,
        "detector_threshold": None, "status": "started"}
