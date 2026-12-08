"""Measure existing agents in isolated dry-run replay processes, separate from live runs."""
import argparse
from hashlib import sha256
import json
from importlib.metadata import version
from pathlib import Path
import platform
import subprocess
import sys

from app.experiments.harness import write_json
from app.experiments.manifest import code_digest
from app.metrics.io import read_json


def profile(capture, model, output, *, max_events=2000, timeout=3600):
    capture, model, output = Path(capture).resolve(), Path(model).resolve(), Path(output).resolve()
    if platform.system() not in {"Linux", "Darwin"}:
        raise RuntimeError("isolated RSS profiling requires Linux or macOS resource counters")
    if not 1 <= max_events <= 10000000 or not 1 <= timeout <= 86400:
        raise ValueError("invalid profile budget")
    if not capture.exists() or not model.is_file():
        raise ValueError("capture and trained JSON model are required")
    if capture == output or (capture.is_dir() and capture in output.parents):
        raise ValueError("profile output must be separate from its capture")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    report = {"schema_version": 1, "data_kind": "replay-profile", "status": "started",
        "code_sha256": code_digest(), "capture": str(capture), "model_sha256": sha256(model.read_bytes()).hexdigest(),
        "max_events": max_events, "enforcement_mode": "dry-run", "agents": {},
        "scope": "isolated sequential replay processes; not live kernel enforcement or simultaneous total RSS"}
    report["versions"] = {"python": platform.python_version(), "kernel": platform.release(),
        **{name: version(name) for name in ("numpy", "scikit-learn", "pydantic")}}
    write_json(output / "profile.json", report)
    try:
        from app.metrics.analysis import fingerprint
        paths = sorted(capture.glob("events*.jsonl")) if capture.is_dir() else [capture]
        report["capture_files"] = [fingerprint(path) for path in paths]
        for role in ("observer", "threat_analysis", "enforcement"):
            args = [sys.executable, "-m", "app.metrics.profile_worker", "--agent", role,
                "--capture", str(capture), "--model", str(model), "--output", str(output / (role + ".json")),
                "--findings", str(output / "findings.jsonl"), "--max-events", str(max_events)]
            result = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
            if result.returncode:
                raise RuntimeError("isolated replay agent failed: " + role)
            report["agents"][role] = read_json(output / (role + ".json"))
        report["total_work_cpu_seconds"] = sum(row["cpu_seconds"] for row in report["agents"].values())
        sources = set(report["agents"]["observer"]["sources"])
        report["capture_kind"] = "synthetic" if sources == {"simulator"} else "real-capture"
        report["sum_isolated_peak_rss_bytes"] = sum(row["peak_rss_bytes"] for row in report["agents"].values())
        report["status"] = "completed"
        for artifact in report["capture_files"]:
            stat = Path(artifact["path"]).stat()
            if (stat.st_size, stat.st_mtime_ns) != (artifact["bytes"], artifact["mtime_ns"]):
                raise ValueError("capture changed while profiling")
    except BaseException as error:
        report.update(status="failed", error_type=type(error).__name__)
        raise
    finally:
        write_json(output / "profile.json", report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-events", type=int, default=2000)
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args(argv)
    try:
        result = profile(args.capture, args.model, args.output, max_events=args.max_events, timeout=args.timeout)
        print(json.dumps(result))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print(f"profiling stopped: {type(error).__name__}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
