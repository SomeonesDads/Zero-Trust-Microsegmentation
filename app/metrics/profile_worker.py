"""One isolated replay agent. This worker has no real enforcement configuration."""
import argparse
import json
from pathlib import Path
import resource
import sys
import time


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--agent", choices=("observer", "threat_analysis", "enforcement"), required=True)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--findings", type=Path, required=True)
    parser.add_argument("--max-events", type=int, required=True)
    args = parser.parse_args(argv)
    from app.storage import read_events
    from app.experiments.harness import write_json
    if args.agent == "observer":
        from app.agents.graph_observer import GraphObserver
        agent = GraphObserver()
    elif args.agent == "threat_analysis":
        from app.detection.isolation_forest import IsolationForestDetector
        agent = IsolationForestDetector.load(args.model)
    else:
        from app.policies.enforcement import DryRunEnforcer
        agent = DryRunEnforcer("dry-run")
    started, cpu_started = time.monotonic(), time.process_time()
    count = read = 0
    sources = set()
    if args.agent == "enforcement":
        from app.metrics.io import records
        from app.models import Finding
        for row in records(args.findings):
            read += 1
            found = Finding.model_validate(row)
            if found.attribution == "resolved" and found.evidence_layer == "connection":
                agent.propose(found)
                count += 1
        agent.close()
    else:
        from itertools import islice
        with args.findings.open("w" if args.agent == "threat_analysis" else "a") as handle:
            for event in islice(read_events(args.capture), args.max_events):
                read += 1
                sources.add(event.source)
                if args.agent == "observer":
                    agent.observe(event)
                    count += 1
                elif event.counts_as_connection:
                    found = agent.observe(event)
                    count += 1
                    if found:
                        handle.write(found.model_dump_json() + "\n")
    cpu = time.process_time() - cpu_started
    if args.agent == "observer" and not read:
        raise ValueError("profile capture is empty")
    elapsed = time.monotonic() - started
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
    if "simulator" in sources and len(sources) > 1:
        raise ValueError("profile capture cannot mix synthetic and real events")
    result = {"agent": args.agent, "processed": count, "records_read": read,
        "cpu_seconds": cpu, "elapsed_seconds": elapsed,
        "cpu_percent_one_core": cpu / elapsed * 100 if elapsed else None,
        "peak_rss_bytes": rss, "sources": sorted(sources), "enforcement_mode": "dry-run",
        "cpu_scope": "work loop including input parsing; excludes import/model reconstruction",
        "memory_scope": "isolated process high-water RSS including runtime, model and agent state"}
    write_json(args.output, result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
