"""Join telemetry to independently recorded attempts; unmatched stays unknown."""
from datetime import datetime
import json
from pathlib import Path


def read_labels(path):
    with Path(path).open() as handle:
        for line in handle:
            yield json.loads(line)


def matches(event, label, tolerance_seconds=0.005):
    synthetic = label.get("data_kind") == "synthetic"
    if synthetic != (event.source == "simulator"):
        return False
    if label.get("event_id"):
        return event.stable_id() == label["event_id"]
    if label.get("kind") in {"restart", "replica"} or not label.get("end"):
        return False
    if event.protocol != label.get("protocol", "tcp"):
        return False
    if (event.src_ip, event.dst_ip) != (label.get("source_ip"), label.get("destination_ip")):
        return False
    if label.get("source_port") is not None and event.src_port != label["source_port"]:
        return False
    if label.get("source_container_id") and event.src_container_id != label["source_container_id"]:
        return False
    if label.get("target_container_id") and event.dst_container_id != label["target_container_id"]:
        return False
    if label.get("port_range"):
        if not label["port_range"][0] <= event.dst_port <= label["port_range"][1]:
            return False
    elif event.dst_port != label.get("destination_port"):
        return False
    if not event.timestamp_wall.tzinfo:
        return False
    start = datetime.fromisoformat(label["start"]["wall"]).timestamp()
    end = datetime.fromisoformat(label["end"]["wall"]).timestamp()
    return start - tolerance_seconds <= event.timestamp_wall.timestamp() <= end + tolerance_seconds


def classify(event, labels):
    found = [label for label in labels if matches(event, label)]
    values = {label["malicious_connection"] for label in found}
    return {"event_id": event.stable_id(), "phases": sorted({label["phase_id"] for label in found}),
            "malicious_connection": next(iter(values)) if len(values) == 1 else None,
            "ambiguous": len(values) > 1}
