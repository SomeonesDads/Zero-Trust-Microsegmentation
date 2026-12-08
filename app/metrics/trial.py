"""Evaluate one M7 trial without creating truth from missing telemetry."""
from collections import Counter, defaultdict
import csv
import json
import math
from pathlib import Path

from app.metrics.io import records, read_json, stream, wall
from app.metrics.resources import summarize_samples
from app.metrics.statistics import confusion, ratio
from app.metrics.truth import TruthIndex, label_edges
from app.models import NetworkEvent


def valid_clock(report):
    if report.get("latency_valid") is not True:
        return False
    hosts = report.get("hosts", {})
    offsets = [hosts.get(host, {}).get("clock", {}).get("absolute_offset_ms") for host in ("host1", "host2")]
    bound = report.get("pair_offset_bound_ms")
    return (all(isinstance(value, (int, float)) and math.isfinite(value) for value in offsets) and
        isinstance(bound, (int, float)) and math.isfinite(bound) and 0 <= bound <= 5 and
        sum(abs(value) for value in offsets) <= 5 and
        all(hosts.get(host, {}).get("clock", {}).get("latency_valid") is True for host in ("host1", "host2")))


def create_tables(db):
    db.executescript('''
        CREATE TABLE samples(trial TEXT, event_id TEXT, truth INTEGER, prediction INTEGER,
            score REAL, edge TEXT, PRIMARY KEY(trial,event_id));
        CREATE INDEX scored_samples ON samples(trial,score);
        CREATE TABLE predictions(event_id TEXT PRIMARY KEY, prediction INTEGER, score REAL, status TEXT);
        CREATE TABLE labeled_events(event_id TEXT PRIMARY KEY, truth INTEGER, mono REAL, wall REAL,
            src_ip TEXT, dst_ip TEXT, port INTEGER, src_id TEXT, dst_id TEXT);
        CREATE TABLE seen_events(event_id TEXT PRIMARY KEY);
    ''')


def predictions(db, pipeline, path, variant, expected_threshold):
    count = 0
    paths = stream(pipeline, "scores") if variant in {"adaptive", "siem-emulated"} else (
        stream(pipeline, "static-decisions") if (pipeline / "static-decisions.jsonl").exists()
        else records(path / "static-decisions.jsonl"))
    if variant == "suricata":
        return 0
    for row in paths:
        if variant in {"adaptive", "siem-emulated"}:
            score = row.get("score")
            status = row.get("status", "scored")
            threshold = row.get("threshold", expected_threshold)
            if score is not None and not math.isfinite(score):
                raise ValueError("nonfinite detector score")
            if score is not None and (threshold is None or not math.isfinite(threshold) or threshold != expected_threshold):
                raise ValueError("score threshold disagrees with the run manifest")
            prediction = int(score > threshold) if score is not None and status == "scored" else None
        else:
            score, status = None, "fixed_policy"
            if "would_permit" in row:
                prediction = int(not row["would_permit"])
            elif row.get("policy_verdict") in {"allow", "deny"}:
                prediction = int(row["policy_verdict"] == "deny")
            else:
                raise ValueError("invalid static policy verdict")
        previous = db.execute("SELECT prediction,score,status FROM predictions WHERE event_id=?", (row["event_id"],)).fetchone()
        value = (prediction, score, status)
        if previous is not None and tuple(previous) != value:
            value = (None, None, "conflicting_predictions")
        db.execute("INSERT OR REPLACE INTO predictions VALUES(?,?,?,?)", (row["event_id"], *value))
        count += 1
    return count


def finding_event(row):
    stamp = row.get("indicator_timestamp")
    if not stamp or not row.get("src_ip") or not row.get("dst_ip") or not row.get("dst_port"):
        return None
    from datetime import datetime, timezone
    return NetworkEvent(timestamp_mono=row.get("timestamp_mono") or 0,
        timestamp_wall=datetime.fromtimestamp(wall(stamp), timezone.utc),
        src_container=row.get("src_container") or "external", src_service=row.get("source") or "unknown",
        dst_container=row.get("dst_container") or "unknown", dst_service=row.get("destination") or "unknown",
        src_ip=row["src_ip"], dst_ip=row["dst_ip"], src_port=row.get("src_port") or 0,
        dst_port=row["dst_port"], protocol=row.get("protocol", "tcp"), source="ebpf",
        src_container_id=row.get("src_container_id"), dst_container_id=row.get("dst_container_id"))


def containment(path, info, db, labels, eligible):
    attack_labels = [label for label in labels if label.get("attack") and
        (label.get("malicious_connection") or label.get("application_indicator")) and label.get("start")]
    start = min((wall(label["start"]["wall"]) for label in attack_labels), default=None)
    applicable = any(label.get("malicious_connection") for label in labels) and info["comparison"] != "static"
    result = {"attack_start_wall": start, "applicable": applicable, "verified": False,
        "attack_to_verified_seconds": None, "detection_to_verified_seconds": None,
        "indicator_to_detection_seconds": None, "detection_to_policy_seconds": None,
        "policy_to_enforcement_seconds": None, "enforcement_to_verified_seconds": None,
        "follow_up_seconds": None, "censored": False, "rejected_verified_records": 0}
    if not eligible or not applicable or start is None:
        result["reason"] = "latency requires an eligible real attack and adaptive verified containment; static preflight is not MTTC"
        return result
    end = wall(info.get("observation_end", {}).get("wall"))
    if end is not None and end >= start:
        result.update(follow_up_seconds=end - start, censored=True)
    audits = defaultdict(dict)
    verified_candidates = []
    policies = {row["policy_id"]: row for row in stream(path / "pipeline", "policies")}
    findings = {row.get("event_id"): row for row in stream(path / "pipeline", "findings")
        if row.get("evidence_layer", "connection") == "connection"}
    for row in stream(path / "pipeline", "audit"):
        transitions = audits[row["policy_id"]]
        transitions.setdefault(row["transition"], row)
        if row["transition"] != "verified":
            continue
        evidence = row.get("verification", {})
        trigger = row.get("trigger", {})
        linked = db.execute("SELECT truth,mono,wall,src_ip,dst_ip,port,src_id,dst_id FROM labeled_events WHERE event_id=?", (trigger.get("event_id"),)).fetchone()
        policy, found = policies.get(row["policy_id"]), findings.get(trigger.get("event_id"))
        if not linked or linked[0] != 1 or row.get("backend") != "tc-ebpf" or row.get("mode") == "dry-run" or not all(
            evidence.get(key) is True for key in ("filters_attached", "blocked_probe", "target_healthy", "benign_probe")):
            result["rejected_verified_records"] += 1
            continue
        if (not policy or not found or tuple(policy.get(key) for key in ("src_ip", "dst_ip", "port")) != tuple(linked[3:6])
            or policy.get("src_container_id") != linked[6] or policy.get("dst_container_id") != linked[7]
            or policy.get("action") != "drop" or not all(key in transitions for key in ("proposed", "validated", "approved", "applied"))):
            result["rejected_verified_records"] += 1
            continue
        stamp = wall(row["timestamp"])
        if stamp < start or (end is not None and stamp > end):
            result["rejected_verified_records"] += 1
            continue
        detected = trigger.get("detected_mono")
        proposed, applied = transitions.get("proposed", {}), transitions.get("applied", {})
        times = [detected, proposed.get("timestamp_mono"), applied.get("timestamp_mono"), row.get("timestamp_mono")]
        indicator = trigger.get("indicator_mono")
        if any(value is None or not math.isfinite(value) for value in times) or any(b < a for a, b in zip(times, times[1:])):
            result["rejected_verified_records"] += 1
            continue
        if indicator is not None:
            indicator_lag = detected - indicator
        elif trigger.get("detected_wall") and trigger.get("indicator_wall"):
            indicator_lag = wall(trigger["detected_wall"]) - wall(trigger["indicator_wall"])
        else:
            indicator_lag = None
        if indicator_lag is None or indicator_lag < 0:
            result["rejected_verified_records"] += 1
            continue
        verified_candidates.append({"policy_id": row["policy_id"], "attack_to_verified_seconds": stamp - start,
            "detection_to_verified_seconds": times[3] - detected,
            "indicator_to_detection_seconds": indicator_lag,
            "detection_to_policy_seconds": times[1] - detected,
            "policy_to_enforcement_seconds": times[2] - times[1],
            "enforcement_to_verified_seconds": times[3] - times[2], "verified_wall": stamp})
    if verified_candidates:
        result.update(min(verified_candidates, key=lambda row: row["attack_to_verified_seconds"]))
        result.update(verified=True, censored=False)
    return result


def telemetry_loss(info):
    health = info.get("telemetry", {})
    bpf = health.get("ebpf", {})
    attempted, received = bpf.get("attempted"), bpf.get("received")
    return {"bpf_attempted": attempted, "bpf_received": received,
        "submit_failed": bpf.get("submit_failed"), "perf_lost": bpf.get("perf_lost"),
        "entry_map_failed": bpf.get("entry_map_failed"),
        "submit_loss_rate": ratio(bpf.get("submit_failed", 0), attempted) if attempted is not None else None,
        "perf_loss_rate": ratio(bpf.get("perf_lost", 0), received + bpf.get("perf_lost", 0)) if received is not None else None,
        "queue_dropped": health.get("queue_dropped"), "conntrack_records": health.get("conntrack_records"),
        "conntrack_overruns": health.get("conntrack_overruns"),
        "analysis_queue_dropped": info.get("pipeline", {}).get("analysis_queue_dropped"),
        "shipping_dropped": info.get("shipping", {}).get("shipping_dropped"),
        "note": "counters describe different pipeline stages; do not add submit_failed and perf_lost"}


def locust_metrics(path, info, mitigation):
    load = info.get("load", {})
    result = {"requested_http_rps": info.get("requested_http_rps"), "achieved_http_rps": info.get("achieved_http_rps"),
        "requests": load.get("requests"), "failures": load.get("failures"),
        "failure_rate": ratio(load.get("failures", 0), load.get("requests")) if load.get("requests") is not None else None,
        "connection_events_per_second": info.get("connection_events_per_second"),
        "mitigation_window_failures": None,
        "scope": "benign shopping session; HTTP failures are observed, not proof that tc caused a drop"}
    history = path / "load" / "stats_history.csv"
    # Use observed cumulative counters bracketing the intervention; never
    # interpolate a sliding-window rate into an exact failure count.
    if history.exists() and mitigation.get("verified_wall") is not None:
        times = [row for row in stream(path / "pipeline", "audit") if row.get("policy_id") == mitigation.get("policy_id")
            and row.get("transition") == "applied"]
        start = wall(times[0]["timestamp"]) if times else None
        end = wall(info.get("observation_end", {}).get("wall"))
        if start is not None and end is not None:
            with history.open(newline="") as handle:
                rows = [row for row in csv.DictReader(handle) if row.get("Name") == "Aggregated"]
            before = [row for row in rows if float(row["Timestamp"]) <= start]
            after = [row for row in rows if float(row["Timestamp"]) >= end]
            if before and after:
                first, last = max(before, key=lambda row: float(row["Timestamp"])), min(after, key=lambda row: float(row["Timestamp"]))
                delta = int(last["Total Failure Count"]) - int(first["Total Failure Count"])
                if delta >= 0:
                    result.update(mitigation_window_failures=delta,
                        mitigation_window_bounds=[float(first["Timestamp"]), float(last["Timestamp"])],
                        mitigation_window_scope="CSV sampling interval encloses intervention through observation end")
    return result


def evaluate_trial(path, info, db, trial_key):
    db.execute("DELETE FROM predictions")
    db.execute("DELETE FROM labeled_events")
    db.execute("DELETE FROM seen_events")
    labels = list(records(path / "attacks" / "labels.jsonl"))
    synthetic = info["data_kind"] == "synthetic"
    for label in labels:
        if label.get("data_kind") != ("synthetic" if synthetic else "real-lab"):
            raise ValueError("synthetic/real ground truth cannot be mixed")
    if info.get("synthetic_background", {}).get("malicious") is False and synthetic:
        for row in records(path / "background-events.jsonl"):
            event = NetworkEvent.model_validate(row)
            labels.append({"event_id": event.stable_id(), "data_kind": "synthetic",
                "malicious_connection": False, "phase_id": "declared-synthetic-background",
                "source_ip": event.src_ip, "destination_ip": event.dst_ip,
                "destination_port": event.dst_port, "protocol": event.protocol})
    truth = TruthIndex(labels)
    positive_edges, negative_edges = label_edges(labels)
    findings = list(stream(path / "pipeline", "findings"))
    ids_labels, app_indicators = set(), 0
    for found in findings:
        if found.get("evidence_layer") == "application" or found.get("features", {}).get("signature_id") == 7700004:
            app_indicators += 1
            continue
        candidate = finding_event(found)
        if info["comparison"] == "suricata" and candidate:
            ids_labels.update(truth.lookup(candidate)["labels"])
    source = path / "events.jsonl" if not synthetic else path / "attacks" / "events.jsonl"
    exclusions = []
    if info.get("status") != "completed":
        exclusions.append("workflow_incomplete")
    if not source.exists():
        exclusions.append("connection_capture_missing")
    if not labels:
        exclusions.append("ground_truth_missing")
    if synthetic and info["comparison"] == "suricata":
        exclusions.append("suricata_engine_not_executed")
    if info["comparison"] == "suricata" and any(finding_event(row) is None for row in findings
        if row.get("evidence_layer", "connection") == "connection"):
        exclusions.append("ids_alert_join_metadata_missing")
    if not synthetic:
        if info.get("measurement_eligible") is not True:
            exclusions.append("manifest_measurement_ineligible")
        if not all(valid_clock(info.get(key, {})) for key in ("clock_start", "clock_end")) or info.get("latency_valid") is not True:
            exclusions.append("invalid_or_missing_clocks")
        if info.get("telemetry_complete") is not True:
            exclusions.append("telemetry_incomplete")
        loss = telemetry_loss(info)
        if any(loss.get(key) for key in ("submit_failed", "perf_lost", "entry_map_failed", "queue_dropped", "conntrack_overruns",
            "analysis_queue_dropped", "shipping_dropped")) or any(info.get("pipeline_rotations", {}).values()):
            exclusions.append("observed_telemetry_loss")
    prediction_records = predictions(db, path / "pipeline", path, info["comparison"], info.get("detector_threshold"))
    counts = Counter()
    predicted_positive_edges, observed_edges, ambiguous_edges, observed_positive = set(), set(), set(), set()
    paths = [source] + ([path / "background-events.jsonl"] if synthetic else [])
    for file in paths:
        for row in records(file):
            event = NetworkEvent.model_validate(row)
            if (event.source == "simulator") != synthetic:
                raise ValueError("capture mixes real and synthetic sources")
            if not event.counts_as_connection:
                continue
            identifier = event.stable_id()
            if db.execute("SELECT 1 FROM seen_events WHERE event_id=?", (identifier,)).fetchone():
                counts["duplicates"] += 1
                continue
            db.execute("INSERT INTO seen_events VALUES(?)", (identifier,))
            counts["connections"] += 1
            hit = truth.lookup(event)
            if hit["truth"] is None:
                counts["ambiguous" if hit["ambiguous"] else "unknown"] += 1
                if hit["ambiguous"]:
                    ambiguous_edges.add((event.src_ip, event.dst_ip, event.dst_port, event.protocol))
                predicted = db.execute("SELECT prediction FROM predictions WHERE event_id=?", (identifier,)).fetchone()
                if predicted and predicted[0] == 1:
                    counts["unlabeled_positive_predictions"] += 1
                continue
            edge = (event.src_ip, event.dst_ip, event.dst_port, event.protocol)
            observed_edges.add(edge)
            if hit["truth"]:
                observed_positive.add(edge)
            db.execute("INSERT INTO labeled_events VALUES(?,?,?,?,?,?,?,?,?)", (identifier, int(hit["truth"]), event.timestamp_mono, event.timestamp_wall.timestamp(),
                event.src_ip, event.dst_ip, event.dst_port, event.src_container_id, event.dst_container_id))
            if info["comparison"] == "suricata" and not synthetic:
                prediction, score, status = int(bool(set(hit["labels"]) & ids_labels)), None, "signature"
            else:
                predicted = db.execute("SELECT prediction,score,status FROM predictions WHERE event_id=?", (identifier,)).fetchone()
                prediction, score, status = predicted if predicted is not None else (None, None, "no_prediction")
            counts["labeled_connections"] += 1
            if prediction is None:
                counts["unscored"] += 1
                continue
            counts["tp" if hit["truth"] and prediction else "fn" if hit["truth"] else "fp" if prediction else "tn"] += 1
            if prediction:
                predicted_positive_edges.add(edge)
            db.execute("INSERT INTO samples VALUES(?,?,?,?,?,?)", (trial_key, identifier, int(hit["truth"]), prediction, score, json.dumps(edge)))
    if not counts["connections"] and source.exists():
        exclusions.append("empty_connection_capture")
    if info["comparison"] != "suricata" and not prediction_records:
        exclusions.append("predictions_missing")
    ambiguous_only = ambiguous_edges - observed_positive
    positive_edges -= ambiguous_only
    negative_edges -= ambiguous_only
    edge_tp = len(predicted_positive_edges & positive_edges)
    edge_fp = len(predicted_positive_edges & negative_edges)
    edges = {"tp": edge_tp, "fp": edge_fp, "fn": len(positive_edges - predicted_positive_edges),
        "precision": ratio(edge_tp, edge_tp + edge_fp), "recall": ratio(edge_tp, len(positive_edges)),
        "observed_edge_recall": ratio(edge_tp, len(positive_edges & observed_edges)),
        "ground_truth_positive_edges": len(positive_edges), "observed_positive_edges": len(positive_edges & observed_edges),
        "unobserved_positive_edges": len(positive_edges - observed_edges),
        "ambiguous_observed_edges_excluded": len(ambiguous_only),
        "scope": "IPv4/TCP source-IP/destination-IP/port edges ever labeled malicious in the trial; recall includes unobserved labeled attempts"}
    eligible = not exclusions
    if info["comparison"] == "suricata" and not synthetic:
        for found in findings:
            candidate = finding_event(found)
            if candidate and found.get("evidence_layer", "connection") == "connection":
                matched = truth.lookup(candidate)
                if matched["truth"] is not None:
                    db.execute("INSERT OR REPLACE INTO labeled_events VALUES(?,?,?,?,?,?,?,?,?)", (found["event_id"],
                        int(matched["truth"]), found.get("timestamp_mono"), candidate.timestamp_wall.timestamp(), candidate.src_ip,
                        candidate.dst_ip, candidate.dst_port, candidate.src_container_id, candidate.dst_container_id))
    timing = containment(path, info, db, labels, eligible and not synthetic)
    resource_path = path / "resources.jsonl"
    if not resource_path.exists():
        resource_path = path / "pipeline" / "resources.jsonl"
    resources = summarize_samples(records(resource_path))
    resources["agents"] = info.get("agent_resources")
    summary = path / "pipeline" / "summary.json"
    if resources["agents"] is None and summary.exists():
        resources["agents"] = read_json(summary).get("agent_resources")
    return {"id": trial_key, "condition": info["condition"], "data_kind": info["data_kind"],
        "classification_eligible": eligible, "latency_eligible": eligible and not synthetic,
        "exclusions": exclusions, "counts": dict(counts),
        "detection": confusion(**{key: counts[key] for key in ("tp", "fp", "tn", "fn")}), "edges": edges,
        "application_indicators": app_indicators, "containment": timing,
        "load": locust_metrics(path, info, timing) if not synthetic else {
            "requested_http_rps": info.get("requested_http_rps"), "achieved_http_rps": None, "requests": None,
            "failures": None, "failure_rate": None, "connection_events_per_second": None, "mitigation_window_failures": None},
        "telemetry_loss": telemetry_loss(info) if not synthetic else {}, "resources": resources,
        "resource_scope": "local synthetic execution" if synthetic else "sampled live Host 1 processes",
        "orchestrator": info.get("orchestrator", "asyncio"), "development": info.get("development", False)}
