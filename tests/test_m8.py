"""M8 scientific denominators, correlation, actual LangGraph parity and exports."""
import asyncio
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import sqlite3
import time

from httpx import ASGITransport, AsyncClient
import pytest

from app.detection.isolation_forest import IsolationForestDetector
from app.experiments.harness import write_json
from app.experiments.suricata import finding as signature_finding
from app.main import build_app
from app.metrics.analysis import analyze, main as analyze_cli
from app.metrics.io import read_json, wall
from app.metrics.profile import profile
from app.metrics.resources import StageMeter, process_sample, summarize_samples
from app.metrics.statistics import bootstrap_mean, confusion, containment_curve, roc_from_groups
from app.metrics.trial import create_tables, evaluate_trial
from app.metrics.truth import TruthIndex
from app.models import Finding, NetworkEvent
from app.orchestration.asyncio_orchestrator import Orchestrator
from app.orchestration.langgraph_adapter import LangGraphOrchestrator
from app.policies.enforcement import DryRunEnforcer, EnforcementBackend
from app.telemetry.identity import ContainerIdentity, IdentityRegistry
from app.telemetry.simulator import SimulatorSource, baseline_events, synthetic_events

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def iso(seconds):
    return (BASE + timedelta(seconds=seconds)).isoformat()


def jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(row, allow_nan=False) + "\n" for row in rows))


def connection(identifier, *, moment=10, source="ebpf", port=6379, sport=45000, dst="10.77.30.41"):
    return NetworkEvent(event_id=identifier, timestamp_mono=moment, timestamp_wall=BASE + timedelta(seconds=moment),
        src_container="web-1", src_service="web", dst_container="redis-1", dst_service="redis",
        src_ip="10.77.30.111", dst_ip=dst, src_port=sport, dst_port=port, source=source,
        src_container_id="web@generation", dst_container_id="redis@generation")


def label(event, malicious, *, phase="A13.1", start=None, end=None):
    return dict(data_kind="synthetic" if event.source == "simulator" else "real-lab", phase_id=phase,
        kind="connect", scenario_id="A13", attack=malicious, malicious_connection=malicious,
        source_ip=event.src_ip, destination_ip=event.dst_ip, source_port=event.src_port, destination_port=event.dst_port,
        source_container_id=event.src_container_id, target_container_id=event.dst_container_id,
        start=dict(wall=iso(event.timestamp_mono - 1 if start is None else start)),
        end=dict(wall=iso(event.timestamp_mono + 1 if end is None else end)))


def mini_trial(root, *, repetition=0, variant="adaptive", synthetic=False, verified=True, fp=False):
    identifier = f"A13-0100-{repetition:03}-{variant}"
    path = root / identifier
    path.mkdir(parents=True)
    source = "simulator" if synthetic else "ebpf"
    events = [connection("evil", source=source), connection("normal", moment=11, source=source, port=8080, sport=45001),
        connection("unknown", moment=12, source=source, port=6378, sport=45002),
        connection("ambiguous", moment=13, source=source, port=6377, sport=45003),
        connection("warmup", moment=14, source=source, port=8081, sport=45004)]
    labels = [label(events[0], True, start=9, end=11), label(events[1], False),
        label(events[3], True), label(events[3], False, phase="N01.conflicting"), label(events[4], False)]
    row = dict(id=identifier, scenario="A13", requested_http_rps=100, repetition=repetition, seed=7 + repetition, variant=variant)
    clock = dict(latency_valid=True, pair_offset_bound_ms=.5, hosts={name: dict(clock=dict(latency_valid=True, absolute_offset_ms=.25))
        for name in ("host1", "host2")})
    info = dict(schema_version=1, phase="trial", status="completed", data_kind="synthetic" if synthetic else "real-testbed",
        condition=row, comparison=variant, requested_http_rps=100, seed=7 + repetition, config_sha256="config",
        model_sha256="model", lab_sha256="lab", code_sha256="code", orchestrator="asyncio", development=False,
        detector_threshold=.5, clock_start=clock, clock_end=json.loads(json.dumps(clock)), latency_valid=True,
        measurement_eligible=True, telemetry_complete=True, pipeline_rotations={},
        observation_end=dict(wall=iso(30), mono=30), achieved_http_rps=93,
        load=dict(requests=1000, failures=3), connection_events_per_second=5,
        telemetry=dict(ebpf=dict(attempted=5, received=5, submit_failed=0, perf_lost=0, entry_map_failed=0),
            queue_dropped=0, conntrack_records=5, conntrack_overruns=0), pipeline=dict(analysis_queue_dropped=0))
    if synthetic:
        for event, truth in zip([events[0], events[1], events[3], events[3], events[4]], labels):
            truth["event_id"] = event.stable_id()
    write_json(path / "manifest.json", info)
    jsonl(path / "attacks/labels.jsonl", labels)
    jsonl(path / ("attacks/events.jsonl" if synthetic else "events.jsonl"), [event.model_dump(mode="json") for event in events + [events[0]]])
    scores = [dict(event_id=e.stable_id(), score=.9 if i == 0 or (i == 1 and fp) else .2 if i == 1 else .8,
        threshold=.5, status="scored") for i, e in enumerate(events[:4])]
    scores.append(dict(event_id="warmup", score=None, threshold=.5, status="warmup"))
    jsonl(path / "pipeline/scores.jsonl", scores)
    found = Finding(timestamp=BASE + timedelta(seconds=12), detected_mono=12, timestamp_mono=10,
        indicator_timestamp=BASE + timedelta(seconds=10), source="web", destination="redis", score=.9,
        features={}, explanation="test evidence", event_id="evil", src_container="web-1", dst_container="redis-1",
        src_container_id=events[0].src_container_id, dst_container_id=events[0].dst_container_id,
        src_ip=events[0].src_ip, dst_ip=events[0].dst_ip, src_port=45000, dst_port=6379)
    jsonl(path / "pipeline/findings.jsonl", [found.model_dump(mode="json")])
    policy = dict(policy_id="policy", src_ip=events[0].src_ip, dst_ip=events[0].dst_ip, port=6379,
        src_container_id=events[0].src_container_id, dst_container_id=events[0].dst_container_id, action="drop")
    jsonl(path / "pipeline/policies.jsonl", [policy])
    trigger = dict(event_id="evil", detected_wall=iso(12), detected_mono=12, indicator_mono=10, indicator_wall=iso(10))
    audits = [dict(policy_id="policy", transition=stage, timestamp=iso(moment), timestamp_mono=moment,
        mode="auto-approve", backend="tc-ebpf", trigger=trigger,
        verification=dict(filters_attached=True, blocked_probe=True, target_healthy=True, benign_probe=True))
        for stage, moment in [("proposed", 12.2), ("validated", 12.3), ("approved", 12.4), ("applied", 12.5), ("verified", 13)]] if verified else []
    jsonl(path / "pipeline/audit.jsonl", audits)
    if variant == "static":
        jsonl(path / "pipeline/static-decisions.jsonl", [dict(event_id=e.stable_id(), policy_verdict="deny" if i == 0 else "allow") for i, e in enumerate(events)])
    return path, info, events, labels


def matrix(root, rows, kind="real-testbed"):
    write_json(root / "matrix.json", dict(data_kind=kind, config_sha256="config", model_sha256="model", rows=rows))


def evaluate(path, info):
    with sqlite3.connect(":memory:") as db:
        create_tables(db)
        return evaluate_trial(path, info, db, "trial")


def test_confusion_denominators_and_undefined_empty_metrics():
    result = confusion(tp=3, fp=1, tn=4, fn=2)
    assert result["precision"] == .75 and result["recall"] == .6
    assert result["false_positive_rate"] == .2 and result["f1"] == pytest.approx(2 / 3)
    assert confusion()["precision"] is None and confusion()["false_positive_rate"] is None


def test_exact_roc_ties_single_class_and_bootstrap_reproducibility():
    result = roc_from_groups([(.9, 1, 0), (.8, 1, 1), (.2, 0, 1)])
    assert result["auc"] == pytest.approx(.875)
    assert result["points"][0]["threshold"] is None
    assert roc_from_groups([(.5, 1, 1)])["auc"] == .5
    assert roc_from_groups([(.5, 1, 0)])["auc"] is None
    assert bootstrap_mean([1, 2, 9], 7, 100) == bootstrap_mean([1, 2, 9], 7, 100)
    assert bootstrap_mean([1])["ci95"] is None
    assert bootstrap_mean([])["mean"] is None


def test_containment_curve_keeps_right_censored_attacks():
    curve = containment_curve([(1, True), (2, False), (3, True), (3, False)])
    assert curve["n"] == 4 and curve["censored"] == 2
    assert curve["points"][1]["cdf"] == .25
    assert curve["points"][-1]["cdf"] == pytest.approx(.625)
    with pytest.raises(ValueError):
        containment_curve([(-1, True)])


def test_indexed_truth_preserves_ambiguity_and_unknowns():
    item = connection("one")
    index = TruthIndex([label(item, True), label(item, False)])
    assert index.lookup(item)["ambiguous"] and index.lookup(item)["truth"] is None
    assert index.lookup(connection("two", sport=45002))["truth"] is None
    wide = label(item, True)
    wide.pop("source_port")
    wide["port_range"] = [1, 65535]
    assert TruthIndex([wide]).lookup(connection("x", port=60000))["truth"] is True


def test_metrics_join_excludes_unknown_ambiguous_duplicate_and_unscored(tmp_path):
    path, info, _, _ = mini_trial(tmp_path)
    result = evaluate(path, info)
    assert result["detection"]["tp"] == result["detection"]["tn"] == 1
    assert result["detection"]["fp"] == result["detection"]["fn"] == 0
    assert result["counts"]["unknown"] == result["counts"]["ambiguous"] == result["counts"]["duplicates"] == result["counts"]["unscored"] == 1
    assert result["counts"]["unlabeled_positive_predictions"] == 2
    assert result["edges"]["ambiguous_observed_edges_excluded"] == 1
    assert result["edges"]["recall"] == 1


def test_verified_containment_stage_times_require_correlated_actual_evidence(tmp_path):
    path, info, _, _ = mini_trial(tmp_path)
    result = evaluate(path, info)
    timing = result["containment"]
    assert timing["verified"] and timing["attack_to_verified_seconds"] == 4
    assert timing["detection_to_verified_seconds"] == 1
    assert timing["indicator_to_detection_seconds"] == 2
    assert timing["detection_to_policy_seconds"] == pytest.approx(.2)
    assert timing["policy_to_enforcement_seconds"] == pytest.approx(.3)
    assert timing["enforcement_to_verified_seconds"] == .5
    policies = list(__import__("app.metrics.io", fromlist=["records"]).records(path / "pipeline/policies.jsonl"))
    policies[0]["port"] = 9999
    jsonl(path / "pipeline/policies.jsonl", policies)
    invalid = evaluate(path, info)["containment"]
    assert not invalid["verified"] and invalid["censored"] and invalid["follow_up_seconds"] == 21


@pytest.mark.parametrize("change", ["clock", "loss", "incomplete", "dry-run", "wrong-truth", "no-probe"])
def test_invalid_runs_or_false_containment_cannot_produce_latencies(tmp_path, change):
    from app.metrics.io import records
    path, info, _, _ = mini_trial(tmp_path)
    if change == "clock":
        info["clock_end"]["latency_valid"] = False
    elif change == "loss":
        info["telemetry"]["ebpf"]["perf_lost"] = 1
    elif change == "incomplete":
        info["measurement_eligible"] = False
    else:
        audits = list(records(path / "pipeline/audit.jsonl"))
        if change == "dry-run":
            audits[-1]["mode"] = "dry-run"
        elif change == "wrong-truth":
            audits[-1]["trigger"]["event_id"] = "normal"
        else:
            audits[-1]["verification"]["target_healthy"] = False
        jsonl(path / "pipeline/audit.jsonl", audits)
    result = evaluate(path, info)
    assert not result["containment"]["verified"]
    assert result["containment"]["attack_to_verified_seconds"] is None


def test_synthetic_and_static_preflight_never_become_mttc(tmp_path):
    path, info, _, _ = mini_trial(tmp_path / "sim", synthetic=True)
    assert evaluate(path, info)["containment"]["attack_to_verified_seconds"] is None
    path, info, _, _ = mini_trial(tmp_path / "static", variant="static")
    info["static_verification"] = dict(blocked=True, verified_at=dict(wall=iso(1)))
    assert not evaluate(path, info)["containment"]["applicable"]


def test_ids_sql_indicator_is_separate_and_cannot_quarantine():
    registry = IdentityRegistry()
    registry.replace([ContainerIdentity("web@2025-01-01T00:00:00Z", "web-1", "web", 1, 1, None, ("10.77.20.11",)),
        ContainerIdentity("api@2025-01-01T00:00:00Z", "fixture-api", "fixture", 2, 2, None, ("10.77.20.210",))])
    row = dict(event_type="alert", timestamp="2026-01-01T00:00:00.123456789+0000", proto="TCP",
        src_ip="10.77.20.11", src_port=12345, dest_ip="10.77.20.210", dest_port=8080,
        alert=dict(signature_id=7700004, signature="SQLi indicator"))
    found = signature_finding(row, registry)
    assert found.evidence_layer == "application" and found.indicator_timestamp.tzinfo
    with pytest.raises(ValueError, match="application indicator"):
        DryRunEnforcer().propose(found)


def test_ids_eve_identity_joins_to_real_attempt_and_wall_indicator_time(tmp_path):
    from app.metrics.io import records
    path, info, _, _ = mini_trial(tmp_path, variant="suricata")
    found = next(records(path / "pipeline/findings.jsonl"))
    found.update(event_id="eve:123:time:7700005", timestamp_mono=None,
        features=dict(signature_id=7700005), evidence_layer="connection")
    jsonl(path / "pipeline/findings.jsonl", [found])
    audits = list(records(path / "pipeline/audit.jsonl"))
    for row in audits:
        row["trigger"].update(event_id=found["event_id"], indicator_mono=None)
    jsonl(path / "pipeline/audit.jsonl", audits)
    result = evaluate(path, info)
    assert result["containment"]["verified"] and result["containment"]["indicator_to_detection_seconds"] == 2
    assert result["detection"]["tp"] == 1 and result["detection"]["fp"] == 0
    found.update(evidence_layer="application", features=dict(signature_id=7700004))
    jsonl(path / "pipeline/findings.jsonl", [found])
    application = evaluate(path, info)
    assert application["application_indicators"] == 1
    assert not application["containment"]["verified"] and application["detection"]["tp"] == 0


def test_process_cpu_memory_identity_and_shared_stage_accounting(tmp_path):
    root = tmp_path / "proc"
    pid = root / "123"
    pid.mkdir(parents=True)
    fields = ["0"] * 22
    fields[0], fields[11], fields[12], fields[19], fields[21] = "R", "100", "50", "777", "25"
    (pid / "stat").write_text("123 (test with spaces) " + " ".join(fields))
    (pid / "smaps_rollup").write_text("Pss: 9 kB\n")
    sample = process_sample(123, "ebpf-collector", root)
    assert sample["cpu_seconds"] == 150 / os.sysconf("SC_CLK_TCK")
    assert sample["rss_bytes"] == 25 * os.sysconf("SC_PAGE_SIZE") and sample["pss_bytes"] == 9216
    report = summarize_samples([dict(timestamp_mono=1, processes=[sample]),
        dict(timestamp_mono=2, processes=[sample | {"cpu_seconds": sample["cpu_seconds"] + 2}]),
        dict(timestamp_mono=3, processes=[sample | {"start_ticks": 999, "cpu_seconds": 0}])])
    assert len(report["processes"]) == 2
    assert report["processes"][0]["mean_cpu_percent_one_core"] == 200
    assert report["processes"][1]["mean_cpu_percent_one_core"] is None
    meter = StageMeter()
    meter.call("observer", sum, range(1000))
    measured = meter.snapshot()["agents"]["observer"]
    assert measured["calls"] == 1 and measured["cpu_seconds"] >= 0 and measured["rss_bytes"] is None


@pytest.mark.asyncio
async def test_actual_langgraph_uses_same_agents_results_and_policy_lifecycle():
    events = synthetic_events(normal_count=80, anomalous_count=20)
    events.append(events[0])
    states = []
    for cls in (Orchestrator, LangGraphOrchestrator):
        detector = IsolationForestDetector()
        detector.fit_events(baseline_events())
        controller = cls(SimulatorSource(events), detector=detector)
        await controller.run()
        states.append(controller)
    left, right = states
    assert left.status == right.status == "completed"
    assert left.observer.snapshot() == right.observer.snapshot()
    assert left.observer.duplicates == right.observer.duplicates == 1
    assert [row.stable_id() for row in left.events] == [row.stable_id() for row in right.events]
    assert [(row["event_id"], row["score"]) for row in left.scores] == [(row["event_id"], row["score"]) for row in right.scores]
    assert list(left.enforcer.policies) == list(right.enforcer.policies)
    assert [(row["policy_id"], row["transition"]) for row in left.enforcer.audit] == [(row["policy_id"], row["transition"]) for row in right.enforcer.audit]
    assert right.stage_meter.snapshot()["agents"]["threat_analysis"]["calls"] > 0
    assert {"graph_observer", "threat_analysis", "enforcement"} <= set(right.workflow.nodes)


@pytest.mark.asyncio
async def test_langgraph_inference_remains_off_loop_and_ingest_reports_overflow():
    class Slow:
        def observe(self, event):
            time.sleep(.02)
            return None
    controller = LangGraphOrchestrator(SimulatorSource(baseline_events(count=60)), detector=Slow(), queue_size=1)
    await controller.run()
    assert controller.metrics["events_total"] == 60
    assert controller.metrics["analysis_queue_dropped"] > 0


@pytest.mark.asyncio
async def test_langgraph_runtime_config_and_read_only_experiment_summary_api(tmp_path):
    summary = tmp_path / "summary.json"
    write_json(summary, dict(data_kind="synthetic", trials_found=12))
    config = tmp_path / "runtime.json"
    write_json(config, dict(orchestrator="langgraph", experiment_results_path=str(summary)))
    application = build_app(config)
    assert isinstance(application.state.orchestrator, LangGraphOrchestrator)
    async with AsyncClient(transport=ASGITransport(app=application), base_url="http://test") as client:
        response = await client.get("/experiment-results")
        assert response.json()["summary"]["data_kind"] == "synthetic"
        assert (await client.get("/agent-status")).json()["orchestrator"] == "langgraph"
        summary.write_text("bad JSON")
        assert (await client.get("/experiment-results")).status_code == 503


def test_complete_analysis_exports_confidence_censoring_provenance_and_standalone_report(tmp_path):
    root = tmp_path / "sweep"
    first, one, _, _ = mini_trial(root, repetition=0)
    second, two, _, _ = mini_trial(root, repetition=1, verified=False, fp=True)
    matrix(root, [one["condition"], two["condition"]])
    output = tmp_path / "report"
    result = analyze([root], output, bootstrap=100)
    comparison = result["comparisons"][0]
    assert comparison["eligible_trials"] == 2 and comparison["contained_trials"] == 1
    assert comparison["mttc_seconds"] is None and comparison["contained_mean_seconds"]["mean"] == 4
    assert comparison["containment_cdf"]["censored"] == 1
    assert comparison["metrics"]["precision"]["ci95"] is not None
    assert result["roc"][0]["auc"] is not None
    assert result["summary"]["conditions_with_ten_eligible_trials"] == 0
    assert read_json(output / "manifest.json")["status"] == "completed"
    assert read_json(output / "provenance.json")[0]["sha256"]
    html = (output / "report.html").read_text()
    assert "data:image/png;base64," in html and "<script" not in html
    assert "censored" in html and "95% CI" in html
    for name in ("roc", "containment-cdf", "reaction-cdf", "memory", "cpu"):
        assert (output / (name + ".svg")).read_text().lstrip().startswith("<?xml")
        assert (output / (name + ".pdf")).read_bytes().startswith(b"%PDF")
    assert (output / "comparison.csv").read_text().startswith("cohort,scenario,")


def test_analyzer_rejects_mixed_kinds_duplicate_trials_hash_mismatch_and_output_in_input(tmp_path):
    real, synthetic = tmp_path / "real", tmp_path / "synthetic"
    path, info, _, _ = mini_trial(real)
    matrix(real, [info["condition"]])
    path, sim, _, _ = mini_trial(synthetic, synthetic=True)
    matrix(synthetic, [sim["condition"]], "synthetic")
    with pytest.raises(ValueError, match="separately"):
        analyze([real, synthetic], tmp_path / "mixed", bootstrap=100)
    assert not (tmp_path / "mixed").exists()
    with pytest.raises(ValueError, match="outside input"):
        analyze([real], real / "report", bootstrap=100)
    info["model_sha256"] = "changed"
    write_json(real / info["condition"]["id"] / "manifest.json", info)
    assert analyze_cli(["--sweep", str(real), "--output", str(tmp_path / "bad"), "--bootstrap", "100"]) == 1
    assert read_json(tmp_path / "bad/manifest.json")["status"] == "failed"


def test_three_isolated_replay_processes_measure_actual_agents_without_enforcement(tmp_path):
    model = IsolationForestDetector()
    model.fit_events(baseline_events(count=100))
    model.save(tmp_path / "model.json")
    jsonl(tmp_path / "capture.jsonl", [event.model_dump(mode="json") for event in synthetic_events(normal_count=100, anomalous_count=10)])
    result = profile(tmp_path / "capture.jsonl", tmp_path / "model.json", tmp_path / "profile", max_events=200)
    assert result["status"] == "completed" and result["data_kind"] == "replay-profile"
    assert set(result["agents"]) == {"observer", "threat_analysis", "enforcement"}
    for value in result["agents"].values():
        assert value["peak_rss_bytes"] > 0 and value["cpu_seconds"] >= 0
        assert value["enforcement_mode"] == "dry-run"
    assert result["agents"]["observer"]["processed"] == 110
    assert result["total_work_cpu_seconds"] == sum(row["cpu_seconds"] for row in result["agents"].values())
    assert "simultaneous" in result["scope"]


@pytest.mark.asyncio
async def test_langgraph_cancellation_finishes_policy_then_rolls_back():
    import threading
    started, release = threading.Event(), threading.Event()
    calls = []
    class Backend(EnforcementBackend):
        real = True
        def apply(self, policy):
            calls.append("apply")
            started.set()
            assert release.wait(3)
            return super().apply(policy)
        def rollback(self, policy):
            calls.append("rollback")
            return super().rollback(policy)
    class Detector:
        def observe(self, event):
            return Finding(source="web", destination="redis", score=1, features={}, explanation="test", dst_port=6379)
    backend = Backend()
    controller = LangGraphOrchestrator(SimulatorSource([connection("one", source="simulator")]),
        detector=Detector(), enforcer=DryRunEnforcer("auto-approve", backend))
    task = asyncio.create_task(controller.run())
    assert await asyncio.to_thread(started.wait, 3)
    task.cancel()
    release.set()
    await asyncio.gather(task, return_exceptions=True)
    assert calls == ["apply", "rollback"] and not backend.active


@pytest.mark.parametrize("payload", ['{"a":NaN}', '{"a":Infinity}', '{"a":1e999}'])
def test_nonfinite_artifacts_rejected(tmp_path, payload):
    path = tmp_path / "bad.json"
    path.write_text(payload)
    with pytest.raises(ValueError, match="nonfinite"):
        read_json(path)
