"""M8 CLI: analyze existing M7 evidence into JSON/CSV, plots and a final HTML report."""
import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import re
import sqlite3

from app.experiments.harness import write_json
from app.experiments.manifest import code_digest
from app.metrics.io import read_json
from app.metrics.statistics import bootstrap_mean, confusion, containment_curve, roc_from_groups
from app.metrics.trial import create_tables, evaluate_trial


def fingerprint(path):
    before = path.stat()
    digest = sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    after = path.stat()
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise ValueError("input artifact changed while hashing")
    return {"path": str(path.resolve()), "bytes": before.st_size, "mtime_ns": before.st_mtime_ns, "sha256": digest.hexdigest()}


def cohort_id(info):
    keys = ("config_sha256", "lab_sha256", "model_sha256", "code_sha256")
    description = {key: info.get(key) for key in keys}
    description.update(orchestrator=info.get("orchestrator", "asyncio"), development=info.get("development", False))
    return sha256(json.dumps(description, sort_keys=True).encode()).hexdigest()[:16], description


def aggregate(rows, db, *, seed, bootstrap):
    groups = defaultdict(list)
    for row in rows:
        condition = row["condition"]
        key = (row["cohort"], condition["scenario"], condition["requested_http_rps"], condition["variant"])
        groups[key].append(row)
    result = []
    for key, group in sorted(groups.items()):
        eligible = [row for row in group if row["classification_eligible"]]
        summary = {"cohort": key[0], "scenario": key[1], "requested_http_rps": key[2], "variant": key[3],
            "trials": len(group), "eligible_trials": len(eligible), "excluded_trials": len(group) - len(eligible),
            "ten_eligible_trials": len(eligible) >= 10, "metrics": {}, "stages": {}}
        for name in ("precision", "recall", "f1", "false_positive_rate", "accuracy"):
            summary["metrics"][name] = bootstrap_mean([row["detection"][name] for row in eligible], seed, bootstrap)
        for name in ("precision", "recall", "observed_edge_recall"):
            summary["metrics"]["edge_" + name] = bootstrap_mean([row["edges"][name] for row in eligible], seed, bootstrap)
        for name in ("achieved_http_rps", "failures", "failure_rate", "mitigation_window_failures", "connection_events_per_second"):
            summary["metrics"][name] = bootstrap_mean([row["load"].get(name) for row in eligible], seed, bootstrap)
        summary["pooled_confusion"] = confusion(**{name: sum(row["detection"][name] for row in eligible) for name in ("tp", "fp", "tn", "fn")})
        attacks = [row for row in eligible if row["latency_eligible"] and row["containment"]["applicable"]
            and row["containment"]["attack_start_wall"] is not None]
        contained = [row["containment"] for row in attacks if row["containment"]["verified"]]
        summary["attack_trials"] = len(attacks)
        summary["contained_trials"] = len(contained)
        summary["uncontained_trials"] = len(attacks) - len(contained)
        summary["contained_mean_seconds"] = bootstrap_mean([row["attack_to_verified_seconds"] for row in contained], seed, bootstrap)
        summary["mttc_seconds"] = summary["contained_mean_seconds"]["mean"] if attacks and len(attacks) == len(contained) else None
        summary["mttc_scope"] = "unconditional mean available only when every eligible attack has verified containment; conditional mean reported separately"
        observations = []
        for row in attacks:
            timing = row["containment"]
            if timing["verified"]:
                observations.append((timing["attack_to_verified_seconds"], True))
            elif timing["follow_up_seconds"] is not None:
                observations.append((timing["follow_up_seconds"], False))
        summary["containment_cdf"] = containment_curve(observations)
        for name in ("indicator_to_detection_seconds", "detection_to_policy_seconds", "policy_to_enforcement_seconds",
            "enforcement_to_verified_seconds", "detection_to_verified_seconds"):
            summary["stages"][name] = bootstrap_mean([row[name] for row in contained], seed, bootstrap)
        # Reaction CDF uses observed detection-to-verified containment; it is
        # explicitly conditional, unlike the censored attack-to-containment CDF.
        reaction = sorted(row["detection_to_verified_seconds"] for row in contained)
        summary["reaction_cdf"] = [{"seconds": seconds, "cdf": (index + 1) / len(reaction)} for index, seconds in enumerate(reaction)]
        ids = [row["id"] for row in eligible]
        if ids and key[3] in {"adaptive", "siem-emulated"}:
            placeholders = ",".join("?" for _ in ids)
            scored = db.execute(f"SELECT score,SUM(truth),SUM(1-truth) FROM samples WHERE trial IN ({placeholders}) AND score IS NOT NULL GROUP BY score ORDER BY score DESC", ids)
            summary["roc"] = roc_from_groups(scored)
        else:
            summary["roc"] = {"auc": None, "points": [], "reason": "no eligible continuous-score detector samples; fixed/signature baselines have an operating point only"}
        summary["resource_peak_rss_bytes"] = bootstrap_mean([row["resources"]["peak_sampled_total_rss_bytes"] for row in eligible], seed, bootstrap)
        for role in ("controller-shared", "ebpf-collector"):
            measurements = []
            for row in eligible:
                values = [entry["mean_cpu_percent_one_core"] for entry in row["resources"]["processes"]
                    if entry["role"] == role and entry["mean_cpu_percent_one_core"] is not None]
                if len(values) == 1:
                    measurements.append(values[0])
            summary["metrics"][role + "_cpu_percent_one_core"] = bootstrap_mean(measurements, seed, bootstrap)
        summary["metrics"]["peak_total_rss_bytes"] = summary["resource_peak_rss_bytes"]
        result.append(summary)
    return result


def pooled_rocs(rows, db):
    grouped = defaultdict(list)
    for row in rows:
        if row["classification_eligible"]:
            condition = row["condition"]
            grouped[(row["cohort"], condition["requested_http_rps"], condition["variant"])].append(row)
    result = []
    for (cohort, rps, variant), group in sorted(grouped.items()):
        entry = {"cohort": cohort, "requested_http_rps": rps, "variant": variant,
            "scope": "labeled scored connections pooled across attack and negative-control trials"}
        if variant in {"adaptive", "siem-emulated"}:
            ids = [row["id"] for row in group]
            query = "SELECT score,SUM(truth),SUM(1-truth) FROM samples WHERE trial IN (" + ",".join("?" for _ in ids) + ") AND score IS NOT NULL GROUP BY score ORDER BY score DESC"
            entry.update(roc_from_groups(db.execute(query, ids)))
        else:
            entry.update(auc=None, points=[], reason="binary fixed/signature baseline; operating point only")
        entry["operating_point"] = confusion(**{name: sum(row["detection"][name] for row in group) for name in ("tp", "fp", "tn", "fn")})
        result.append(entry)
    return result


def analyze(sweeps, output, *, data_kind=None, seed=7, bootstrap=2000, profiles=()):
    if not 100 <= bootstrap <= 100000:
        raise ValueError("bootstrap repetitions must be in 100..100000")
    sweeps, output = [Path(path).resolve() for path in sweeps], Path(output).resolve()
    if not sweeps or len(sweeps) != len(set(sweeps)):
        raise ValueError("select unique sweep directories")
    if any(output == root or root in output.parents for root in sweeps):
        raise ValueError("analysis output must be outside input sweep directories")
    matrices = [(root, read_json(root / "matrix.json")) for root in sweeps]
    kinds = {matrix["data_kind"] for _, matrix in matrices}
    if not kinds <= {"synthetic", "real-testbed"}:
        raise ValueError("unsupported experiment data kind")
    if data_kind is None:
        if len(kinds) != 1:
            raise ValueError("real and synthetic experiments must be analyzed separately; select --data-kind")
        data_kind = next(iter(kinds))
    selected = [(root, matrix) for root, matrix in matrices if matrix["data_kind"] == data_kind]
    if not selected:
        raise ValueError("no sweeps match selected data kind")
    output.mkdir(parents=True, exist_ok=False, mode=0o700)
    metadata = {"schema_version": 1, "status": "started", "data_kind": data_kind, "seed": seed,
        "bootstrap_repetitions": bootstrap, "created": datetime.now(timezone.utc).isoformat(),
        "analysis_code_sha256": code_digest(), "sweeps": [str(root) for root, _ in selected],
        "versions": {name: version(name) for name in ("numpy", "matplotlib", "scikit-learn", "langgraph")}}
    write_json(output / "manifest.json", metadata)
    provenance, trials, missing, cohorts, seen = [], [], [], {}, set()
    db = sqlite3.connect(output / "samples.sqlite3")
    try:
        create_tables(db)
        for root, matrix in selected:
            provenance.append(fingerprint(root / "matrix.json"))
            row_ids = set()
            for row in matrix["rows"]:
                if not re.fullmatch(r"[A-Z0-9a-z_-]{1,120}", row["id"]) or row["id"] in row_ids:
                    raise ValueError("invalid or duplicate matrix trial ID")
                row_ids.add(row["id"])
                path = (root / row["id"]).resolve()
                if path.parent != root:
                    raise ValueError("trial path escapes selected sweep")
                if not (path / "manifest.json").exists():
                    missing.append({"sweep": str(root), "id": row["id"], "reason": "trial_not_run_or_manifest_missing"})
                    continue
                info = read_json(path / "manifest.json")
                if info["data_kind"] != data_kind or info["condition"] != row or info["comparison"] != row["variant"]:
                    raise ValueError("trial manifest disagrees with matrix")
                if info["config_sha256"] != matrix["config_sha256"] or info["model_sha256"] != matrix["model_sha256"]:
                    raise ValueError("trial config/model hashes disagree with matrix")
                cohort, description = cohort_id(info)
                cohorts[cohort] = description
                identity = (cohort, row["id"])
                if identity in seen:
                    raise ValueError("duplicate trial/repetition across selected sweeps; select one attempt")
                seen.add(identity)
                key = cohort + ":" + row["id"]
                files = [file for file in path.rglob("*") if file.is_file() and file.suffix in {".json", ".jsonl", ".csv", ".yaml", ".rules"}]
                before = [fingerprint(file) for file in sorted(files)]
                result = evaluate_trial(path, info, db, key)
                for artifact in before:
                    stat = Path(artifact["path"]).stat()
                    if (stat.st_size, stat.st_mtime_ns) != (artifact["bytes"], artifact["mtime_ns"]):
                        raise ValueError("input artifact changed during analysis")
                provenance.extend(before)
                trials.append(dict(result, cohort=cohort, path=str(path)))
                db.commit()
        comparisons = aggregate(trials, db, seed=seed, bootstrap=bootstrap)
        profile_results = [read_json(Path(path) / "profile.json" if Path(path).is_dir() else Path(path)) for path in profiles]
        if any(profile.get("data_kind") != "replay-profile" or profile.get("status") != "completed" for profile in profile_results):
            raise ValueError("resource profiles must be explicitly labeled replay-profile")
        provenance.extend(fingerprint(Path(path) / "profile.json" if Path(path).is_dir() else Path(path)) for path in profiles)
        report = {"schema_version": 1, "data_kind": data_kind, "roc": pooled_rocs(trials, db),
            "trials": trials, "comparisons": comparisons, "missing_trials": missing, "cohorts": cohorts,
            "resource_profiles": profile_results,
            "summary": {"trials_found": len(trials), "trials_missing": len(missing),
                "classification_eligible": sum(row["classification_eligible"] for row in trials),
                "latency_eligible": sum(row["latency_eligible"] for row in trials),
                "exclusions": dict(Counter(reason for row in trials for reason in row["exclusions"])),
                "conditions_with_ten_eligible_trials": sum(row["ten_eligible_trials"] for row in comparisons)},
            "methods": {"detection": "observed labeled scored connections; unknown, ambiguous and warm-up events excluded",
                "confidence_intervals": "fixed-seed percentile bootstrap of independent trial metrics; n<2 has no interval",
                "edge_recall": "all ground-truth attempted edges, with visibility and observed-edge recall shown separately",
                "latencies": "only real-testbed runs with valid clocks, complete telemetry and correlated verified tc/eBPF evidence",
                "containment": "Kaplan-Meier CDF retains uncontained trials; unrestricted MTTC withheld when censored",
                "resource_profiles": "isolated dry-run replay measurements, displayed separately from live measurements"}}
        write_json(output / "results.json", report)
        write_json(output / "summary.json", {"data_kind": data_kind, **report["summary"]})
        write_json(output / "provenance.json", provenance)
        from app.metrics.report import render_report
        render_report(report, output)
        metadata.update(status="completed", **report["summary"])
        return report
    except BaseException as error:
        metadata.update(status="failed", error_type=type(error).__name__)
        raise
    finally:
        db.close()
        write_json(output / "manifest.json", metadata)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sweep", action="append", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--data-kind", choices=("synthetic", "real-testbed"))
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--bootstrap", type=int, default=2000)
    parser.add_argument("--profile", action="append", default=[], type=Path)
    args = parser.parse_args(argv)
    try:
        report = analyze(args.sweep, args.output, data_kind=args.data_kind, seed=args.seed,
            bootstrap=args.bootstrap, profiles=args.profile)
        print(json.dumps({"output": str(args.output), "data_kind": report["data_kind"], **report["summary"]}))
        return 0
    except (Exception, KeyboardInterrupt) as error:
        print(f"analysis stopped: {type(error).__name__}: {error}", file=__import__("sys").stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
