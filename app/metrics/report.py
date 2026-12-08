"""Publication artifacts use Matplotlib; HTML embeds PNGs for standalone viewing."""
import base64
from collections import defaultdict
import csv
from html import escape
import os

from app.metrics.statistics import containment_curve


def number(value):
    return "N/A" if value is None else f"{value:.4g}" if isinstance(value, (float, int)) else str(value)


def interval(value):
    if value["mean"] is None:
        return "N/A"
    return number(value["mean"]) + (f" [{number(value['ci95'][0])}, {number(value['ci95'][1])}]" if value["ci95"] else " (CI unavailable)")


def table(headers, rows):
    return '<div class="scroll"><table><thead><tr>' + ''.join('<th>' + escape(str(h)) + '</th>' for h in headers) + \
        '</tr></thead><tbody>' + ''.join('<tr>' + ''.join('<td>' + escape(str(value)) + '</td>' for value in row) + '</tr>' for row in rows) + '</tbody></table></div>'


def write_csv(path, rows, columns):
    with path.open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def render_report(report, output):
    os.environ.setdefault("MPLCONFIGDIR", str(output / ".matplotlib"))
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot as plt
    plt.rcParams.update({"font.size": 10, "axes.spines.top": False, "axes.spines.right": False})
    figures, status = [], []
    scope = "SYNTHETIC REHEARSAL" if report["data_kind"] == "synthetic" else "REAL TESTBED"

    def save(fig, name, caption):
        fig.tight_layout()
        for extension in ("png", "svg", "pdf"):
            fig.savefig(output / (name + "." + extension), dpi=180, bbox_inches="tight")
        plt.close(fig)
        data = base64.b64encode((output / (name + ".png")).read_bytes()).decode()
        figures.append(f'<figure><img alt="{escape(caption)}" src="data:image/png;base64,{data}"><figcaption>{escape(caption)}</figcaption></figure>')

    def empty(axis, message):
        axis.text(.5, .5, message, ha="center", va="center", transform=axis.transAxes, wrap=True)

    fig, ax = plt.subplots(figsize=(8, 5))
    plotted = False
    for entry in report["roc"]:
        label = f"{entry['variant']} · {entry['requested_http_rps']} requested RPS · {entry['cohort'][:6]}"
        if entry.get("points"):
            ax.plot([p["fpr"] for p in entry["points"]], [p["tpr"] for p in entry["points"]], label=label + f" (AUC={entry['auc']:.3f})")
            plotted = True
        elif entry["variant"] in {"static", "suricata"}:
            point = entry["operating_point"]
            if point["false_positive_rate"] is not None and point["recall"] is not None:
                ax.scatter([point["false_positive_rate"]], [point["recall"]], label=label + " (binary point)")
                plotted = True
    if plotted:
        ax.plot([0, 1], [0, 1], linestyle="--", color="gray", linewidth=1)
        ax.legend(fontsize=7, loc="lower right")
    else:
        empty(ax, "ROC unavailable: both truth classes and eligible predictions are required")
    ax.set(xlabel="False-positive rate", ylabel="True-positive rate", xlim=(0, 1), ylim=(0, 1), title=scope + " — detection ROC")
    save(fig, "roc", "Continuous-score ROC and binary operating points. Unknown labels and unscored warm-up events are excluded.")

    groups = defaultdict(list)
    for trial in report["trials"]:
        if trial["latency_eligible"]:
            groups[(trial["cohort"], trial["condition"]["requested_http_rps"], trial["condition"]["variant"])].append(trial)
    for name in ("containment-cdf", "reaction-cdf"):
        fig, ax = plt.subplots(figsize=(8, 5))
        plotted = False
        for (cohort, rps, variant), trials in sorted(groups.items()):
            if name == "containment-cdf":
                observations = []
                for trial in trials:
                    timing = trial["containment"]
                    if timing["applicable"] and timing["verified"]:
                        observations.append((timing["attack_to_verified_seconds"], True))
                    elif timing["applicable"] and timing["follow_up_seconds"] is not None:
                        observations.append((timing["follow_up_seconds"], False))
                curve = containment_curve(observations)
                points = curve["points"] if observations else []
                suffix = f"n={curve['n']}, censored={curve['censored']}"
            else:
                values = sorted(trial["containment"]["detection_to_verified_seconds"] for trial in trials if trial["containment"]["verified"])
                points = [{"seconds": seconds, "cdf": (index + 1) / len(values)} for index, seconds in enumerate(values)]
                suffix = f"verified successes only, n={len(values)}"
            if points:
                ax.step([p["seconds"] for p in points], [p["cdf"] for p in points], where="post",
                    label=f"{variant} · {rps} RPS · {cohort[:6]} ({suffix})")
                plotted = True
        if plotted:
            ax.legend(fontsize=7)
        else:
            empty(ax, "No eligible real containment timings; synthetic and unverified blocks have no latency claim")
        ax.set(xlabel="Seconds", ylabel="Cumulative probability", ylim=(0, 1.02), xlim=(0, None),
            title=scope + (" — attack to containment (Kaplan–Meier)" if name == "containment-cdf" else " — detection to verified containment (conditional)"))
        save(fig, name, "Right-censored trials remain in attack-to-containment estimates; static preflight is not a measured reaction." if name == "containment-cdf" else "Reaction CDF is conditional on correlated, verified containment and does not imply every attack was contained.")

    resource_rows, resource_bars, cpu_bars = [], defaultdict(list), defaultdict(list)
    for trial in report["trials"]:
        variant = trial["condition"]["variant"]
        resources = trial["resources"]
        for process in resources["processes"]:
            resource_rows.append({"trial": trial["id"], "variant": variant, "scope": trial["resource_scope"],
                "role": process["role"], "pid": process["pid"], "cpu_seconds": process["cpu_seconds_delta"],
                "mean_cpu_percent_one_core": process["mean_cpu_percent_one_core"], "peak_rss_bytes": process["peak_rss_bytes"],
                "peak_pss_bytes": process["peak_pss_bytes"]})
            if trial["classification_eligible"] and process["mean_cpu_percent_one_core"] is not None:
                cpu_bars[(trial["cohort"], variant, process["role"])].append(process["mean_cpu_percent_one_core"])
        agents = (resources.get("agents") or {}).get("agents", {})
        for role, value in agents.items():
            resource_rows.append({"trial": trial["id"], "variant": variant, "scope": "calling-thread CPU; shared controller memory",
                "role": role, "pid": "shared", "cpu_seconds": value["cpu_seconds"],
                "mean_cpu_percent_one_core": None, "peak_rss_bytes": None, "peak_pss_bytes": None})
        peak = resources["peak_sampled_total_rss_bytes"]
        if trial["classification_eligible"] and peak is not None:
            resource_bars[(trial["cohort"], variant)].append(peak / 1024**2)
    fig, ax = plt.subplots(figsize=(8, 5))
    if resource_bars:
        labels = [variant + " · " + cohort[:6] for cohort, variant in sorted(resource_bars)]
        values = [sum(resource_bars[key]) / len(resource_bars[key]) for key in sorted(resource_bars)]
        ax.bar(labels, values)
        ax.tick_params(axis="x", labelrotation=25)
    else:
        empty(ax, "Resource samples unavailable in these runs; historical measurements are not inferred")
    ax.set(ylabel="MiB (mean across eligible trials)", title=scope + " — peak sampled process RSS sum")
    save(fig, "memory", "Controller/collector/IDS process RSS sum; shared pages may be counted more than once. Per-agent memory is measured separately in isolated replay profiles.")
    fig, ax = plt.subplots(figsize=(9, 5))
    if cpu_bars:
        labels = [variant + " · " + role + " · " + cohort[:6] for cohort, variant, role in sorted(cpu_bars)]
        values = [sum(cpu_bars[key]) / len(cpu_bars[key]) for key in sorted(cpu_bars)]
        ax.barh(labels, values)
    else:
        empty(ax, "CPU intervals unavailable; one snapshot cannot estimate CPU utilization")
    ax.set(xlabel="CPU utilization (% of one core)", title=scope + " — mean sampled process CPU")
    save(fig, "cpu", "Means of observed process intervals, with per-trial controller/collector confidence intervals in comparison.csv. Conntrack values are per reader process, not a sum.")

    comparison_rows = []
    for entry in report["comparisons"]:
        row = {key: entry[key] for key in ("cohort", "scenario", "requested_http_rps", "variant", "trials", "eligible_trials", "excluded_trials", "ten_eligible_trials", "attack_trials", "contained_trials", "uncontained_trials", "mttc_seconds")}
        for name, metric in entry["metrics"].items():
            row[name] = metric["mean"]
            row[name + "_ci95_low"] = metric["ci95"][0] if metric["ci95"] else None
            row[name + "_ci95_high"] = metric["ci95"][1] if metric["ci95"] else None
        row["contained_mean_seconds"] = entry["contained_mean_seconds"]["mean"]
        for name, metric in entry["stages"].items():
            row[name] = metric["mean"]
        comparison_rows.append(row)
    columns = list(comparison_rows[0]) if comparison_rows else ["cohort", "scenario", "variant", "eligible_trials"]
    write_csv(output / "comparison.csv", comparison_rows, columns)
    write_csv(output / "resources.csv", resource_rows, ["trial", "variant", "scope", "role", "pid", "cpu_seconds", "mean_cpu_percent_one_core", "peak_rss_bytes", "peak_pss_bytes"])
    trial_rows = [{"trial": row["id"], "cohort": row["cohort"], "scenario": row["condition"]["scenario"],
        "variant": row["condition"]["variant"], "eligible": row["classification_eligible"],
        "latency_eligible": row["latency_eligible"], "exclusions": ";".join(row["exclusions"]),
        "unknown_connections": row["counts"].get("unknown", 0), "unscored_connections": row["counts"].get("unscored", 0),
        "verified_containment": row["containment"]["verified"], "containment_seconds": row["containment"]["attack_to_verified_seconds"]} for row in report["trials"]]
    write_csv(output / "trials.csv", trial_rows, list(trial_rows[0]) if trial_rows else ["trial", "eligible", "exclusions"])

    summary = report["summary"]
    disclaimer = ("Synthetic rehearsal only. These are sampled simulator classifications and local execution costs, not measured testbed throughput, containment latency or IDS accuracy."
        if report["data_kind"] == "synthetic" else "Only eligible real-testbed runs contribute to comparisons. Missing and excluded trials remain visible; workflow completion does not establish ten measured repetitions.")
    comparisons = table(["Cohort", "Scenario", "Requested HTTP RPS", "Variant", "Eligible / found", "Precision [95% CI]", "Recall [95% CI]", "F1 [95% CI]", "FPR [95% CI]", "Edge precision [95% CI]", "Edge recall [95% CI]", "MTTC (s)", "Contained / attacks"],
        [[row["cohort"][:6], row["scenario"], row["requested_http_rps"], row["variant"], f"{row['eligible_trials']} / {row['trials']}",
            interval(row["metrics"]["precision"]), interval(row["metrics"]["recall"]), interval(row["metrics"]["f1"]),
            interval(row["metrics"]["false_positive_rate"]), interval(row["metrics"]["edge_precision"]),
            interval(row["metrics"]["edge_recall"]), number(row["mttc_seconds"]), f"{row['contained_trials']} / {row['attack_trials']}"] for row in report["comparisons"]])
    load_table = table(["Cohort", "Scenario", "Variant", "Requested HTTP RPS", "Achieved HTTP RPS [95% CI]", "Connection events/s [95% CI]", "Benign request failures [95% CI]", "Failure rate [95% CI]"],
        [[row["cohort"][:6], row["scenario"], row["variant"], row["requested_http_rps"],
            *[interval(row["metrics"][name]) for name in ("achieved_http_rps", "connection_events_per_second", "failures", "failure_rate")]] for row in report["comparisons"]])
    stage_table = table(["Cohort", "Scenario", "Variant", "Indicator → detection (s)", "Detection → proposal (s)", "Proposal → applied (s)", "Applied → verified (s)", "Detection → verified (s)"],
        [[row["cohort"][:6], row["scenario"], row["variant"], *[interval(row["stages"][name]) for name in
            ("indicator_to_detection_seconds", "detection_to_policy_seconds", "policy_to_enforcement_seconds", "enforcement_to_verified_seconds", "detection_to_verified_seconds")]] for row in report["comparisons"]])
    loss_table = table(["Trial", "BPF attempted", "BPF received", "Submit failures", "Perf lost", "Submit loss rate", "Perf loss rate", "Conntrack records", "Conntrack overruns"],
        [[row["id"], *[number(row["telemetry_loss"].get(name)) for name in
            ("bpf_attempted", "bpf_received", "submit_failed", "perf_lost", "submit_loss_rate", "perf_loss_rate", "conntrack_records", "conntrack_overruns")]] for row in report["trials"][:80]])
    methods = '<ul>' + ''.join('<li><strong>' + escape(key) + ':</strong> ' + escape(value) + '</li>' for key, value in report["methods"].items()) + '</ul>'
    profile_tables = []
    for profile in report["resource_profiles"]:
        profile_tables.append(table(["Replay agent", "Work CPU (s)", "Peak process RSS (MiB)", "Processed"],
            [[role, number(value["cpu_seconds"]), number(value["peak_rss_bytes"] / 1024**2), value["processed"]] for role, value in profile["agents"].items()]))
    eligible_notes = f"{summary['classification_eligible']} classification-eligible and {summary['latency_eligible']} latency-eligible trials; {summary['trials_missing']} planned trials missing. {summary['conditions_with_ten_eligible_trials']} conditions meet ten eligible repetitions."
    resource_table = table(["Trial", "Role", "Scope", "CPU (s)", "CPU (% core)", "Peak RSS (MiB)"],
        [[row["trial"], row["role"], row["scope"], number(row["cpu_seconds"]), number(row["mean_cpu_percent_one_core"]),
            number(row["peak_rss_bytes"] / 1024**2) if row["peak_rss_bytes"] is not None else "shared / N/A"] for row in resource_rows[:80]])
    html = f'''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>M8 experiment report — {escape(scope)}</title><style>
body{{font:16px/1.55 system-ui,sans-serif;color:#172333;max-width:1200px;margin:2rem auto;padding:0 1.5rem;background:#fafbfc}}h1,h2{{line-height:1.2}}.notice{{border-left:5px solid #c26b13;padding:1rem;background:#fff2df}}table{{border-collapse:collapse;font-size:13px;width:100%;background:white}}th,td{{text-align:left;vertical-align:top;padding:.6rem;border-bottom:1px solid #dbe1e8}}th{{background:#eaf0f5}}.scroll{{overflow-x:auto}}figure{{margin:2rem 0;background:white;padding:1rem;border:1px solid #dbe1e8}}img{{max-width:100%;height:auto}}figcaption{{font-size:14px;color:#405269}}code{{background:#eaf0f5;padding:.1rem .3rem}}
</style><main><h1>M8 experiment report</h1><p><strong>{escape(scope)}</strong></p><p class="notice">{escape(disclaimer)}</p>
<h2>Evidence coverage</h2><p>{escape(eligible_notes)}</p>{table(['Exclusion reason','Trials'], sorted(summary['exclusions'].items()))}
<h2>Comparison by condition</h2><p>Independent trial means with percentile bootstrap intervals. N/A means the required denominator, timing, measurement or execution is unavailable.</p>{comparisons}
<h2>Load and benign outcomes</h2><p>Load-session throughput and request failures cover startup, warm-up, attack, observation and rollback. Failure counts alone do not establish that enforcement caused a dropped request.</p>{load_table}
<h2>Stage latency</h2><p>Seconds with 95% trial bootstrap intervals, conditional on verified containment. Fewer than two measured trials has no confidence interval.</p>{stage_table}
<h2>Detection and containment</h2>{''.join(figures)}
<h2>Telemetry completeness</h2><p>First 80 trial counters; all records are in results.json. Submit failures and perf-buffer loss are separate counters and are not summed.</p>{loss_table}
<h2>CPU and memory</h2><p>Process CPU and RSS/PSS measurements and active per-agent thread CPU are exported in <code>resources.csv</code>. Shared controller RSS is not divided among logical agents. Missing historical measurements remain unavailable. First 80 records are shown below.</p>{resource_table}
<h2>Isolated replay profiles</h2><p>These separate dry-run process measurements do not measure live kernel enforcement or concurrent deployment resource usage.</p>{''.join(profile_tables) or '<p>No isolated replay profile supplied.</p>'}
<h2>Methods and limits</h2>{methods}<p>Application-only SQLi indicators are counted separately from malicious connections. Unmatched truth is never benign. Edge recall includes attempted edges absent from telemetry and separately reports visibility; missing telemetry is not an attack detector. Locust failures are benign-session outcomes and do not establish causal packet drops.</p>
<p>Verified-success conditional containment means and stage latencies are in <code>comparison.csv</code> and <code>results.json</code>. Unrestricted MTTC is unavailable when any eligible attack is uncontained. Static policies have no adaptive reaction latency. Cohorts with different model/config/code/topology/orchestrator hashes are kept separate.</p>
<h2>Reproducibility</h2><p><code>manifest.json</code>, <code>provenance.json</code>, <code>results.json</code>, <code>samples.sqlite3</code>, and CSV tables preserve parameters, source hashes, exclusions and scored observations. Figures are also supplied as PNG, SVG and PDF. This HTML embeds its images and needs no network connection.</p></main></html>'''
    (output / "report.html").write_text(html)
