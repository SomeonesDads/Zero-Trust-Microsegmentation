# M8 analysis and LangGraph

M8 consumes existing M7 artifacts, generates statistical comparisons and a standalone report, measures resource usage, and offers LangGraph scheduling over the reference agents. Analysis and profiling are read-only with respect to the testbed. They never approve a policy or run an attack.

## Install and run

Install `requirements.txt` (or `requirements-dev.txt` for tests). LangGraph 1.2.25 and Matplotlib 3.10.0 are pinned alongside the existing numerical libraries and support this project's Python 3.10 environment. No language model, API key, cloud tracing or external service is needed.

```bash
python -m pip install -r requirements-dev.txt
python -m app.metrics.analysis --sweep data/m7-dev-sweep --output data/m8-report
```

Open `data/m8-report/report.html` locally. Its images are embedded, so the HTML can be shared as one file. The directory also contains:

| Artifact | Contents |
|---|---|
| `results.json` | Trial metrics, exclusions, condition comparisons, curves, resource measurements and methods |
| `comparison.csv` | Per-condition trial means and 95% bootstrap intervals, operating metrics, stage means, resources and containment counts |
| `trials.csv` | Eligible/excluded trials, truth/prediction gaps and verified containment status |
| `resources.csv` | Process CPU/RSS/PSS and active logical-agent thread CPU; memory ownership remains explicit |
| `roc`, `containment-cdf`, `reaction-cdf`, `cpu`, `memory` `.png/.svg/.pdf` | Standalone Matplotlib figures |
| `samples.sqlite3` | Labeled scored connection samples indexed by trial/event; supports audit of pooled ROC inputs |
| `manifest.json`, `provenance.json` | Analysis versions/seed/bootstrap settings, implementation hash and SHA-256 fingerprints of source evidence |
| `summary.json` | Small API-ready evidence/eligibility summary |

Outputs must use a new directory outside the input sweep directory. Input artifacts are checked for changes during analysis. Nonfinite JSON values, invalid matrix IDs, inconsistent trial/config/model manifests and duplicate repetitions are rejected. Planned trials with no manifest remain listed as missing. Failed or measurement-ineligible trials retain diagnostic results and exclusion reasons but do not contribute to comparison estimates.

Several sweep directories can be supplied with repeated `--sweep`. Real and synthetic data are never pooled. If both are supplied, select one explicitly with `--data-kind synthetic` or `--data-kind real-testbed`; make a separate report for the other. Different model/config/code/topology hashes, orchestration adapters or development settings define separate cohorts. Duplicate trial/repetition IDs within a cohort are rejected so a retry cannot silently double the sample size.

## Detection and graph metrics

The analyzer joins predictions to normalized connection events, then to independent M6 labels. Its indexed matcher reuses M6's tuple, generation, time-bound, range and exact synthetic-ID matching rules. Event IDs are deduplicated. Unmatched labels stay unknown; conflicting truth stays ambiguous. Neither is counted as benign. Warm-up, window-overflow, missing or conflicting predictions are excluded from the scored event confusion matrix and counted separately.

- Precision = TP / (TP + FP).
- Recall = TP / (TP + FN).
- F1 = 2 TP / (2 TP + FP + FN).
- False-positive rate = FP / (FP + TN).
- Zero denominators produce unavailable values, not zero.

Isolation Forest ROC/AUC uses continuous scores and equal-score groups. AUC is exact; very large display curves may decimate thresholds. Pooled ROC combines attack and negative-control trials only within the same cohort, load and variant. Fixed policies and signature detectors expose a binary operating point, not an invented continuous-score ROC. A dataset with only one known truth class has no ROC/AUC.

An edge is `(source IPv4, destination IPv4, destination port, protocol)` within a trial. Ground truth includes all labeled attempted edges, including attempts absent from telemetry. The report therefore shows both attempted-edge recall and observed-edge recall, plus the unobserved positive-edge count. Missing telemetry is an observability gap, not a detector input or an inferred attack. Unlabeled positive predictions remain outside precision's known-truth denominator. Observed contradictory edges without an unambiguous positive observation are excluded and counted. Repeated activity on an edge is counted once at the edge level.

SQLi URI signatures are explicitly application evidence. They are reported separately and cannot alone enter the connection quarantine agent. A10's HTTP indicator is not a labeled malicious lateral edge. Subsequent fixture pivots have their own connection evidence and truth.

Per-condition summaries bootstrap **independent trial metrics**, not individual events, using a fixed seed (default 7), 2,000 percentile resamples and 95% intervals. Override with `--bootstrap`/`--seed`. Fewer than two valid trial values has no confidence interval. Reports flag whether each condition has at least ten eligible trials. Synthetic catalog sampling and one-trial development runs never establish production acceptance.

## Containment and stage timing

Latency requires real-testbed data, completed measurement-eligible execution, complete telemetry, and synchronized clocks. The analyzer validates both host clock states and the start/end conservative offset bounds (sum of absolute offsets at most 5 ms), as well as the manifest flags. Ring/queue/conntrack/shipping loss and overwritten pipeline evidence exclude a run.

Verified containment must correlate all of the following:

1. A ground-truth malicious connection observed in the capture.
2. Its finding and exact trigger event ID.
3. A policy matching the same IP/port tuple and container generations.
4. Proposed, validated, approved, applied and verified audit transitions.
5. A real tc/eBPF approval mode with owned attached filters, a blocked source probe, a healthy target and a successful benign control probe.

A closed port, unrelated false-positive policy, simulator application, failed verification, or static baseline preflight cannot become a containment result. Historical audits without this correlation remain unavailable; the analyzer does not reconstruct missing timestamps or assume containment.

| Metric | Recorded boundaries |
|---|---|
| Attack to containment | Earliest malicious/application attack phase in M6 ground truth → first correlated verified block |
| Indicator to detection | Original event time → completed detection; includes ingestion/shipping/queue delay |
| Detection to proposal | Completed detection → proposed policy audit |
| Proposal to enforcement | Proposed → applied audit; includes validation/approval/compilation/attachment |
| Enforcement to verification | Applied → verified audit |
| Detection to containment | Completed detection → verified audit |

Local stages use monotonic clocks. Cross-host attack timing uses recorded UTC with the clock validity gate. Suricata indicators retain their original EVE UTC time; their indicator-to-detection interval uses the two recorded local UTC stamps, without fabricating an indicator monotonic timestamp.

Uncontained attacks are right-censored at the recorded observation end. The attack-to-containment CDF uses Kaplan–Meier; its endpoint is not forced to one. Unrestricted MTTC is unavailable if any eligible attack is uncontained. The verified-success mean and its CI are separately named and are conditional, not an estimate of all-attack MTTC. The detection-to-verified CDF is also explicitly conditional on verified successes. Static pre-existing enforcement has no adaptive reaction latency.

An interrupted multi-step recipe remains subject to M7's conservative `measurement_eligible` flag; it is not automatically credited as containment. Inspect interruption/exclusion rates before making comparisons: excluding interrupted recipes can create selection bias. Different observation tails and uncontained attacks must be described in the experimental report.

## Load failures and telemetry completeness

Locust requested HTTP RPS, observed aggregate HTTP RPS and normalized connection events/s are distinct fields. The aggregate load session includes startup, warm-up, attack, observation and rollback. Its failures count observed **benign shopping request failures**; they do not prove enforcement caused a packet drop. When cumulative Locust history brackets a verified intervention, the analyzer also reports the failure-count difference and exact enclosing sample bounds. It never converts a sliding rate to an exact count or silently interpolates missing history.

BPF submit failures, perf-buffer losses, entry-map failures, ingest/analysis drops, conntrack records/overruns and shipping drops remain separate counters. Submit-loss and perf-loss rates use their own denominators. Submit failures and perf losses can overlap and are never added to manufacture a combined loss rate. Missing measurements remain unavailable.

## CPU and memory

New runs sample Linux process identity, CPU seconds, RSS and PSS when accessible. PID start ticks prevent joining counters from reused PIDs. The sampler observes the shared controller, BCC collector, conntrack readers and Suricata process. Workload containers and Host 2 are outside that total. CPU utilization uses 100% for one occupied CPU core and may exceed 100%. Total RSS is summed at the same sample instant; shared pages can be counted twice. PSS is also retained when available. Peaks are **sampled** peaks, not guaranteed instantaneous maxima.

The three controller agents share an address space. Their active calling-thread CPU is measured around the actual observer, detector and enforcement operations. It excludes asynchronous waits and child commands. Shared controller RSS is not divided among agents or added repeatedly to produce a false total. Collector userspace CPU is measured separately; kernel BPF execution-time statistics and transient helper-command costs are not inferred from it.

Measure each actual agent's process memory in a separate, explicitly labelled replay profile:

```bash
python -m app.metrics.profile \
  --capture data/m7-dev-sweep/A11-0100-000-adaptive/pipeline \
  --model data/m7-dev-baseline/model.json --max-events 2000 \
  --output data/m8-replay-profile
python -m app.metrics.analysis --sweep data/m7-dev-sweep \
  --profile data/m8-replay-profile --output data/m8-report-with-profile
```

The profiler runs the same observer, detector and dry-run enforcer in isolated sequential processes. Detection findings feed the enforcer; zero findings means zero enforcement proposals, not a forced positive. CPU measures the work loop and input parsing, excluding import/model reconstruction. Peak process RSS includes runtime/import/model/agent state and initialization peaks. Per-agent values and their work-CPU sum are real replay measurements, but summing sequential peak RSS does not measure concurrent deployment memory. They appear in their own report section and never replace live resource measurements. Captures, model/code hashes, versions, event budgets and source kind are recorded. Real blocking and kernel enforcement overhead are outside this profiler.

Historical M7 runs without resource samples cannot yield historical CPU/memory results. Re-run experiments with instrumentation when those metrics are needed.

## LangGraph adapter

```bash
python -m app.main --config configs/simulation-langgraph.json
python -m app.experiments.runner baseline --config configs/experiments-langgraph-dev.json \
  --output data/m8-lg-baseline
python -m app.experiments.runner sweep --config configs/experiments-langgraph-dev.json \
  --baseline data/m8-lg-baseline --output data/m8-lg-sweep
python -m app.metrics.analysis --sweep data/m8-lg-sweep --output data/m8-lg-report
```

Set `orchestrator: "langgraph"` in a reviewed runtime/experiment configuration. Asyncio remains the default. `LangGraphOrchestrator` subclasses the reference pipeline and invokes its shared `observe_event`, `analyze_event` and `enforce_finding` operations through actual `StateGraph` nodes. Observation and analysis use separate graph states connected by the same bounded async queue, so inference does not block ingestion. The same observer/detector/enforcer instances, policy lock, cancellation shielding, retention, failure semantics and shutdown rollback apply. There is no duplicated agent logic, LLM, checkpoint replay or automatic retry of kernel mutations. Tracing is explicitly disabled in graph invocations.

The experiment adapter retains M7's rejection handling for unactionable proposals. Live runs still require both explicit attack and enforcement gates, lab CIDRs, actual telemetry and a real baseline-trained detector. Changing the scheduling adapter does not enable real enforcement.

To expose a generated evidence summary through the API, configure `experiment_results_path` with the exact `summary.json` path. `/experiment-results` takes no filesystem path from a request and returns unavailable/503 when the configured summary is missing or invalid.

## Validation and remaining measurements

```bash
python -m pytest -q
# On the already prepared isolated two-host lab only:
sudo env ZTM_M8_LINUX_LAB=1 .venv/bin/python -m pytest -q tests/test_m8_linux.py
```

Offline tests check formulas, denominators, unknown/ambiguous truth, duplicates, clock/loss exclusions, policy/event correlation, censoring, actual LangGraph parity and cancellation rollback, process identity, isolated agent measurements and all report exports. The opt-in Linux test exercises LangGraph over live experiments and the resource/report pipeline using the development configuration by default. It does not substitute for the 30-minute baseline and ten eligible repetitions of every production condition.

The [final implementation report](FINAL_REPORT.md) separates implementation evidence from the live experimental conclusions still requiring the Mini PC/laptop lab.

References: [LangGraph StateGraph API](https://reference.langchain.com/python/langgraph/graph/state), [async graph invocation](https://reference.langchain.com/python/langgraph/pregel/main/Pregel/ainvoke), [ROC conventions](https://scikit-learn.org/stable/modules/generated/sklearn.metrics.roc_curve.html), [Matplotlib](https://matplotlib.org/stable/), and [Locust CSV history](https://docs.locust.io/en/2.32.4/retrieving-stats.html).
