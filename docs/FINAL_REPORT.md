# Final implementation report

The repository implements the M1–M8 software workflow: simulation, Containerlab topology, attributed eBPF/conntrack collection, graph/Isolation Forest analysis, reversible tc/eBPF enforcement, attack catalog, repeated experiments, comparison baselines, statistical analysis and LangGraph orchestration. Implementation and offline validation do not establish that the real testbed has passed its live acceptance criteria.

## System and implementation evidence

| Component | Implemented behavior | Validation boundary |
|---|---|---|
| Observation | Shared normalized connection events, live identities, graph observer, simulator/replay, BCC and conntrack readers, loss counters | Offline normalization/identity tests; privileged deployment and event completeness require the lab |
| Analysis | Calibrated Isolation Forest, bounded windows, independent baseline calibration, retained scores and findings | Deterministic replay/unit checks; live precision/recall requires labelled experiment evidence |
| Enforcement | Exact IPv4/TCP scoped tc/eBPF drops, veth identity checks, explicit modes, ownership journals, block/health/benign probes, rollback | Actual matcher compilation and mocked lifecycle tests; packet blocking remains an opt-in kernel acceptance check |
| Catalog | A01–A20 and N01–N03, independent attempt labels, fixtures and clock checks | Synthetic rehearsals and scoped-worker tests; successful real execution must be recorded on both hosts |
| Experiments | 30-minute baseline workflow, seeded paired matrix, 100/500/1000/2000 requested RPS, ten repetitions, four variants, manifests | Planning and development rehearsals; full production data has not been collected in this coding environment |
| Comparisons | Fixed static allow-list projection, containerized Suricata signatures, centralized SIEM shipping/correlation/playbook emulation with at least 60 s delay | Executable live integrations; no commercial SIEM measurement or invented IDS result |
| M8 analysis | Event/edge metrics, ROC/AUC, bootstrap CIs, censored containment/reaction curves, stage timing, load outcomes, telemetry/resource summaries, report exports | Known-answer fixtures and actual synthetic-run artifacts; unavailable real measurements stay unavailable |
| LangGraph | Actual graph nodes call the same reference agent operations and use the same queue, gates, lock and cleanup lifecycle | Asyncio/LangGraph replay parity, inference/backpressure and cancellation/rollback tests; separate live opt-in test |

The analyzer provides JSON/CSV tables, a SQLite sample index, hashed provenance, Matplotlib PNG/SVG/PDF figures and an embedded-image HTML report. The isolated resource profiler measures actual per-agent process CPU/RSS in dry-run replay, separately from sampled live controller/collector resource usage.

## Demonstrated development evidence

The development workflow can train a synthetic 60-second logical baseline and complete the 12 configured trial conditions across adaptive/static/Suricata/SIEM-emulation paths. The analyzer treats the three Suricata paths as unexecuted engine rehearsals, so they do not become IDS-accuracy measurements. Synthetic data has no measured containment latency or achieved testbed HTTP-throughput claim.

Known-answer tests exercise positive/negative classification, undefined denominators, ROC ties, conflicting/missing labels, duplicate events, false-positive policies, failed probes, invalid clock/loss records, censored attacks and confidence intervals. A verified-success timing fixture checks each stage boundary and rejects a policy for a different tuple. Such fixtures validate arithmetic and correlation; their numbers are not experimental findings.

## Real results and claims

| Research quantity | Current evidence status |
|---|---|
| Live ROC/AUC, precision, recall, F1 and FPR | Unavailable until eligible labelled testbed trials are analyzed |
| Mean time to containment and reaction CDF | Unavailable until correlated real verified policies and valid host clocks are recorded |
| Adaptive versus static/Suricata/SIEM improvement | Experimental hypothesis; no numerical improvement is asserted |
| Legitimate requests failed during mitigation | Collect Locust counters/history; failure causality cannot be inferred from counts alone |
| eBPF collector and controller CPU/memory | New-run instrumentation exists; historical values cannot be reconstructed |
| Per-agent RSS | Measurable in isolated replay profiles; logical agents share memory in the live controller |
| Kernel attachment, same-bridge packet blocking and rollback | Require the opt-in Linux acceptance tests on the deployed lab |
| Full production milestone acceptance | Requires a real 30-minute baseline, complete matrix and at least ten eligible repetitions per condition |

Runs with unavailable or invalid clocks, telemetry loss, missing truth, unfinished recipes or absent verification are retained with explicit exclusions. Unmatched events are not treated as benign. Uncontained attacks remain censored; a conditional verified-success mean is not substituted for unconditional MTTC. Static preflight and synthetic dry-run policies have no invented reaction latency.

## Completion procedure for the measured study

Prepare and validate the Mini PC/laptop lab using [the experiment guide](EXPERIMENTS.md), including the fixture topology, Host 2 workers and synchronized clocks. Run the opt-in kernel, catalog and LangGraph/analysis acceptance tests. Collect the real baseline and full matrix, retain all excluded/failed runs, and obtain replacement eligible trials where needed. Generate the M8 report with [the analysis CLI](ANALYSIS.md), review coverage/denominators/clock bounds/censoring, and only then draw comparative performance conclusions.

The code is ready to collect and analyze those measurements; this report deliberately leaves unmeasured results unavailable.
