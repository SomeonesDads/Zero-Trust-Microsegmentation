# M6/M7 experiment guide

M6 implements catalog recipes and ground truth. M7 captures/trains the normal baseline, randomizes paired repeated conditions, supervises Host 2 Locust and the controller, and runs the comparison baselines. These are executable workflows; offline tests do not establish that the two-host deployment or a production sweep has passed.

## Prepare the isolated lab

Use the M2 host preparation, private dedicated link, forwarding restrictions, BCC/conntrack and M5 kernel prerequisites. Both hosts need chrony/NTP with synchronized clocks. The M6 topology is opt-in: `configs/lab-m6.json` adds a SQLi fixture and SSH fixture to the base 15 containers (17 total). A disposable N03 replica raises this to 18; Suricata adds one container, so the peak is 19. The baseline topology configuration stays at 15 containers.

On Host 1, using the repository virtual environment:

```bash
python -m lab.cli --config configs/lab-m6.json --output data/lab-m6 secrets
sudo .venv/bin/python -m lab.cli --config configs/lab-m6.json --output data/lab-m6 prepare --interface lab0 --apply
sudo .venv/bin/python -m lab.cli --config configs/lab-m6.json --output data/lab-m6 build
sudo .venv/bin/python -m lab.cli --config configs/lab-m6.json --output data/lab-m6 deploy
sudo .venv/bin/python -m lab.cli --config configs/lab-m6.json --output data/lab-m6 verify
sudo docker build -t ztm-suricata:m7 -f services/suricata/Dockerfile .
```

Use the actual dedicated lab NIC in place of `lab0`. Update `configs/attacks.json` / the experiment config's nested `harness` accordingly. The private `lab.env` contains shopping credentials and separate fixture credentials. Keep it on Host 1 with mode 0600. Credentials are sent to the load/attack workers over encrypted SSH stdin, not command-line arguments or result artifacts. The SQL fixture additionally needs its Redis password; rebuild/redeploy fixture images when upgrading from an earlier M6 checkout.

On Host 2, put the same checkout at `/opt/ztm`, install `load/requirements.txt` in its Python environment, and install Nmap, sshpass, OpenSSH client/server and iproute2. Set `harness.host2_python` to the absolute Python path with Locust installed (e.g. `/opt/ztm/.venv/bin/python`). The two standalone worker files live at `/opt/ztm/app/experiments/{worker,load_worker}.py`; the shopping file imports the checkout's `lab` package. Configure the dedicated route with the same lab configuration:

```bash
sudo /opt/ztm/.venv/bin/python -m lab.cli --config /opt/ztm/configs/lab-m6.json host2-route --interface lab0 --apply
sudo /opt/ztm/.venv/bin/python -m lab.cli --config /opt/ztm/configs/lab-m6.json verify-host2 --interface lab0
```

Host 1's root experiment supervisor needs noninteractive key-based SSH to `root@10.77.0.2` with an already verified known-host key. The workers bind the configured source IP and lab interface. Nmap's raw SYN scan requires root; Host 1 also needs namespace-entry and BPF/network-administration privileges. Do not run a separate M5 controller or another attack/load generator during an experiment. The M7 CLI serializes its own live supervisors with a private lab lock; M5 programs use their own ownership journals.

## M6 catalog and ground truth

```bash
python -m app.experiments.harness plan --scenario A11
python -m app.experiments.harness simulate --scenario all --output data/m6-synthetic
sudo .venv/bin/python -m app.experiments.harness live --scenario A11 \
  --enable-real-attacks --lab-range 10.77.0.0/16 \
  --env-file data/lab-m6/lab.env --output data/m6-live-a11
```

Planning runs no commands. Simulation uses deterministic logical timestamps, samples at most 64 operations per phase by default, and records planned versus sampled counts. For example, A05's real recipe covers ports 1–65535; a synthetic sample is not a complete real scan. Synthetic labels/events are explicitly marked.

Live labels record actual attempt time bounds, source socket ports when available, runtime generations, targets, connection outcomes, host/boot identity and separate application indicators. SSH CLI attempts cannot expose an exact source port; raw SYN scans produce a packet-probe range label rather than invented socket events. An unsuccessful attempt remains an attempted malicious connection. `ground_truth.classify` returns unknown for unmatched or ambiguous events, never an implicit benign label.

A10–A12 use a token-gated, intentionally vulnerable SQLite fixture. Injection recovers a temporary capability; only that capability permits fixed Redis AUTH/PING or Postgres handshake actions. It provides no shell route and performs no DB write or data extraction. The hardened shopping API remains parameterized. A16 emulates already established footholds by executing fixed actions in service network namespaces; it does not claim to exploit the shopping API. HTTP payload indicators alone are not lateral-connection labels.

Web/auth data-tier paths are temporary owned veth pairs. Identity propagation gets six seconds by default; the harness leaves resources present for ten seconds after actions for a detector response. N02 restarts auth-1 and repairs its original application interface when Docker's `network=none` loses Containerlab wiring. N03 creates a labelled, disposable API replica, then removes only that replica. A20 verifies overlap between its foreground spike and lateral step when clocks are valid.

Clock reports from both hosts are saved at scenario start and end. Both chrony states must be valid, and the conservative sum of their absolute offsets must be at most 5 ms. Invalid start clocks abort before attack actions. The M6 diagnostic `--allow-unsynced` option still marks latency invalid; M7 does not use that override. Kernel connect/accept probes cannot see every raw SYN packet in A02; retain conntrack and IDS evidence and treat visibility gaps as observability limitations.

## M7 commands

`configs/experiments.json` defaults to 1,800 seconds of benign shopping traffic, ten repetitions per scenario/load/variant, load levels 100/500/1000/2000 HTTP requests/s, all 20 attacks and three negatives, and four comparison variants (3,680 trials). The order is seeded and randomized; each scenario/load/repetition shares its attack seed across variants. Reductions require `development: true`; `configs/experiments-dev.json` supplies a 60-second baseline and a 12-trial rehearsal.

First inspect/rehearse without root or networking:

```bash
python -m app.experiments.runner plan
python -m app.experiments.runner baseline --config configs/experiments-dev.json --output data/m7-sim-baseline
python -m app.experiments.runner sweep --config configs/experiments-dev.json \
  --baseline data/m7-sim-baseline --output data/m7-sim-sweep
```

Simulation trains the actual Isolation Forest, supplies explicitly synthetic warm-up connections, replays catalog samples through the shared dry-run agents, and projects the fixed allow-list. Suricata configuration is generated but its engine is not executed. SIEM correlation is rehearsed without waiting 60 seconds. All measured throughput/connection-rate/latency fields remain null or invalid. No synthetic alert rate is presented as a real IDS result.

For real runs on the prepared two-host lab, use a reviewed experiment configuration and fresh output directories:

```bash
sudo .venv/bin/python -m app.experiments.runner baseline --mode live \
  --enable-real-attacks --enable-real-enforcement --lab-range 10.77.0.0/16 \
  --env-file data/lab-m6/lab.env --output data/m7-baseline
sudo .venv/bin/python -m app.experiments.runner sweep --mode live \
  --enable-real-attacks --enable-real-enforcement --lab-range 10.77.0.0/16 \
  --env-file data/lab-m6/lab.env --baseline data/m7-baseline --output data/m7-sweep
```

The baseline command requires the same two live gates for a consistent CLI, but performs only benign capture/training. It waits for eBPF and Locust readiness, measures the configured duration with no mitigation, captures complete telemetry, then performs chronological training/held-out calibration. Training fails on observed telemetry loss or clock invalidity. Production sweeps reject short/development baselines, modified model hashes, differing topology, calibration/window mismatch and synthetic models.

Each trial starts fresh agents and Locust, warms up for at least one detector window, invokes the M6 harness, and observes for the configured tail (plus the SIEM shipping delay for that variant). Temporary attack interfaces remain until rollback. The reference policy agent runs in explicit auto-approve mode. A proposal rejected for stale attribution or an unreachable pre-enforcement target is audited and collection continues; unexpected kernel/verification/rollback failures stop the sweep. No verified block is credited for a closed port.

An active mitigation can interrupt a later scenario step. Such trials retain partial labels and set `attack_execution_completed=false`; they do not automatically count as successful containment and are conservatively excluded by `measurement_eligible`. Likewise, clocks, ring/queue/conntrack loss, analysis drops, shipping drops, capture-stat drops or rotated pipeline evidence invalidate measurement eligibility. Review these flags and collect replacement eligible trials before reporting ten measured repetitions. Run status records workflow completion, separately from scientific eligibility.

## Comparison implementations

| Variant | Executed live behavior | Scope and limits |
|---|---|---|
| adaptive | Trained Isolation Forest plus the existing observer and M5 verified tc/eBPF response | Scores and policy transitions retained; unresolved external sources cannot be container-quarantined. |
| static | Baseline-derived fixed IP/port allow-list, attached to both hooks of every lab veth | New/restarted veths receive the same frozen policy; graph permissions never adapt. Preflight verifies blocked web→Redis, healthy target, essential control and restored traffic after rollback. |
| suricata | A separate host-network Suricata container captures only the three owned lab bridges; EVE alerts feed the same M5 response | Connection bursts, login rate, fixture SQLi URI, specific unexpected data sources and decoys. Low-and-slow traffic can evade rate rules; SSH password semantics and compromise over normal tuples are invisible. Raw EVE and `coverage.json` document the actual signals. |
| siem-emulated | The same collector feeds bounded log shipping, central IF correlation and the same M5 playbook | At least 60 seconds from local receipt to central delivery per event; original timestamps remain intact. This is an emulation, not a commercial SIEM measurement. Overflow is reported as loss. |

The static output includes `networkpolicies.json` and `allowlist.json`. Kubernetes policies are artifacts only, with required `ztm.lab` and `ztm.endpoint` labels; no cluster is assumed. tc enforces their **IPv4/TCP connection projection** in this Containerlab lab. Kubernetes default-deny can restrict other protocols, and CNI NAT may change `ipBlock` interpretation. The tc comparison intentionally passes ARP, non-TCP, IPv6 and traffic outside its lab scope. Operator-essential Host2→web and the configured control tuple are listed separately from learned edges. Incomplete benign coverage can cause false drops; that is an observed property of the frozen baseline, not an adaptive update.

Suricata's Dockerfile installs the Debian package; manifests save the resulting image ID and engine version rather than assuming a fixed package revision. Keep the built image for reproducibility. Capture disables checksum verification for virtual-interface offload; this is recorded in the executable start command. The IDS has no `containerlab` label, preventing its host namespace from entering the telemetry identity registry. Its owned container is stopped/removed after each trial. Detection coverage must be assessed from EVE alerts, never inferred from the catalog's attack labels.

## Evidence and recovery

Baseline and trial manifests save git commit/dirty status, implementation/config/topology/model hashes, seeds, detector threshold, kernel/tool versions, host loads, lab container counts, clock reports, telemetry completeness and requested versus achieved HTTP rates. Suricata's additional container/image ID is recorded separately. N03 resource labels record its transient replica. Locust's original stats/failures/exceptions/history CSVs are transferred back and retained. `achieved_http_rps` is Locust's observed aggregate rate over the load session, including startup/warm-up/observation/rollback; use timestamped history for narrower attack intervals. `connection_events_per_second` counts collector connection events over their actual capture coverage and is not HTTP RPS.

Artifacts include `events.jsonl` (raw normalized capture), `attacks/labels.jsonl`, pipeline events/scores/findings/policies/audit, static decisions and Suricata EVE/stats as applicable. Capture budgets fail before overwriting raw evidence. IF rows use the original bounded chronological reservoir/calibration implementation. M8 adds process CPU/RSS/PSS samples in `resources.jsonl`, active per-agent thread CPU and correlated finding-to-policy timestamps. The controller agents share an address space; per-agent RSS is measured separately in isolated dry-run replay profiles. Host load averages are not presented as per-agent CPU measurements. See [M8 analysis](ANALYSIS.md).

Use `sweep ... --resume` with exactly the same config, code, git commit, model and output directory to skip completed trials. Existing failed/partial trial directories are never overwritten or silently counted; inspect/recover them and start a new sweep directory for retries. A failed sweep saves its failed condition and completed count. Keep all artifacts, including ineligible runs.

Graceful shutdown stops workers and rolls back owned policies before removing temporary wiring. For a hard crash, retain journals and recover each affected trial before running another supervisor:

```bash
sudo .venv/bin/python -m app.experiments.runner cleanup --output data/m7-sweep/TRIAL_ID \
  --enable-real-attacks --enable-real-enforcement --lab-range 10.77.0.0/16
sudo .venv/bin/python -m app.experiments.harness cleanup --output data/m7-sweep/TRIAL_ID/attacks \
  --enable-real-attacks --lab-range 10.77.0.0/16
```

M7 cleanup recovers the common tc journal, removes only a matching owned IDS container and restores/removes its own resources. M6 cleanup handles a scenario journal left during namespace changes. A broken SSH stdin stops the remote load worker; its bounded watchdog also prevents indefinite load after loss of the supervisor. Never flush tc filters or delete unrelated interfaces manually to make a test pass.

## Validation

```bash
python -m pytest -q
# Explicitly enabled acceptance on the deployed lab (runs real actions):
sudo env ZTM_M6_LINUX_LAB=1 .venv/bin/python -m pytest -q tests/test_m6_linux.py
sudo env ZTM_M7_LINUX_LAB=1 .venv/bin/python -m pytest -q tests/test_m7_linux.py
```

The M7 acceptance test uses the development configuration by default, so it does not substitute for the 30-minute baseline/full production matrix. Optional environment overrides: `ZTM_EXPERIMENT_CONFIG`, `ZTM_LAB_ENV` and `ZTM_LAB_RANGE`. Offline tests cover matrix balancing and seeds, integrity/type guards, training/replay, ownership recovery, the actual static C matcher/BPF compilation, delayed shipping/loss, load protocol and failure manifests. Real Linux tests skip unless explicitly enabled.

References: [Locust CSV semantics](https://docs.locust.io/en/2.32.4/retrieving-stats.html), [urllib3 source binding](https://urllib3.readthedocs.io/en/stable/reference/urllib3.connection.html), [Suricata capture/rule CLI](https://docs.suricata.io/en/suricata-7.0.15/command-line-options.html), [Suricata thresholding](https://docs.suricata.io/en/suricata-7.0.14/rules/thresholding.html), [Nmap SYN scan](https://nmap.org/book/man-port-scanning-techniques.html), and [sshpass pipe credentials](https://manpages.debian.org/bookworm/sshpass/sshpass.1.en.html).
