# Zero-Trust Microsegmentation — M1–M8

This repository contains the simulation core, Containerlab testbed, Linux eBPF/conntrack telemetry, scoped tc/eBPF containment, attack/experiment runners, M8 analysis and reporting, and a LangGraph adapter over the reference agents. Simulation and dry-run remain the defaults. Real two-host acceptance and production experiments must run on the prepared lab; no live results are claimed by the offline checks.

- [M6/M7 setup, commands, baselines and evidence](docs/EXPERIMENTS.md)
- [M8 analysis, resource measurements and LangGraph](docs/ANALYSIS.md)
- [Final implementation report and evidence status](docs/FINAL_REPORT.md)
- [Source specification and milestone acceptance](SPECS.MD)

## Run

```powershell
py -3.10 -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m pytest -q
python -m app.main
```

The simulation API can be served with `uvicorn app.main:app`. Endpoints include `/health`, `/events`, `/graph`, `/alerts`, `/policies`, `/agent-status`, `/telemetry-health`, `/scores`, `/policy-audit`, and `/experiment-results`. The last endpoint reads only the explicitly configured M8 summary path. Use `python -m scripts.offline_smoke` to test capture generation, held-out calibration, model persistence, and replay without Linux privileges.

Simulator, replay, and live sources share one async telemetry interface. NetworkX maintains service and instance graphs. Isolation Forest uses bounded windows and independent baseline calibration. JSONL artifacts preserve scores and policy lifecycle audits. The static comparison generates NetworkPolicy artifacts and applies their fixed IPv4/TCP allow-list projection with lab tc/eBPF filters.

## Environment verification

The M2–M4 development session ran offline tests on Windows with Python 3.10.5. Ubuntu WSL exposes kernel 6.18.33.2 and BTF, but BCC, Containerlab, conntrack, and chrony were missing; Docker Engine was not available. Run the documented Linux acceptance tests on the Mini PC and laptop before claiming real deployment or telemetry success.

A later single-host run on WSL2 (kernel 6.18) deployed all 15 containers, passed the base-lab and M5 Linux acceptance tests, and completed a live detect → approve → tc/eBPF block → rollback cycle. It also found and fixed three real-kernel bugs. Details, setup and limits are in [docs/WSL2_SINGLE_HOST.md](docs/WSL2_SINGLE_HOST.md). The M6–M8 two-host tests have still not run.

## Safety and limitations

Simulation remains the default. The lab CLI can deploy containers, configure owned bridges/firewall tables with explicit apply commands, and open allow-listed lab test connections. Live telemetry requires Linux, BCC, kernel support, and privileges. Packet blocking requires the explicit M5 configuration below. All outputs distinguish simulator/replay/live sources. Linux kernel attachment and two-host deployment need acceptance testing on the target hardware; offline tests alone do not establish those results.

## M5: scoped tc/eBPF containment

M5 attaches a direct-action BPF classifier to **both ingress and egress of the source container's host-side veth** using `clsact`. It drops IPv4/TCP traffic matching the source IP, destination IP, and destination port, including the reverse path. Traffic between containers on the same bridge traverses these veth hooks. Other ports, addresses, protocols, and ARP continue through the remaining tc filters (`TC_ACT_UNSPEC`). This implements the spec's offending-flow quarantine option; it does not isolate every path of a container. IPv6 and VLAN-tagged Ethernet frames are outside this backend's current scope. Non-initial IP fragments pass; dropping the matching initial fragment prevents reassembly of the blocked flow.

The backend resolves fresh Containerlab identities, checks runtime generations and reciprocal veth indexes, and restricts all probes and policies to the configured lab subnets. A policy requires an exact port and both container IDs/IPs. Ambiguous or stale attribution is rejected. Runtime approval modes cannot use simulator or replay input.

Every `verified` transition requires owned filters on both hooks, a failed TCP connection from the source, a successful local connection at the destination (so a stopped service cannot count as containment), and a successful configured benign control connection. The offending and control paths must be reachable before attachment. Policies for closed/unreachable ports are rejected because containment could not be verified. Probes make TCP connections without application payloads; they appear in telemetry. Choose a control flow representing an essential reachable lab path; the backend refuses to block that flow.

On the Linux lab host, install clang with its BPF target, Linux development headers (`linux-libc-dev`), iproute2 with BPF ELF/libbpf support, Docker, and util-linux (`nsenter`), in addition to the live telemetry prerequisites. Run the controller as root on the host so it can enter network namespaces, inspect Docker, load BPF, and administer tc. The underlying operations require `CAP_NET_ADMIN`, `CAP_BPF`/`CAP_PERFMON` (or legacy `CAP_SYS_ADMIN`) and namespace-entry privileges; this implementation intentionally requires root. The default controller container remains a simulation container.

1. Deploy and validate M2/M3 on the isolated lab. Capture benign traffic and train a real model:

   ```bash
   sudo .venv/bin/python -m app.telemetry.live --duration 300 --output data/baseline-m5
   sudo .venv/bin/python -m app.training --capture data/baseline-m5 --output data/models/baseline.json
   ```

2. Review `configs/enforcement.json`. Its control flow is `api-1 → decoy-4:8080`; replace it with your essential lab flow if needed. Use a new `output_dir` for every run and retain the same private `enforcement_state_dir` across restarts. The example uses `manual-approve`. Use `auto-approve` explicitly for automated experiments.

3. Set a bearer token and start a **single controller worker** bound to localhost:

   ```bash
   export ZTM_ENFORCEMENT_TOKEN="$(openssl rand -hex 32)"
   sudo --preserve-env=ZTM_ENFORCEMENT_TOKEN env ZTM_CONFIG=configs/enforcement.json \
     .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
   ```

4. Read `/policies`, then approve or roll back a returned policy ID:

   ```bash
   curl -X POST -H "Authorization: Bearer $ZTM_ENFORCEMENT_TOKEN" \
     http://127.0.0.1:8000/policies/POLICY_ID/approve
   curl -X POST -H "Authorization: Bearer $ZTM_ENFORCEMENT_TOKEN" \
     http://127.0.0.1:8000/policies/POLICY_ID/rollback
   ```

`/policy-audit` and the run's `audit.jsonl` record each lifecycle transition with wall/monotonic timestamps and verification evidence, including failures. Approvals and rollbacks run off the event loop and serialize with automated enforcement. Graceful exit rolls back active filters. A locked, fsynced journal records attachment intent before mutation and program IDs/tags afterward. After a crash, restart with the **same state directory** to remove surviving owned filters before processing new events. Recovery actions are recorded in `recovery-audit.jsonl`. An ownership mismatch stops recovery and preserves the journal for inspection. A hard crash can leave blocking filters until recovery runs.

No command flushes filters or replaces qdiscs. Rollback removes only exact owned filter handles and verifies their absence and restored traffic when the original containers remain available. Empty clsact qdiscs are retained to preserve filters another process may attach. Existing earlier tc rules can affect classification; the TCP verification must succeed before containment is reported.

Run offline checks with `python -m pytest -q`. On an **already deployed** isolated Linux lab, run the M5 acceptance test explicitly:

```bash
sudo env ZTM_M5_LINUX_LAB=1 .venv/bin/python -m pytest -q tests/test_m5_linux.py
```

This test checks same-bridge blocking, continued benign connectivity, restored traffic after rollback, and preservation of existing filters. Offline tests exercise the C packet matcher natively, compile the actual eBPF ELF object, and test policy/configuration, ownership, partial failures, recovery, and API controls using mocked kernel commands. Real kernel loading and packet blocking remain unverified until the opt-in test passes on the target host.

Implementation references: [iproute2 tc-bpf](https://man7.org/linux/man-pages/man8/tc-bpf.8.html), [iproute2 BPF filter JSON/ownership fields](https://github.com/iproute2/iproute2/blob/main/tc/f_bpf.c), and [kernel tc return-code definitions](https://github.com/torvalds/linux/blob/master/include/uapi/linux/pkt_cls.h).

## M7: reproducible experiments

The default matrix uses a 30-minute benign baseline, A01–A20 plus N01–N03, four load levels (100/500/1,000/2,000 requested HTTP requests/s), ten repetitions, and adaptive/static/Suricata/SIEM-emulation variants: 3,680 trials. The SIEM emulation ships events with at least 60 seconds of delay. Runs record requested and achieved HTTP throughput separately from connection-event rates, clock validity, telemetry loss, calibrated threshold, seeds, software versions and code/model/config hashes.

Start with a read-only plan or a small synthetic rehearsal:

```bash
python -m app.experiments.runner plan
python -m app.experiments.runner baseline --config configs/experiments-dev.json --output data/m7-dev-baseline
python -m app.experiments.runner sweep --config configs/experiments-dev.json \
  --baseline data/m7-dev-baseline --output data/m7-dev-sweep
```

The rehearsal trains the detector and exercises dry-run comparisons. It generates Suricata configuration without running the IDS, records no measured RPS or containment latency, and keeps synthetic manifests separate from real-testbed data. See [the experiment guide](docs/EXPERIMENTS.md) for live setup, explicit attack/enforcement gates, crash recovery and opt-in acceptance tests.

## M8: analysis and LangGraph

Generate a standalone report with ROC/AUC, precision/recall/F1/FPR, edge metrics, confidence intervals, containment/reaction CDFs, stage timings, benign-request failures and resource measurements:

```bash
python -m app.metrics.analysis --sweep data/m7-dev-sweep --output data/m8-report
python -m app.main --config configs/simulation-langgraph.json
```

The analyzer writes `report.html`, JSON/CSV results, source hashes, a SQLite sample index, and PNG/SVG/PDF figures. Synthetic runs have no measured containment or HTTP-throughput claims. Missing/ambiguous truth stays unknown, incomplete trials remain visible, and uncontained attacks remain censored in latency analysis. LangGraph uses the same agent operations, queue, approval gates and rollback lifecycle; asyncio remains the default. See [the M8 guide](docs/ANALYSIS.md) for profiling, live requirements and interpretation.

