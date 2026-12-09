# Single-host live run on WSL2 (stand-in for the Mini PC)

First run of the lab on a real Linux kernel: Windows laptop, WSL2 Ubuntu 22.04, kernel
`6.18.33.2-microsoft-standard-WSL2`, run on 2026-12-09. Host 2 is not involved; benign
Locust traffic is generated from the same machine. This shows that kernel attachment,
attribution, detection and enforcement work on a real kernel. It is not the two-host
testbed and does not produce experiment numbers (MTTC, ROC, load sweeps).

## Results

| Check | Result |
|---|---|
| Offline suite on Linux | 177 passed, 8 skipped |
| `lab.cli deploy` + `verify` | 15 containers, login/cart/checkout OK on both web replicas |
| `tests/test_linux_lab.py` (BCC kprobes, attribution, conntrack, zero loss) | PASSED |
| `tests/test_m5_linux.py` (same-bridge tc/eBPF block, benign control flow, rollback, unrelated filters untouched) | PASSED |
| Live baseline | 300 s capture with Locust at 10 req/s, 371 eligible events, model trained from eBPF + conntrack |
| Live end-to-end (`scripts/live_e2e_demo.sh`) | api-2 → decoy-3:8080 burst and a 60-port sweep of postgres-1 raised alerts; approved policy reached `verified` (filters attached, offending flow blocked, target healthy, control flow OK); checkout still worked; rollback restored the flow; 1510 Locust requests, 0 failures |
| eBPF indicator → policy proposed | 0.13–0.32 s across runs (single host, not a benchmark) |

Not established here: `test_m6_linux.py`, `test_m7_linux.py`, `test_m8_linux.py`. They
need Host 2 over SSH and two chrony-synchronized clocks (offset ≤ 5 ms); WSL2 reported
~160 ms.

Observed false positives: the model came from only 5 minutes of traffic. In one run the
normal edge api-1 → postgres-1:5432 was flagged 7 times during the Locust start-up login
burst (connection_rate 1.5/s). With manual approval nothing was blocked. A 30-minute
baseline as specified should reduce this; it has not been measured.

## Fixes found by the real kernel

Offline tests mocked these paths, so they only failed on a real host:

1. `app/telemetry/collector/tcp.c`: BCC has no `BPF_LRU_HASH` macro; now
   `BPF_TABLE("lru_hash", ...)`. Socket fields are read with explicit
   `bpf_probe_read_kernel`, because BCC did not rewrite the dereference of a `struct sock *`
   loaded from a map and the verifier rejected `connect_return`.
2. `app/telemetry/conntrack.py`: conntrack-tools 1.4.6 (Ubuntu 22.04) rejects `-f` with
   `-E`, so it was dropped (the lab netns are IPv4-only and the parser ignores IPv6). Recent
   kernels only register conntrack hooks in a netns on demand, so the reader now installs an
   owned, accept-only nft table `inet ztm_ct` in each lab netns before listening.
3. `lab/topology.py`: Containerlab 0.83 rejects `network-mode` on bridge nodes. The
   settings moved from `topology.defaults` to `topology.kinds.linux`.

## Host setup used

- WSL2 has no root password prompt for automation; a temporary NOPASSWD sudoers entry was used.
- Docker Desktop containers live in a different namespace than the WSL distro, so the
  controller cannot `nsenter` them. A separate native `dockerd` ran on
  `unix:///var/run/docker-native.sock` (systemd unit `docker-native`); every lab command used
  `DOCKER_HOST=unix:///var/run/docker-native.sock`.
- Ubuntu 22.04's BCC 0.18 cannot compile against 6.18 headers. BCC v0.35.0 was built from
  source with LLVM 14, with `src/cc/compat/linux/virtual_bpf.h` regenerated from the running
  kernel's `kheaders` uapi `bpf.h`. Load `kheaders` (`modprobe kheaders`) first.
- containerlab 0.83.0 (release .deb), clang 14, iproute2 5.15 (libbpf 0.5), conntrack 1.4.6,
  nftables, chrony, bpftool from linux-tools-generic.
- The dedicated Host 1 link was emulated with a dummy interface: `ip link add lab0 type dummy;
  ip addr add 10.77.0.1/30 dev lab0`.
- Locust ran from a separate venv without system site-packages (`.venv-load`), because
  Ubuntu's `python3-zope.interface` shadows `zope.event` in a `--system-site-packages` venv.
  The main `.venv` needs system site-packages to import BCC.

## Commands

```bash
export DOCKER_HOST=unix:///var/run/docker-native.sock
python -m lab.cli secrets
sudo env DOCKER_HOST=$DOCKER_HOST .venv/bin/python -m lab.cli prepare --interface lab0 --apply
sudo env DOCKER_HOST=$DOCKER_HOST .venv/bin/python -m lab.cli build
sudo env DOCKER_HOST=$DOCKER_HOST .venv/bin/python -m lab.cli deploy
sudo env DOCKER_HOST=$DOCKER_HOST .venv/bin/python -m lab.cli verify
sudo env DOCKER_HOST=$DOCKER_HOST ZTM_LINUX_LAB=1 ZTM_M5_LINUX_LAB=1 \
  .venv/bin/python -m pytest -v tests/test_linux_lab.py tests/test_m5_linux.py
# baseline: Locust from .venv-load in the background, then
sudo env DOCKER_HOST=$DOCKER_HOST .venv/bin/python -m app.telemetry.live --duration 300 --output data/baseline-wsl
sudo .venv/bin/python -m app.training --capture data/baseline-wsl --output data/models/baseline.json
bash scripts/live_e2e_demo.sh
```

## Update 2026-12-09: Host 2 emulation and M6/M8

To run the two-host tests on one machine, Host 2 is emulated as a separate network namespace (`host2`). It is joined to Host 1 by a veth pair: `lab0` 10.77.0.1/30 on Host 1 and 10.77.0.2/30 inside the namespace, with a route to 10.77.10.0/24. An sshd runs in the namespace on 10.77.0.2 (root key only), and `/opt/ztm` points at the checkout. The kernel and clock are shared with Host 1, so this is an emulation, not two machines.

- `lab.cli verify-host2` passed: from Host 2, only the web tier is reachable.
- Chrony needs `SYNC_IN_CONTAINER="yes"` in `/etc/default/chrony`, plus a refclock on the Hyper-V PTP clock (`refclock PHC /dev/ptp_hyperv poll 3 dpoll -2`). Even with that, the WSL clock sometimes jumps 15–50 ms. When the offset exceeds the 5 ms bound, the harness correctly refuses or invalidates the run. Retry in a window where `chronyc tracking` reports a small offset.
- Suricata image: `debian:bookworm-slim` no longer ships suricata, so the image is now based on `ubuntu:24.04` (Suricata 7.0.3).
- `configs/experiments-dev-wsl.json` is the development matrix with `host2_python` pointing at a venv that has locust.
- A 30-minute baseline (3,636 events, held-out calibration FPR 0.97%) gave zero alerts during the benign period of the e2e run. While a container is attacking, its normal edges can also be flagged, because the features are per instance.

M6 Linux results (`tests/test_m6_linux.py`, lab-m6 topology, 17 containers):

| Scenario | Result |
|---|---|
| A11 | passed |
| A13 | passed after a retry (the first run was invalidated by the clock gate) |
| N02 | passed after a retry (clock gate) |
| N03 | passed after fixing the veth alias bug below |

M8 (`tests/test_m8_linux.py`): the first attempt aborted before baseline capture because the clocks were outside the bound. See the thread or the latest commit for retry status.

Fourth real-kernel bug: on this kernel, `ip link add ... alias X type veth` does not set the alias. `LabResources.close()` then refused to delete the owned `m6h*` links ("owned link cleanup failed"). That made N03 and the M8 sweep fail. The fix sets the alias explicitly after creating the link.
