#!/bin/bash
# Live end-to-end on the WSL2 single-host lab: benign load + lateral attack -> eBPF -> IF alert -> tc/eBPF block -> rollback
cd "$(dirname "$0")/.."
export DOCKER_HOST=unix:///var/run/docker-native.sock
D="sudo env DOCKER_HOST=$DOCKER_HOST docker"
RUN=data/runs/e2e-$(date +%H%M%S)
python3 - "$RUN" <<'EOF'
import json, sys
c = json.load(open("configs/enforcement.json"))
c["output_dir"] = sys.argv[1]
json.dump(c, open("/tmp/ztm-e2e.json", "w"), indent=2)
EOF
export ZTM_ENFORCEMENT_TOKEN=$(openssl rand -hex 32)
T="Authorization: Bearer $ZTM_ENFORCEMENT_TOKEN"
banner(){ echo; echo "=================== $* ==================="; }

banner "1. start controller (live eBPF telemetry, manual-approve, tc-ebpf backend)"
sudo env DOCKER_HOST=$DOCKER_HOST ZTM_ENFORCEMENT_TOKEN=$ZTM_ENFORCEMENT_TOKEN ZTM_CONFIG=/tmp/ztm-e2e.json \
  .venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 > ~/controller.log 2>&1 &
for i in $(seq 1 60); do curl -s 127.0.0.1:8000/health >/dev/null && break; sleep 1; done
curl -s 127.0.0.1:8000/health; echo
sleep 8; curl -s 127.0.0.1:8000/telemetry-health; echo

banner "2. benign shopping traffic (Locust) for the whole run"
.venv-load/bin/python -m lab.cli --output data/lab load --host http://10.77.10.11:8080 --users 10 --rps 10 --duration 150s > ~/load-e2e.log 2>&1 &
LOAD=$!
sleep 40
echo "alerts during benign-only period: $(curl -s 127.0.0.1:8000/alerts | python3 -c 'import json,sys; print(len(json.load(sys.stdin)))')"

banner "3. lateral movement from api-2 (foothold): decoy-3:8080 burst + port sweep of postgres-1"
$D exec -i clab-ztm-api-2 python - <<'EOF'
import socket, time
def tcp(ip, port):
    s = socket.socket(); s.settimeout(0.3)
    try: s.connect((ip, port)); return True
    except OSError: return False
    finally: s.close()
ok = sum(tcp("10.77.30.203", 8080) for _ in range(40))
swept = sum(tcp("10.77.30.51", p) for p in range(5400, 5460))
print(f"api-2 -> decoy-3:8080 succeeded {ok}/40; swept 60 ports on postgres-1, open={swept}")
EOF
echo "waiting 25s for the detector window..."; sleep 25

banner "4. alerts + proposed policies"
curl -s 127.0.0.1:8000/alerts | python3 -c '
import json,sys
a=json.load(sys.stdin); print("alerts:", len(a))
for x in a[-5:]: print("  ", {k:x.get(k) for k in ("source","destination","dst_port","score","explanation") if k in x})'
curl -s 127.0.0.1:8000/policies > /tmp/pol.json
python3 - <<'EOF'
import json
p = json.load(open("/tmp/pol.json")); items = p if isinstance(p, list) else p.get("policies", p)
print("policies:", len(items))
for x in items[-8:]: print("  ", {k: x.get(k) for k in ("policy_id","state","source","destination","port") if k in x})
EOF
PID=$(python3 - <<'EOF'
import json
p = json.load(open("/tmp/pol.json")); items = p if isinstance(p, list) else p.get("policies", p)
c = [x for x in items if x.get("state") in ("proposed","validated") and str(x.get("port")) == "8080" and x.get("dst_ip") == "10.77.30.203"]
c = c or [x for x in items if x.get("state") in ("proposed","validated")]
print(c[-1]["policy_id"] if c else "")
EOF
)
echo "chosen policy: $PID"
[ -z "$PID" ] && { echo "NO POLICY PROPOSED"; tail -30 ~/controller.log; }

if [ -n "$PID" ]; then
banner "5. approve -> tc/eBPF filter attached + verified"
curl -s -X POST -H "$T" 127.0.0.1:8000/policies/$PID/approve | python3 -m json.tool | head -40
echo "--- tc/eBPF filters now attached on host-side veths:"
for v in $(ip -o link | awk -F': ' '{print $2}' | cut -d@ -f1); do
  for dir in ingress egress; do
    out=$(sudo tc filter show dev "$v" $dir 2>/dev/null | grep -m1 'bpf'); [ -n "$out" ] && echo "  $v ($dir): $out"
  done
done
echo "--- api-2 -> decoy-3:8080 now:"; $D exec clab-ztm-api-2 python -c "import socket;s=socket.socket();s.settimeout(2);print('CONNECTED' if s.connect_ex(('10.77.30.203',8080))==0 else 'BLOCKED')"
echo "--- benign checkout still works:"; .venv/bin/python -m lab.cli smoke --host http://10.77.10.11:8080 | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["status"], "order", d["order_id"])'

banner "6. rollback"
curl -s -X POST -H "$T" 127.0.0.1:8000/policies/$PID/rollback | python3 -c 'import json,sys; d=json.load(sys.stdin); print("state:", d.get("state"))'
echo "--- api-2 -> decoy-3:8080 after rollback:"; $D exec clab-ztm-api-2 python -c "import socket;s=socket.socket();s.settimeout(2);print('CONNECTED' if s.connect_ex(('10.77.30.203',8080))==0 else 'BLOCKED')"
fi

banner "7. audit trail"
curl -s 127.0.0.1:8000/policy-audit | python3 -c '
import json,sys
a=json.load(sys.stdin); a=a if isinstance(a,list) else a.get("audit",a)
for x in a:
    if x.get("policy_id") == sys.argv[1]:
        t = x.get("trigger", {}); v = x.get("verification")
        print("  ", x["timestamp"][11:23], x["transition"].ljust(12), ("verification=" + json.dumps(v)) if v else "")
t = next(x["trigger"] for x in a if x.get("policy_id") == sys.argv[1])
from datetime import datetime as D
d = (D.fromisoformat(t["detected_wall"]) - D.fromisoformat(t["indicator_wall"])).total_seconds()
print(f"   first attack packet seen by eBPF -> policy proposed: {d:.2f} s (single run, single host)")' "$PID" 2>/dev/null
wait $LOAD; echo "locust:"; grep Aggregated ~/load-e2e.log | tail -2 | head -1
sudo pkill -INT -f "uvicorn app.main:app"; sleep 3
echo "run dir: $RUN"
