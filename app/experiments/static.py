"""Fixed baseline graph, NetworkPolicy artifacts, and equivalent lab TCP filters."""
from hashlib import sha256
import ipaddress
import json
from pathlib import Path
import platform

from app.experiments.harness import write_json
from app.policies.tc_ebpf import PREFERENCE, TcEBPFBackend, command
from lab.topology import address


def allowlist(events, lab, control):
    pairs = set()
    networks = [ipaddress.ip_network(lab[f"{tier}_subnet"]) for tier in ("frontend", "application", "data", "link")]
    def inside(ip):
        return any(ipaddress.ip_address(ip) in network for network in networks)
    for event in events:
        if event.counts_as_connection and event.protocol == "tcp" and not event.failed and inside(event.src_ip) and inside(event.dst_ip):
            pairs.add((event.src_ip, event.dst_ip, event.dst_port))
    # Operator-declared essential paths, recorded separately from learned edges.
    essentials = {(lab["host2_ip"], web, 8080) for web in lab["web_addresses"]}
    essentials.add((control.source_ip, control.destination_ip, control.port))
    return sorted(pairs | essentials), sorted(essentials)


def artifacts(output, pairs, essentials, lab_name="ztm"):
    output.mkdir(parents=True, exist_ok=True)
    endpoints = sorted({ip for source, destination, _ in pairs for ip in (source, destination)})
    policies = [{"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
        "metadata": {"name": "baseline-default-deny"},
        "spec": {"podSelector": {"matchLabels": {"ztm.lab": lab_name}},
            "policyTypes": ["Ingress", "Egress"], "ingress": [], "egress": []}}]
    for ip in endpoints:
        def rule(other, port, field):
            return {field: [{"ipBlock": {"cidr": other + "/32"}}], "ports": [{"protocol": "TCP", "port": port}]}
        policies.append({"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
            "metadata": {"name": "baseline-" + ip.replace(".", "-")},
            "spec": {"podSelector": {"matchLabels": {"ztm.endpoint": ip}}, "policyTypes": ["Ingress", "Egress"],
                "ingress": [rule(src, port, "from") for src, dst, port in pairs if dst == ip],
                "egress": [rule(dst, port, "to") for src, dst, port in pairs if src == ip]}})
    write_json(output / "networkpolicies.json", {"apiVersion": "v1", "kind": "List", "items": policies})
    write_json(output / "allowlist.json", {"pairs": pairs, "operator_essential_pairs": essentials,
        "enforcement": "fixed IPv4/TCP projection on all current lab veths; both directions",
        "networkpolicy": "artifact only; requires matching ztm.endpoint pod labels and a Kubernetes CNI",
        "scope": "non-TCP, non-lab and ARP pass tc; Kubernetes policies may additionally restrict those protocols"})


def c_program(pairs, lab):
    terms = []
    for source, destination, port in pairs:
        src, dst = int(ipaddress.IPv4Address(source)), int(ipaddress.IPv4Address(destination))
        if not 1 <= port <= 65535:
            raise ValueError("invalid static port")
        terms.append(f"(s=={src}U && d=={dst}U && dp=={port}) || (s=={dst}U && d=={src}U && sp=={port})")
    if len(pairs) > 512:
        raise ValueError("static allow-list exceeds compiler/verifier budget")
    scopes = []
    for tier in ("frontend", "application", "data"):
        net = ipaddress.ip_network(lab[f"{tier}_subnet"])
        scopes.append(f"((s & {int(net.netmask)}U)=={int(net.network_address)}U || (d & {int(net.netmask)}U)=={int(net.network_address)}U)")
    return '''#include <linux/bpf.h>
#include <linux/pkt_cls.h>
#define SEC(x) __attribute__((section(x),used))
#define R16(p) (((unsigned int)(p)[0]<<8)|(p)[1])
#define R32(p) (((unsigned int)(p)[0]<<24)|((unsigned int)(p)[1]<<16)|((unsigned int)(p)[2]<<8)|(p)[3])
static __attribute__((always_inline)) inline int verdict(unsigned char *p,unsigned char *end) {
 if(p+34>end || R16(p+12)!=0x800) return TC_ACT_UNSPEC;
 unsigned char *ip=p+14; unsigned int ihl=(ip[0]&15)*4;
 if((ip[0]>>4)!=4 || ihl<20 || ip[9]!=6 || ip+ihl+4>end) return TC_ACT_UNSPEC;
 unsigned int s=R32(ip+12),d=R32(ip+16);
 if(!(''' + " || ".join(scopes) + ''')) return TC_ACT_UNSPEC;
 if(R16(ip+6)&0x1fff) return TC_ACT_SHOT;
 unsigned int sp=R16(ip+ihl),dp=R16(ip+ihl+2);
 if(''' + (" || ".join(terms) or "0") + ''') return TC_ACT_UNSPEC;
 return TC_ACT_SHOT;
}
#ifdef NATIVE_TEST
int test_packet(unsigned char *p,unsigned int size) {return verdict(p,p+size);}
#else
SEC("classifier") int fixed(struct __sk_buff *skb) {return verdict((void*)(long)skb->data,(void*)(long)skb->data_end);}
char _license[] SEC("license")="GPL";
#endif
'''


class StaticBackend(TcEBPFBackend):
    """Reuses M5's lock, intent journal, program ownership and recovery rollback.

    Membership follows current veths; the allow-list never changes during a trial.
    """
    name = "static-tc-ebpf"

    def __init__(self, state_dir, control, lab_config, pairs, clang="clang"):
        super().__init__(state_dir, control, lab_config, clang)
        self.pairs = pairs

    def refresh(self):
        self._require_started()
        self.registry.refresh()
        links = {link["ifindex"]: link for link in self._links()}
        host_ns = Path("/proc/self/ns/net").stat().st_ino
        for container in self.registry.containers.values():
            if container.netns_id == host_ns:
                raise ValueError("static baseline refuses host namespaces")
            for interface in container.interfaces:
                link = links.get(interface["host_ifindex"])
                if not interface["ips"]:
                    continue
                if (not link or link["ifname"] != interface["host_veth"] or
                    link.get("linkinfo", {}).get("info_kind") != "veth" or link.get("link_index") != interface["ifindex"]):
                    raise ValueError("static baseline requires reciprocal lab veth identities")
                key = sha256(f"{container.container_id}:{link['ifindex']}".encode()).hexdigest()[:16]
                if key not in self.rules:
                    self._attach(key, link)
                else:
                    entry = self.rules[key]
                    if not all((item := self._filter(entry, attachment["direction"])) and
                        self._owned(item, entry, attachment) for attachment in entry["attachments"]):
                        raise RuntimeError("static filter disappeared or ownership changed")

    def _attach(self, key, link):
        owner = sha256(str(self.path).encode()).hexdigest()[:12]
        output = self.path / f"ztm-{owner}-{key}.o"
        source = output.with_suffix(".c")
        source.write_text(c_program(self.pairs, self.config))
        includes = Path("/usr/include") / f"{platform.machine()}-linux-gnu"
        command([self.clang, "-target", "bpf", "-O2", "-g", "-Wall", "-Werror", "-I", str(includes),
            "-c", str(source), "-o", str(output)])
        entry = dict(device=link["ifname"], ifindex=link["ifindex"], object=str(output),
            handle=int(key[:8], 16) or 1, attachments=[])
        for direction in ("ingress", "egress"):
            if any(item.get("pref") == PREFERENCE for item in self._filters(entry["device"], direction)):
                raise RuntimeError("static tc preference occupied; refusing replacement")
        self.rules[key] = entry
        self._save()
        qdiscs = json.loads(command(["tc", "-j", "qdisc", "show", "dev", entry["device"]]))
        if not any(q.get("kind") == "clsact" for q in qdiscs):
            if any(q.get("kind") == "ingress" for q in qdiscs):
                raise RuntimeError("static clsact conflicts with existing ingress qdisc")
            command(["tc", "qdisc", "add", "dev", entry["device"], "clsact"])
        for direction in ("ingress", "egress"):
            current = {item["ifindex"]: item for item in self._links()}.get(entry["ifindex"])
            if current != link:
                raise ValueError("lab interface changed during static attachment")
            attachment = {"direction": direction}
            entry["attachments"].append(attachment)
            self._save()
            command(["tc", "filter", "add", "dev", entry["device"], direction, "chain", "0", "protocol", "ip",
                "pref", str(PREFERENCE), "handle", hex(entry["handle"]), "bpf", "direct-action", "object-file",
                str(output), "section", "classifier", "skip_hw"])
            item = self._filter(entry, direction)
            if not item or not self._owned(item, entry, attachment):
                raise RuntimeError("static filter ownership failed verification")
            program = item["options"].get("prog", item["options"])
            if not program.get("id") or not program.get("tag"):
                raise RuntimeError("static program identity missing")
            attachment.update(id=program["id"], tag=program["tag"])
            self._save()
        self._log(key, "static_applied")

    def permits(self, event):
        return (event.src_ip, event.dst_ip, event.dst_port) in self.pairs
