"""Indexed joins reuse M6 matching rules instead of interpreting missing truth."""
from collections import defaultdict

from app.experiments.ground_truth import matches


class TruthIndex:
    def __init__(self, labels):
        self.labels = labels
        self.ids, self.tuples, self.ranges = defaultdict(list), defaultdict(list), defaultdict(list)
        for index, label in enumerate(labels):
            if label.get("kind") in {"restart", "replica"}:
                continue
            if not isinstance(label.get("malicious_connection"), bool):
                raise ValueError("ground truth must explicitly label malicious_connection")
            if label.get("event_id"):
                self.ids[label["event_id"]].append(index)
            elif label.get("port_range"):
                self.ranges[(label.get("source_ip"), label.get("destination_ip"), label.get("protocol", "tcp"))].append(index)
            else:
                key = (label.get("source_ip"), label.get("destination_ip"), label.get("protocol", "tcp"),
                    label.get("destination_port"), label.get("source_port"))
                self.tuples[key].append(index)

    def lookup(self, event):
        candidates = set(self.ids.get(event.stable_id(), []))
        base = (event.src_ip, event.dst_ip, event.protocol)
        candidates.update(self.tuples.get(base + (event.dst_port, event.src_port), []))
        candidates.update(self.tuples.get(base + (event.dst_port, None), []))
        candidates.update(self.ranges.get(base, []))
        hit = [index for index in sorted(candidates) if matches(event, self.labels[index])]
        values = {self.labels[index]["malicious_connection"] for index in hit}
        return {"truth": next(iter(values)) if len(values) == 1 else None,
            "ambiguous": len(values) > 1, "labels": hit}


def label_edges(labels):
    positive, negative = set(), set()
    for label in labels:
        if label.get("kind") in {"restart", "replica"} or not label.get("destination_ip"):
            continue
        if not isinstance(label.get("malicious_connection"), bool):
            continue
        low, high = label.get("port_range") or [label.get("destination_port")] * 2
        if low is None or not 1 <= low <= high <= 65535:
            raise ValueError("invalid labeled port range")
        target = positive if label["malicious_connection"] else negative
        for port in range(low, high + 1):
            target.add((label.get("source_ip"), label["destination_ip"], port, label.get("protocol", "tcp")))
    return positive, negative - positive
