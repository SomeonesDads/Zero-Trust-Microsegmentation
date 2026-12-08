"""Explicit denominators, trial bootstrap and right-censored containment curves."""
from collections import Counter
import math
import random

import numpy as np


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def confusion(tp=0, fp=0, tn=0, fn=0):
    return {"tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, tp + fn),
        "f1": ratio(2 * tp, 2 * tp + fp + fn), "false_positive_rate": ratio(fp, fp + tn),
        "accuracy": ratio(tp + tn, tp + fp + tn + fn)}


def bootstrap_mean(values, seed=7, repetitions=2000):
    values = [float(value) for value in values if value is not None and math.isfinite(value)]
    result = {"n": len(values), "mean": sum(values) / len(values) if values else None,
        "ci95": None, "unit": "trial"}
    if len(values) < 2:
        return result
    rng = random.Random(seed)
    means = [sum(rng.choices(values, k=len(values))) / len(values) for _ in range(repetitions)]
    result["ci95"] = [float(x) for x in np.quantile(means, [.025, .975])]
    return result


def roc_from_groups(groups, max_points=2000):
    """Exact AUC over grouped scores, with a decimated display curve only.

    groups is descending (score, positives, negatives). Equal scores move
    together, giving ties half credit. Missing classes have no ROC/AUC.
    """
    groups = list(groups)
    positives, negatives = sum(g[1] for g in groups), sum(g[2] for g in groups)
    if not positives or not negatives:
        return {"auc": None, "points": [], "positives": positives, "negatives": negatives,
            "reason": "ROC requires scored examples of both classes"}
    tp = fp = 0
    area = previous_x = previous_y = 0.0
    stride = max(1, math.ceil(len(groups) / max_points))
    points = [{"threshold": None, "fpr": 0.0, "tpr": 0.0}]
    for index, (score, p, n) in enumerate(groups):
        tp, fp = tp + p, fp + n
        x, y = fp / negatives, tp / positives
        area += (x - previous_x) * (y + previous_y) / 2
        previous_x, previous_y = x, y
        if index % stride == 0 or index == len(groups) - 1:
            points.append({"threshold": score, "fpr": x, "tpr": y})
    return {"auc": area, "points": points, "positives": positives, "negatives": negatives,
        "scope": "pooled labeled scored connections; exact AUC, display thresholds may be decimated"}


def containment_curve(observations):
    """Kaplan–Meier CDF; tuples are (follow-up seconds, containment observed)."""
    counts = {}
    for seconds, observed in observations:
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError("containment follow-up must be finite and nonnegative")
        counts.setdefault(float(seconds), Counter())[bool(observed)] += 1
    risk, survival, points = len(observations), 1.0, [{"seconds": 0.0, "cdf": 0.0, "at_risk": len(observations)}]
    for seconds, count in sorted(counts.items()):
        survival *= 1 - count[True] / risk
        points.append({"seconds": seconds, "cdf": 1 - survival, "at_risk": risk,
            "contained": count[True], "censored": count[False]})
        risk -= count[True] + count[False]
    return {"n": len(observations), "contained": sum(c[True] for c in counts.values()),
        "censored": sum(c[False] for c in counts.values()), "points": points,
        "method": "Kaplan-Meier; no inferred containment after censoring"}
