"""Scores a triage system against reviewed labels. Lesson 11.

The product question is "what does the owner stop seeing?", so everything is
measured around one action: DISMISSING a finding (verdict false_positive).

- missed_real:   real problems the system dismissed. The worst error.
- noise_removed: harmless findings the system dismissed. The benefit.
"""
from __future__ import annotations

import random
from collections import Counter
from typing import Callable

SEVERITIES = ["high", "medium", "low", "info"]
Row = tuple[dict, dict]  # (gold label, prediction)


def dismissed(pred: dict) -> bool:
    return pred.get("verdict") == "false_positive"


def recall_real(rows: list[Row]) -> float:
    real = [p for g, p in rows if g["verdict"] == "real"]
    return sum(not dismissed(p) for p in real) / len(real) if real else float("nan")


def noise_removed(rows: list[Row]) -> float:
    noise = [p for g, p in rows if g["verdict"] == "false_positive"]
    return sum(dismissed(p) for p in noise) / len(noise) if noise else float("nan")


def accuracy(rows: list[Row]) -> float:
    return sum(dismissed(p) == (g["verdict"] == "false_positive") for g, p in rows) / len(rows)


def balanced(rows: list[Row]) -> float:
    """Average of the two rates, so a system can't score well by always saying one thing."""
    return (recall_real(rows) + noise_removed(rows)) / 2


def severity_f1(rows: list[Row]) -> float:
    """Macro F1 over severity levels, on findings that are really problems."""
    real = [(g["severity"], p.get("severity")) for g, p in rows if g["verdict"] == "real"]
    scores = []
    for level in SEVERITIES:
        tp = sum(g == level and p == level for g, p in real)
        fp = sum(g != level and p == level for g, p in real)
        fn = sum(g == level and p != level for g, p in real)
        if tp + fp + fn:
            scores.append(2 * tp / (2 * tp + fp + fn))
    return sum(scores) / len(scores) if scores else float("nan")


METRICS: dict[str, Callable[[list[Row]], float]] = {
    "recall_real": recall_real, "noise_removed": noise_removed, "balanced": balanced,
    "accuracy": accuracy, "severity_f1": severity_f1,
}


def interval(rows: list[Row], metric: Callable[[list[Row]], float], n: int = 2000, seed: int = 0) -> tuple[float, float]:
    """95% bootstrap interval: re-draw the test set many times and see how much the score moves."""
    rng = random.Random(seed)
    scores = sorted(s for s in (metric(rng.choices(rows, k=len(rows))) for _ in range(n)) if s == s)
    return scores[int(0.025 * len(scores))], scores[int(0.975 * len(scores)) - 1]


def paired_difference(a: list[Row], b: list[Row], metric: Callable[[list[Row]], float],
                      n: int = 2000, seed: int = 0) -> tuple[float, float, float]:
    """Score of A minus score of B on the same re-drawn findings. Returns (difference, low, high)."""
    rng = random.Random(seed)
    diffs = []
    for _ in range(n):
        pick = rng.choices(range(len(a)), k=len(a))
        d = metric([a[i] for i in pick]) - metric([b[i] for i in pick])
        if d == d:
            diffs.append(d)
    diffs.sort()
    return metric(a) - metric(b), diffs[int(0.025 * len(diffs))], diffs[int(0.975 * len(diffs)) - 1]


def score(gold: list[dict], preds: list[dict]) -> dict:
    rows = list(zip(gold, preds))
    out = {}
    for name, metric in METRICS.items():
        low, high = interval(rows, metric)
        out[name] = {"value": metric(rows), "low": low, "high": high}
    out["verdicts"] = dict(Counter(p.get("verdict", "invalid") for p in preds))
    out["missed_real"] = sum(g["verdict"] == "real" and dismissed(p) for g, p in rows)
    return out
