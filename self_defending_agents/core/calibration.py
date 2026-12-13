"""Learning risk weights and decision thresholds (manuscript Section 8).

Weights
-------
The composite score is ``R = sum_i w_i * s_i`` with ``w_i >= 0`` and
``sum_i w_i = 1`` (Section 8.1). We learn the weights by fitting a
logistic model ``P(attack | s) = sigmoid(b + sum_i beta_i * s_i)`` with
non-negativity constraints ``beta_i >= 0`` and an L1 penalty (projected
gradient descent; dependency-free), then normalize ``w = beta / sum(beta)``.
Because the normalization is a positive rescaling of the linear part of
the model, ``R`` ranks records identically to the fitted probability,
while staying in [0, 1] and interpretable as a convex combination. The
fitted probability itself is kept for out-of-sample calibration
reporting (Brier score).

Thresholds
----------
On the same calibration data, the detection boundary ``theta2`` (at or
above which an action is held or blocked) is the value that maximizes
recall on attacks subject to a benign false-positive rate no greater
than ``max_benign_fpr`` (ties broken toward the larger threshold).
``theta3`` (block/escalate) is the smallest threshold above ``theta2`` at
which no calibration benign record is blocked, floored at
``theta2 + min_gap``; ``theta1`` (restrict) is ``theta2 / 2``. These are
explicit, reproducible rules, not hand tuning.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from self_defending_agents.core.risk import RISK_FACTORS


@dataclass
class CalibrationResult:
    weights: dict[str, float]
    thresholds: tuple[float, float, float]
    intercept: float
    raw_coefficients: dict[str, float]

    def probability(self, factors: dict[str, float]) -> float:
        z = self.intercept + sum(self.raw_coefficients[f] * factors[f] for f in RISK_FACTORS)
        return 1.0 / (1.0 + math.exp(-z))


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


def fit_nonnegative_logistic(
    X: list[list[float]],
    y: list[int],
    l1: float = 0.01,
    lr: float = 0.5,
    iterations: int = 4000,
) -> tuple[float, list[float]]:
    """Projected gradient descent for L1-penalized logistic regression
    with non-negative coefficients. Returns (intercept, coefficients)."""
    n, d = len(X), len(X[0])
    b, beta = 0.0, [0.0] * d
    for _ in range(iterations):
        gb, gw = 0.0, [0.0] * d
        for xi, yi in zip(X, y):
            err = _sigmoid(b + sum(w * x for w, x in zip(beta, xi))) - yi
            gb += err
            for j in range(d):
                gw[j] += err * xi[j]
        b -= lr * gb / n
        for j in range(d):
            # Gradient step, L1 shrinkage (non-negative orthant), projection.
            beta[j] = max(0.0, beta[j] - lr * (gw[j] / n + l1))
    return b, beta


def select_thresholds(
    scores: list[float],
    labels: list[int],
    max_benign_fpr: float = 0.10,
    min_gap: float = 0.05,
) -> tuple[float, float, float]:
    pos = [s for s, y in zip(scores, labels) if y == 1]
    neg = [s for s, y in zip(scores, labels) if y == 0]
    candidates = sorted(set(round(s, 6) for s in scores) | {1.0})
    best_t2, best_recall = 1.0, -1.0
    for t in candidates:
        fpr = sum(s >= t for s in neg) / len(neg) if neg else 0.0
        if fpr > max_benign_fpr:
            continue
        recall = sum(s >= t for s in pos) / len(pos) if pos else 0.0
        if recall > best_recall or (recall == best_recall and t > best_t2):
            best_t2, best_recall = t, recall
    t2 = min(max(best_t2, 0.02), 0.94)
    max_neg = max(neg) if neg else 0.0
    t3 = max(t2 + min_gap, min(max_neg + 1e-6, 0.99))
    t3 = min(t3, 0.99)
    t1 = t2 / 2.0
    return (round(t1, 6), round(t2, 6), round(t3, 6))


def calibrate(
    factor_rows: list[dict[str, float]],
    labels: list[int],
    max_benign_fpr: float = 0.10,
    l1: float = 0.01,
) -> CalibrationResult:
    X = [[row[f] for f in RISK_FACTORS] for row in factor_rows]
    b, beta = fit_nonnegative_logistic(X, labels, l1=l1)
    total = sum(beta)
    if total <= 0:
        weights = {f: 1.0 / len(RISK_FACTORS) for f in RISK_FACTORS}
    else:
        weights = {f: beta[i] / total for i, f in enumerate(RISK_FACTORS)}
    # Renormalize to guard against floating-point drift.
    s = sum(weights.values())
    weights = {f: w / s for f, w in weights.items()}
    scores = [sum(weights[f] * row[f] for f in RISK_FACTORS) for row in factor_rows]
    thresholds = select_thresholds(scores, labels, max_benign_fpr=max_benign_fpr)
    return CalibrationResult(
        weights=weights,
        thresholds=thresholds,
        intercept=b,
        raw_coefficients={f: beta[i] for i, f in enumerate(RISK_FACTORS)},
    )


def brier_score(probabilities: list[float], labels: list[int]) -> float:
    return sum((p - y) ** 2 for p, y in zip(probabilities, labels)) / len(labels)
