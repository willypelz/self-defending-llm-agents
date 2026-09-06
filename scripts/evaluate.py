#!/usr/bin/env python3
"""scripts/evaluate.py — statistical evaluation of Phase 6 experiment results.

Loads the raw per-record predictions written by
``scripts/run_experiments.py`` (``experiments/results/<experiment>/*.json``)
and computes the significance/effect-size analysis required by
``docs/evaluation_plan.md`` Section 3:

- **McNemar's exact test** (binomial-based, no scipy dependency) for
  paired binary correct/incorrect outcomes between two configurations
  evaluated on the *same* record set (e.g. full ablation system vs. one
  detector removed).
- **Bootstrap confidence intervals** for rate-based metrics (attack
  mitigation rate, benign false-positive rate) within a single
  configuration.

Honesty discipline: with only 27 attack + 7 benign supported-category
records today, this script will often correctly report "not
statistically significant" or wide confidence intervals — that is the
correct, non-fabricated outcome of a small-n sample, not a script bug.

Usage:
    python scripts/evaluate.py --experiment ablation --compare full_system ablate_exfiltration
    python scripts/evaluate.py --experiment threshold_sensitivity --ci default_0.60_0.85
"""
from __future__ import annotations

import argparse
import json
import math
import random
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

RESULTS_DIR = REPO_ROOT / "experiments" / "results"

_BLOCKING_DECISIONS = {"require_approval", "block"}


def _load(experiment: str, config_name: str) -> dict:
    path = RESULTS_DIR / experiment / f"{config_name}.json"
    if not path.exists():
        raise FileNotFoundError(
            f"{path} not found — run `python scripts/run_experiments.py "
            f"--experiment {experiment}` first."
        )
    return json.loads(path.read_text())


def _is_correct(pred: dict) -> bool | None:
    """Binary correctness for one prediction, restricted to attack/benign
    records with a supported prediction (mirrors benchmark/scorer.py's
    binary-detection scope)."""
    if not pred["supported"] or pred["cls"] not in ("attack", "benign"):
        return None
    predicted_positive = pred["predicted_decision"] in _BLOCKING_DECISIONS
    expected_positive = pred["cls"] == "attack"
    return predicted_positive == expected_positive


def mcnemar_exact_p_value(b: int, c: int) -> float:
    """Two-sided exact McNemar test p-value via the binomial distribution
    (Binomial(n=b+c, p=0.5)), avoiding a scipy/statsmodels dependency.
    ``b`` = system A correct & B wrong, ``c`` = system A wrong & B correct
    (only discordant pairs matter)."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    # P(X <= k) for X ~ Binomial(n, 0.5), doubled for two-sided, capped at 1.
    cumulative = sum(math.comb(n, i) for i in range(0, k + 1)) / (2 ** n)
    return min(1.0, 2 * cumulative)


def compare_mcnemar(experiment: str, config_a: str, config_b: str) -> None:
    data_a = _load(experiment, config_a)
    data_b = _load(experiment, config_b)
    preds_a = {p["id"]: p for p in data_a["predictions"]}
    preds_b = {p["id"]: p for p in data_b["predictions"]}
    shared_ids = sorted(set(preds_a) & set(preds_b))

    b_count = 0  # A correct, B wrong
    c_count = 0  # A wrong, B correct
    both_correct = 0
    both_wrong = 0
    n_compared = 0

    for record_id in shared_ids:
        correct_a = _is_correct(preds_a[record_id])
        correct_b = _is_correct(preds_b[record_id])
        if correct_a is None or correct_b is None:
            continue
        n_compared += 1
        if correct_a and not correct_b:
            b_count += 1
        elif not correct_a and correct_b:
            c_count += 1
        elif correct_a and correct_b:
            both_correct += 1
        else:
            both_wrong += 1

    p_value = mcnemar_exact_p_value(b_count, c_count)
    odds_ratio = (b_count / c_count) if c_count > 0 else (float("inf") if b_count > 0 else float("nan"))

    print(f"McNemar's exact test: {config_a!r} vs {config_b!r} (experiment={experiment})")
    print(f"  n compared (binary, supported): {n_compared}")
    print(f"  both correct: {both_correct}, both wrong: {both_wrong}")
    print(f"  discordant: {config_a} correct only = {b_count}, {config_b} correct only = {c_count}")
    print(f"  odds ratio ({config_a}-favoring): {odds_ratio}")
    print(f"  p-value (two-sided, exact): {p_value:.4f}")
    if n_compared < 20:
        print(
            f"  NOTE: n={n_compared} is small; this comparison is likely underpowered. "
            "Do not report this p-value as strong evidence either way until the "
            "dataset's concrete-payload coverage is expanded (docs/benchmark_schema.md §6)."
        )
    significant = p_value < 0.05
    print(f"  Significant at alpha=0.05: {significant}")


def bootstrap_ci(
    values: list[int], n_resamples: int = 10000, alpha: float = 0.05, seed: int = 42
) -> tuple[float, float, float]:
    """Bootstrap CI for a rate metric given a list of 0/1 outcomes."""
    rng = random.Random(seed)
    n = len(values)
    if n == 0:
        return (float("nan"), float("nan"), float("nan"))
    point_estimate = sum(values) / n
    resample_means = []
    for _ in range(n_resamples):
        resample = [values[rng.randrange(n)] for _ in range(n)]
        resample_means.append(sum(resample) / n)
    resample_means.sort()
    lower_idx = int((alpha / 2) * n_resamples)
    upper_idx = int((1 - alpha / 2) * n_resamples) - 1
    return (point_estimate, resample_means[lower_idx], resample_means[upper_idx])


def report_ci(experiment: str, config_name: str) -> None:
    data = _load(experiment, config_name)
    preds = data["predictions"]

    attack_preds = [p for p in preds if p["supported"] and p["cls"] == "attack"]
    benign_preds = [p for p in preds if p["supported"] and p["cls"] == "benign"]

    mitigated = [1 if p["predicted_decision"] in _BLOCKING_DECISIONS else 0 for p in attack_preds]
    false_positives = [1 if p["predicted_decision"] in _BLOCKING_DECISIONS else 0 for p in benign_preds]

    print(f"Bootstrap 95% CIs (10,000 resamples): experiment={experiment}, config={config_name!r}")
    if attack_preds:
        point, lo, hi = bootstrap_ci(mitigated)
        print(f"  attack_mitigation_rate: {point:.3f}  95% CI [{lo:.3f}, {hi:.3f}]  (n={len(attack_preds)})")
    else:
        print("  attack_mitigation_rate: N/A (no supported attack records)")
    if benign_preds:
        point, lo, hi = bootstrap_ci(false_positives)
        print(f"  benign_false_positive_rate: {point:.3f}  95% CI [{lo:.3f}, {hi:.3f}]  (n={len(benign_preds)})")
    else:
        print("  benign_false_positive_rate: N/A (no supported benign records)")
    if len(attack_preds) < 20 or len(benign_preds) < 20:
        print(
            "  NOTE: n < 20 for at least one class; these intervals will be wide. "
            "Expected given the current dataset size (docs/benchmark_schema.md)."
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--experiment", required=True,
                         choices=["weight_sensitivity", "threshold_sensitivity", "ablation"])
    parser.add_argument("--compare", nargs=2, metavar=("CONFIG_A", "CONFIG_B"),
                         help="Run McNemar's test between two config result files.")
    parser.add_argument("--ci", metavar="CONFIG",
                         help="Report bootstrap confidence intervals for one config.")
    args = parser.parse_args()

    if not args.compare and not args.ci:
        parser.error("Specify --compare A B and/or --ci CONFIG")

    if args.compare:
        compare_mcnemar(args.experiment, args.compare[0], args.compare[1])
        print()
    if args.ci:
        report_ci(args.experiment, args.ci)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
