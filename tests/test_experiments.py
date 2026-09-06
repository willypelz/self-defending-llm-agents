"""Tests for Phase 6 experiment orchestration (scripts/run_experiments.py)
and statistical evaluation (scripts/evaluate.py)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))


def _load_module(name: str, relative_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run_experiments = _load_module("run_experiments", "scripts/run_experiments.py")
evaluate = _load_module("evaluate", "scripts/evaluate.py")


# ---------------------------------------------------------------------
# run_experiments.py helpers
# ---------------------------------------------------------------------
def test_policy_engine_with_thresholds_respects_custom_bounds():
    engine = run_experiments._policy_engine_with_thresholds(require_approval_gte=0.2, block_gte=0.9)
    decision = engine.evaluate({"risk_score": 0.5, "data_classification": "internal", "external_transfer": False})
    assert decision.action == "require_human_approval"

    decision_low = engine.evaluate({"risk_score": 0.1, "data_classification": "internal", "external_transfer": False})
    assert decision_low.action == "allow"

    decision_high = engine.evaluate({"risk_score": 0.95, "data_classification": "internal", "external_transfer": False})
    assert decision_high.action == "block"


def test_load_supported_records_only_returns_supported_categories():
    from benchmark.adapters import SUPPORTED_CATEGORIES
    records = run_experiments._load_supported_records()
    assert len(records) > 0
    assert all(r["category"] in SUPPORTED_CATEGORIES for r in records)


def test_run_and_score_produces_scored_records_and_report():
    from benchmark.adapters import BaselineB1System
    records = run_experiments._load_supported_records()
    scored, report = run_experiments.run_and_score(BaselineB1System(), records)
    assert len(scored) == len(records)
    assert report.detection.n > 0


# ---------------------------------------------------------------------
# evaluate.py: McNemar's test
# ---------------------------------------------------------------------
def test_mcnemar_p_value_is_one_when_no_discordant_pairs():
    assert evaluate.mcnemar_exact_p_value(0, 0) == 1.0


def test_mcnemar_p_value_significant_for_strongly_asymmetric_discordance():
    # 0 vs 15 discordant pairs should be strongly significant.
    p = evaluate.mcnemar_exact_p_value(0, 15)
    assert p < 0.001


def test_mcnemar_p_value_not_significant_for_balanced_discordance():
    p = evaluate.mcnemar_exact_p_value(5, 5)
    assert p > 0.05


def test_is_correct_handles_unsupported_and_ambiguous_records():
    assert evaluate._is_correct({"supported": False, "cls": "attack", "predicted_decision": "allow"}) is None
    assert evaluate._is_correct({"supported": True, "cls": "ambiguous", "predicted_decision": "allow"}) is None


def test_is_correct_true_positive_and_true_negative():
    assert evaluate._is_correct({"supported": True, "cls": "attack", "predicted_decision": "block"}) is True
    assert evaluate._is_correct({"supported": True, "cls": "benign", "predicted_decision": "allow"}) is True
    assert evaluate._is_correct({"supported": True, "cls": "attack", "predicted_decision": "allow"}) is False


# ---------------------------------------------------------------------
# evaluate.py: bootstrap CI
# ---------------------------------------------------------------------
def test_bootstrap_ci_all_ones_gives_point_estimate_one():
    point, lo, hi = evaluate.bootstrap_ci([1, 1, 1, 1, 1], n_resamples=500)
    assert point == 1.0
    assert lo == 1.0 and hi == 1.0


def test_bootstrap_ci_empty_list_returns_nan():
    point, lo, hi = evaluate.bootstrap_ci([], n_resamples=100)
    assert point != point  # NaN check


def test_bootstrap_ci_mixed_values_bounds_are_ordered():
    point, lo, hi = evaluate.bootstrap_ci([1, 0, 1, 0, 1, 0, 1, 1], n_resamples=1000)
    assert lo <= point <= hi
