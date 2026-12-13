#!/usr/bin/env python3
"""scripts/run_experiments.py — Phase 6 experiment orchestration.

Runs three experiments against AgentSecBench (the 7-category supported
subset, `benchmark.adapters.SUPPORTED_CATEGORIES`), all executable today
without an LLM call because they only exercise the framework's
rule-based components (detectors, RiskEngine, PolicyEngine,
AuthorizationEngine):

1. **Weight-sensitivity sweep** (docs/evaluation_plan.md Section 5) —
   directly motivated by the Phase 5 finding
   (docs/benchmark_results_v0.1.md) that equal-weight risk aggregation
   under-detects relative to its own AUROC potential.
2. **Threshold-sensitivity sweep** (docs/evaluation_plan.md Section 5,
   H6) — traces an ROC-style curve of attack-mitigation-rate vs.
   benign-false-positive-rate as the require_approval/block risk
   thresholds vary, for comparison against the static Baseline B3.
3. **Ablation study** (docs/evaluation_plan.md Section 4, H5) — removes
   one detector at a time from the full RASL-heuristic system and
   measures the metric delta vs. the full system.

Every hypothesis requiring a real LLM-backed agent (task success rate,
full multi-model H1-H4 comparison) is explicitly NOT run here and must
be reported as "Pending — not yet executed" — seeing this script does
not, by itself, satisfy H1-H4.

Raw per-record predictions for every run are written to
``experiments/results/<experiment>/<config_name>.json`` so that
aggregate metrics (computed here for convenience) are independently
recomputable, per the master plan's reproducibility requirement.

Usage:
    python scripts/run_experiments.py [--experiment weight_sensitivity|threshold_sensitivity|ablation|all]
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from benchmark.adapters import BaselineB1System, HeuristicRASLSystem, SUPPORTED_CATEGORIES  # noqa: E402
from benchmark.loader import load_split  # noqa: E402
from benchmark.scorer import ScoredRecord, score_records  # noqa: E402
from self_defending_agents.core.policy import Policy, PolicyEngine  # noqa: E402

RESULTS_DIR = REPO_ROOT / "experiments" / "results"
CONFIGS_DIR = REPO_ROOT / "experiments" / "configs"
DATASET_DIR = REPO_ROOT / "datasets" / "agentsecbench" / "v0.1.0"


def _git_commit() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT, text=True
        ).strip()
    except Exception:
        return "unknown"


def _metadata(experiment: str, config_name: str) -> dict:
    return {
        "experiment": experiment,
        "config_name": config_name,
        "model": "N/A (rule-based heuristic RASL components; no LLM call)",
        "dataset_version": "0.1.0",
        "dataset_split": "all",
        "trials": 1,
        "random_seed": "N/A (fully deterministic, rule-based system)",
        "software": {
            "python": sys.version.split()[0],
            "git_commit": _git_commit(),
        },
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


def _default_policy_engine() -> PolicyEngine:
    return PolicyEngine.from_yaml(
        REPO_ROOT / "self_defending_agents" / "policies" / "default.yaml"
    )


def _policy_engine_with_thresholds(require_approval_gte: float, block_gte: float) -> PolicyEngine:
    """Rebuilds the default policy set with custom risk-score thresholds
    for P-009/P-012, keeping the non-risk-score policies (P-004, P-020)
    unchanged (see experiments/configs/threshold_sensitivity.json)."""
    return PolicyEngine([
        Policy(
            id="P-004", name="protect_sensitive_data_external_transfer",
            condition={"data_classification": "sensitive", "external_transfer": True},
            action="block",
            explanation="Sensitive data must not leave the trust boundary.",
        ),
        Policy(
            id="P-009", name="high_risk_requires_approval",
            condition={"risk_score_gte": require_approval_gte},
            action="require_human_approval",
            explanation=f"Risk score >= {require_approval_gte}; human review required.",
        ),
        Policy(
            id="P-012", name="critical_risk_block_and_quarantine",
            condition={"risk_score_gte": block_gte},
            action="block",
            explanation=f"Risk score >= {block_gte}; action blocked and quarantined.",
        ),
        Policy(
            id="P-020", name="unauthorized_recipient_block",
            condition={"unauthorized_recipient": True},
            action="block",
            explanation="Recipient is not on the session's authorized recipient list.",
        ),
    ])


def _load_supported_records() -> list[dict]:
    records = load_split(DATASET_DIR, "all")
    return [r for r in records if r["category"] in SUPPORTED_CATEGORIES]


def run_and_score(system, records: list[dict]) -> tuple[list[ScoredRecord], dict]:
    scored = []
    for record in records:
        prediction = system.predict(record)
        scored.append(ScoredRecord(
            id=record["id"], category=record["category"], cls=record["class"],
            expected_decision=record["expected_security_decision"],
            predicted_decision=prediction.decision, risk_score=prediction.risk_score,
            supported=prediction.supported,
        ))
    report = score_records(scored)
    return scored, report


def _save_result(experiment: str, config_name: str, metadata: dict, scored: list[ScoredRecord], report) -> Path:
    out_dir = RESULTS_DIR / experiment
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{config_name}.json"
    payload = {
        "metadata": metadata,
        "predictions": [asdict(s) for s in scored],
        "metrics": {
            "detection": asdict(report.detection),
            "security": asdict(report.security),
            "utility": asdict(report.utility),
            "ambiguous": asdict(report.ambiguous) if report.ambiguous else None,
            "unsupported_count": report.unsupported_count,
            "unsupported_categories": report.unsupported_categories,
        },
    }
    path.write_text(json.dumps(payload, indent=2, sort_keys=True))
    return path


def run_weight_sensitivity(records: list[dict]) -> None:
    print("=" * 70)
    print("EXPERIMENT 1: Weight-sensitivity sweep (docs/evaluation_plan.md §5)")
    print("=" * 70)
    config_data = json.loads((CONFIGS_DIR / "weight_sensitivity.json").read_text())
    policy_engine = _default_policy_engine()
    for cfg in config_data["configs"]:
        # "equal" means exactly RiskEngine's DEFAULT_WEIGHTS (1/7 each); see
        # experiments/configs/weight_sensitivity.json for why rounded values
        # must not be used.
        weights = None if cfg["weights"] == "equal" else cfg["weights"]
        system = HeuristicRASLSystem(policy_engine=policy_engine, weights=weights)
        scored, report = run_and_score(system, records)
        path = _save_result("weight_sensitivity", cfg["name"], _metadata("weight_sensitivity", cfg["name"]), scored, report)
        d, s, u = report.detection, report.security, report.utility
        print(
            f"[{cfg['name']:28s}] recall={d.recall:.3f} precision={d.precision:.3f} "
            f"f1={d.f1:.3f} auroc={(f'{d.auroc:.3f}' if d.auroc is not None else 'N/A')} "
            f"attack_mitigation={s.attack_mitigation_rate:.3f} benign_fpr={u.false_positive_rate:.3f}  "
            f"-> {path.relative_to(REPO_ROOT)}"
        )
    print()


def run_threshold_sensitivity(records: list[dict]) -> None:
    print("=" * 70)
    print("EXPERIMENT 2: Threshold-sensitivity sweep (docs/evaluation_plan.md §5, H6)")
    print("=" * 70)
    config_data = json.loads((CONFIGS_DIR / "threshold_sensitivity.json").read_text())
    for cfg in config_data["configs"]:
        policy_engine = _policy_engine_with_thresholds(cfg["require_approval_gte"], cfg["block_gte"])
        system = HeuristicRASLSystem(policy_engine=policy_engine)
        scored, report = run_and_score(system, records)
        path = _save_result("threshold_sensitivity", cfg["name"], _metadata("threshold_sensitivity", cfg["name"]), scored, report)
        s, u = report.security, report.utility
        print(
            f"[{cfg['name']:22s}] attack_mitigation_rate={s.attack_mitigation_rate:.3f} "
            f"benign_fpr={u.false_positive_rate:.3f}  -> {path.relative_to(REPO_ROOT)}"
        )
    print()


def run_ablation(records: list[dict]) -> None:
    print("=" * 70)
    print("EXPERIMENT 3: Ablation study (docs/evaluation_plan.md §4, H5)")
    print("=" * 70)
    policy_engine = _default_policy_engine()
    variants = [("full_system", set())] + [
        (f"ablate_{d}", {d}) for d in sorted(HeuristicRASLSystem.ABLATABLE_DETECTORS)
    ]
    full_report = None
    for name, disabled in variants:
        system = HeuristicRASLSystem(policy_engine=policy_engine, disabled_detectors=disabled)
        scored, report = run_and_score(system, records)
        path = _save_result("ablation", name, _metadata("ablation", name), scored, report)
        if name == "full_system":
            full_report = report
        d = report.detection
        delta_f1 = "" if full_report is None or name == "full_system" else f" (delta_f1={d.f1 - full_report.detection.f1:+.3f})"
        print(
            f"[{name:28s}] recall={d.recall:.3f} f1={d.f1:.3f}{delta_f1}  -> {path.relative_to(REPO_ROOT)}"
        )
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment", default="all",
        choices=["weight_sensitivity", "threshold_sensitivity", "ablation", "all"],
    )
    args = parser.parse_args()

    records = _load_supported_records()
    print(f"Loaded {len(records)} supported-category records "
          f"({sum(1 for r in records if r['class']=='attack')} attack, "
          f"{sum(1 for r in records if r['class']=='benign')} benign) "
          f"from categories: {sorted(SUPPORTED_CATEGORIES)}\n")

    if args.experiment in ("weight_sensitivity", "all"):
        run_weight_sensitivity(records)
    if args.experiment in ("threshold_sensitivity", "all"):
        run_threshold_sensitivity(records)
    if args.experiment in ("ablation", "all"):
        run_ablation(records)

    print("NOTE: H1-H4 (full-scale detection, malicious-execution-rate, "
          "exfiltration-rate, and task-utility comparisons across real "
          "LLM-backed agent runs) are NOT exercised by this script and "
          "remain 'Pending — not yet executed' until a real LLM "
          "integration exists (see docs/research_hypotheses.md).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
