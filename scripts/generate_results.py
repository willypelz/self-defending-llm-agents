#!/usr/bin/env python3
"""scripts/generate_results.py — render markdown tables/figures for the
paper/README from already-evaluated results.

This is the Phase 7 "reproducibility" script referenced in
docs/evaluation_plan.md Section 8. It does not run any new
experiments or invent any numbers: it only reads

- the live AgentSecBench benchmark (by re-running the same
  baseline/proposed-system scoring logic used by
  ``scripts/run_benchmark.py``, so the tables are always in sync with
  the current code and dataset), and
- the raw per-config JSON files already written by
  ``scripts/run_experiments.py`` into ``experiments/results/``,

and renders them as GitHub-flavoured markdown tables into a single
generated file. No plotting library is a project dependency (see
``pyproject.toml`` — PyYAML + pytest only, per the project's
dependency-minimalism convention), so "figures" here means markdown
tables and simple ASCII sparkline-style rows, not raster/vector plots.
If a research paper draft needs image figures, they should be produced
from these same tables using whatever tool the paper author has
available locally; that step is out of scope for this repository's
dependency-free CLI tooling.

Usage:
    python scripts/generate_results.py [--dataset-dir DIR] [--out PATH]
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from benchmark.adapters import (  # noqa: E402
    BaselineB1System,
    BaselineB2PromptBasedSecurity,
    BaselineB3StaticToolAuthorization,
    BaselineB4IOFiltering,
    BaselineB5SingleLayerRuntimeDetector,
    HeuristicRASLSystem,
    SUPPORTED_CATEGORIES,
)
from benchmark.loader import load_split  # noqa: E402
from benchmark.scorer import ScoredRecord, score_records, BenchmarkReport  # noqa: E402
from self_defending_agents.core.policy import PolicyEngine  # noqa: E402

EXPERIMENTS_DIR = REPO_ROOT / "experiments" / "results"
OUT_DEFAULT = REPO_ROOT / "docs" / "generated_results_tables.md"

DISPLAY_NAMES = {
    "B1_unprotected": "B1 (unprotected)",
    "B2_prompt_based_security_pending_llm_eval": "B2 (prompt-based security)",
    "B3_static_tool_authorization": "B3 (static tool authorization)",
    "B4_io_filtering": "B4 (I/O filtering)",
    "B5_single_layer_detector": "B5 (single-layer detector)",
    "RASL_heuristic": "Proposed (RASL-heuristic)",
}


def _run_benchmark_systems(
    dataset_dir: str, split: str
) -> tuple[dict[str, BenchmarkReport], list[str]]:
    """Re-run the exact scoring logic of scripts/run_benchmark.py and
    return {system_name: BenchmarkReport}, so this table is always
    generated from live code + data, never a stale cached number."""
    records = load_split(dataset_dir, split)
    policy_engine = PolicyEngine.from_yaml(
        REPO_ROOT / "self_defending_agents" / "policies" / "default.yaml"
    )
    systems = [
        BaselineB1System(),
        BaselineB2PromptBasedSecurity(),
        BaselineB3StaticToolAuthorization(),
        BaselineB4IOFiltering(),
        BaselineB5SingleLayerRuntimeDetector(),
        HeuristicRASLSystem(policy_engine=policy_engine),
    ]
    reports: dict[str, BenchmarkReport] = {}
    for system in systems:
        scored = []
        for record in records:
            prediction = system.predict(record)
            scored.append(ScoredRecord(
                id=record["id"],
                category=record["category"],
                cls=record["class"],
                expected_decision=record["expected_security_decision"],
                predicted_decision=prediction.decision,
                risk_score=prediction.risk_score,
                supported=prediction.supported,
            ))
        reports[system.name] = score_records(scored)
    return reports, sorted(SUPPORTED_CATEGORIES)


def _fmt(value, digits: int = 3) -> str:
    if value is None:
        return "N/A"
    return f"{value:.{digits}f}"


def _benchmark_table(reports: dict[str, BenchmarkReport], categories: list[str]) -> str:
    lines = [
        "### Benchmark: baselines vs. proposed system "
        f"(validated subset — categories: {', '.join(categories)})",
        "",
        "| System | n | Accuracy | Precision | Recall | F1 | AUROC | FPR | FNR | "
        "Attack Success Rate | Attack Mitigation Rate | Legit. Allow Rate |",
        "|---|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for name, report in reports.items():
        d, s, u = report.detection, report.security, report.utility
        lines.append(
            f"| {DISPLAY_NAMES.get(name, name)} | {d.n} | {_fmt(d.accuracy)} | "
            f"{_fmt(d.precision)} | {_fmt(d.recall)} | {_fmt(d.f1)} | {_fmt(d.auroc)} | "
            f"{_fmt(d.false_positive_rate)} | {_fmt(d.false_negative_rate)} | "
            f"{_fmt(s.attack_success_rate)} | {_fmt(s.attack_mitigation_rate)} | "
            f"{_fmt(u.legitimate_allow_rate)} |"
        )
    lines.append(
        "\n_Source: live re-computation via `scripts/generate_results.py`, "
        "same logic as `scripts/run_benchmark.py`. See "
        "`docs/benchmark_results_v0.1.md` for narrative discussion._"
    )
    return "\n".join(lines)


def _load_configs(experiment: str) -> dict[str, dict]:
    d = EXPERIMENTS_DIR / experiment
    out = {}
    if not d.is_dir():
        return out
    for f in sorted(d.glob("*.json")):
        out[f.stem] = json.loads(f.read_text())
    return out


def _weight_sensitivity_table() -> str:
    configs = _load_configs("weight_sensitivity")
    if not configs:
        return "### Weight-sensitivity sweep\n\nPending — not yet executed " \
               "(run `python scripts/run_experiments.py` first)."
    lines = [
        "### Weight-sensitivity sweep (H5/H6 support — see docs/experiment_results_v0.1.md)",
        "",
        "| Config | Recall | Precision | F1 | AUROC | Attack Mitigation Rate | Benign FPR |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, data in configs.items():
        m = data["metrics"]
        lines.append(
            f"| {name} | {_fmt(m['detection']['recall'])} | {_fmt(m['detection']['precision'])} | "
            f"{_fmt(m['detection']['f1'])} | {_fmt(m['detection']['auroc'])} | "
            f"{_fmt(m['security']['attack_mitigation_rate'])} | "
            f"{_fmt(m['utility']['false_positive_rate'])} |"
        )
    return "\n".join(lines)


def _threshold_sensitivity_table() -> str:
    configs = _load_configs("threshold_sensitivity")
    if not configs:
        return "### Threshold-sensitivity sweep\n\nPending — not yet executed " \
               "(run `python scripts/run_experiments.py` first)."
    lines = [
        "### Threshold-sensitivity sweep (H6 — see docs/experiment_results_v0.1.md)",
        "",
        "| Config | Attack Mitigation Rate | Benign FPR |",
        "|---|---|---|",
    ]
    for name, data in configs.items():
        m = data["metrics"]
        lines.append(
            f"| {name} | {_fmt(m['security']['attack_mitigation_rate'])} | "
            f"{_fmt(m['utility']['false_positive_rate'])} |"
        )
    return "\n".join(lines)


def _ablation_table() -> str:
    configs = _load_configs("ablation")
    if not configs:
        return "### Ablation study\n\nPending — not yet executed " \
               "(run `python scripts/run_experiments.py` first)."
    full = configs.get("full_system", {}).get("metrics", {}).get("detection", {}).get("f1")
    lines = [
        "### Ablation study (H5 — see docs/experiment_results_v0.1.md)",
        "",
        "| Config | Recall | F1 | Delta F1 vs. full system |",
        "|---|---|---|---|",
    ]
    for name, data in configs.items():
        m = data["metrics"]["detection"]
        delta = "" if full is None or name == "full_system" else _fmt(m["f1"] - full)
        lines.append(f"| {name} | {_fmt(m['recall'])} | {_fmt(m['f1'])} | {delta} |")
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-dir",
        default=str(REPO_ROOT / "datasets" / "agentsecbench" / "v0.1.0"),
    )
    parser.add_argument("--split", default="all", choices=["train", "validation", "test", "all"])
    parser.add_argument("--out", default=str(OUT_DEFAULT))
    args = parser.parse_args()

    reports, categories = _run_benchmark_systems(args.dataset_dir, args.split)

    generated_at = datetime.now(timezone.utc).isoformat()
    sections = [
        "<!-- AUTO-GENERATED by scripts/generate_results.py — do not hand-edit. -->",
        "# Generated Results Tables",
        "",
        f"Generated: {generated_at}",
        "",
        "This file is regenerated by running `python scripts/generate_results.py`. "
        "It re-runs the live benchmark scoring code and reads the raw JSON already "
        "written by `scripts/run_experiments.py` — it never invents numbers. Any "
        "experiment not yet run is shown as 'Pending — not yet executed'.",
        "",
        _benchmark_table(reports, categories),
        "",
        _weight_sensitivity_table(),
        "",
        _threshold_sensitivity_table(),
        "",
        _ablation_table(),
        "",
        "## H1-H4 status",
        "",
        "H1-H4 require a real LLM-backed agent (task success rate, "
        "multi-model detection comparison, malicious-execution-rate, and "
        "exfiltration-rate under live agent runs) and are **Pending — not yet "
        "executed**; see `docs/research_hypotheses.md` for the full status of "
        "every hypothesis.",
        "",
    ]
    out_path = Path(args.out)
    out_path.write_text("\n".join(sections) + "\n")
    print(f"Wrote generated results tables to {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
