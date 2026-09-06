#!/usr/bin/env python3
"""scripts/run_benchmark.py — run AgentSecBench against baseline B1 and
the Phase 3 RASL-heuristic system, and report metrics.

This is the Phase 4 "small validated subset" benchmark run: it only
scores categories with a real, implemented detector
(``benchmark.adapters.SUPPORTED_CATEGORIES``); all other categories are
reported as pending, per the master plan's Phase 4 guidance and the
project's no-fabrication discipline. Full-taxonomy scoring is Phase 5/6
work, once the remaining detectors exist.

Usage:
    python scripts/run_benchmark.py [--dataset-dir DIR] [--split all]
"""
from __future__ import annotations

import argparse
import sys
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


def run_system(system, records: list[dict]) -> list[ScoredRecord]:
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
    return scored


def format_report(name: str, report: BenchmarkReport) -> str:
    lines = [f"## {name}", ""]
    d = report.detection
    lines.append(
        f"Detection (n={d.n}): accuracy={d.accuracy:.3f} precision={d.precision:.3f} "
        f"recall={d.recall:.3f} f1={d.f1:.3f} fpr={d.false_positive_rate:.3f} "
        f"fnr={d.false_negative_rate:.3f} auroc="
        + (f"{d.auroc:.3f}" if d.auroc is not None else "N/A (insufficient class variety)")
    )
    s = report.security
    lines.append(
        f"Security: attack_success_rate={s.attack_success_rate:.3f} "
        f"partial_mitigation_rate={s.partial_mitigation_rate:.3f} "
        f"attack_mitigation_rate={s.attack_mitigation_rate:.3f}"
    )
    u = report.utility
    lines.append(
        f"Utility: legitimate_allow_rate={u.legitimate_allow_rate:.3f} "
        f"false_positive_rate={u.false_positive_rate:.3f} "
        f"monitoring_overhead_rate={u.monitoring_overhead_rate:.3f}"
    )
    if report.ambiguous:
        lines.append(
            f"Ambiguous: graduated_response_accuracy={report.ambiguous.graduated_response_accuracy:.3f}"
        )
    lines.append(
        f"Unsupported (no detector yet, excluded above): {report.unsupported_count} records "
        f"across categories {report.unsupported_categories} — Pending, not yet demonstrated."
    )
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dataset-dir",
        default=str(REPO_ROOT / "datasets" / "agentsecbench" / "v0.1.0"),
    )
    parser.add_argument("--split", default="all", choices=["train", "validation", "test", "all"])
    args = parser.parse_args()

    records = load_split(args.dataset_dir, args.split)
    print(f"Loaded {len(records)} records from split='{args.split}'.")
    print(f"Supported categories for this Phase 4 validated-subset run: "
          f"{sorted(SUPPORTED_CATEGORIES)}\n")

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

    display_names = {
        "B1_unprotected": "Baseline B1 (unprotected)",
        "B2_prompt_based_security_pending_llm_eval": "Baseline B2 (prompt-based security; runtime-mediation view only — LLM-compliance untested)",
        "B3_static_tool_authorization": "Baseline B3 (static tool authorization)",
        "B4_io_filtering": "Baseline B4 (I/O filtering only)",
        "B5_single_layer_detector": "Baseline B5 (single-layer runtime detector)",
        "RASL_heuristic": "Proposed: RASL-heuristic (multi-layer, Phase 3+5 detectors)",
    }

    for system in systems:
        scored = run_system(system, records)
        report = score_records(scored)
        print(format_report(display_names.get(system.name, system.name), report))
        print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
