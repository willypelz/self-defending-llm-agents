"""experiments/ — Phase 6 experiment orchestration package.

Holds sweep configurations (``configs/``) and raw per-record prediction
output (``results/``) for the weight-sensitivity, threshold-sensitivity,
and ablation experiments run by ``scripts/run_experiments.py``, per
``docs/evaluation_plan.md``.

All experiments in this package are run against the **RASL-heuristic**
rule-based system (no LLM call) — the framework's non-LLM-dependent
components (risk engine, policy engine, authorization engine, ablatable
detectors). Any hypothesis requiring a real LLM-backed agent (task
success rate, full H1-H4 detection comparison across models) is
explicitly out of scope here and marked "Pending — not yet executed" in
the generated reports, per the project's no-fabrication discipline.
"""
