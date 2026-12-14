# Changelog

All notable changes to this project are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this
project uses semantic versioning; tagged releases are archived on Zenodo.

## [0.4.0] — 2026-12-14

Real-LLM evaluation harness and figures for the TDSC submission.

### Added
- Real-LLM AgentDojo harness (`benchmark/agentdojo_live.py`,
  `scripts/run_agentdojo_live.py`, `scripts/analyze_agentdojo_live.py`): the RASL
  gate runs inside AgentDojo's agent loop and checks every tool call before it
  executes. Compared against AgentDojo's spotlighting, repeat-prompt,
  PI-detector and tool-filter defences. Resumable JSONL runs, token estimate,
  Wilson intervals, paired McNemar tests with Holm correction.
- API-free scripted (fully hijacked) agent for testing the harness;
  `tests/test_agentdojo_live.py`.
- `docs/real_llm_runbook.md`; `live` extra in `pyproject.toml`.
- Scripted-agent end-to-end reference results
  (`experiments/results_agentdojo_live_scripted/`): scope-only prevention 92.7%
  (oracle scope) and 89.3% (inferred) of attacks the undefended agent completes.
- Two-column figures for the IEEE TDSC manuscript (`scripts/make_tdsc_figures.py`,
  `docs/figures/tdsc/`).
- `.zenodo.json` release metadata.

## [0.3.0] — 2026-12-13

Revision after peer review.

### Added
- Independent gate evaluation on AgentDojo v1.2.1 ground-truth trajectories
  without an LLM (`benchmark/agentdojo_gate.py`, `scripts/run_agentdojo_gate.py`):
  oracle vs inferred scope, six attack templates, S3 operators.
- Per-tool profiles in the task scope, so the Tool Invocation Monitor
  handles unseen tools (destination arguments, high-impact flags).
- 12 in-scope attacks (IS-001..IS-012) in `scenarios_v2.py`.
- `scripts/run_v2_extensions.py`: scope-only vs content-only configurations,
  feedback-driven search attacker with budget curve, Wilson intervals,
  Holm-adjusted McNemar tests, AUROC bootstrap CI.
- Figure 7 (search attacker); report sections for the new results.
- `tests/test_review_extensions.py`.

## [0.2.0] — 2026-12-13

Aligns the code with the manuscript and adds the paper's evaluation.

### Added
- AgentSecBench v0.2.0: 110 concrete decision points (52 attacks from
  the taxonomy, 52 benign twins, 6 ambiguous) —
  `datasets/agentsecbench/scenarios_v2.py`, `build_records_v2.py`,
  `scripts/create_dataset_v2.py`.
- Context Security Analyzer (normalization, base64 decode-and-rescan,
  role-spoof/goal-redefinition cues, action-provenance check) and Tool
  Invocation Monitor (task scope, destinations, paths, ACL, tenant,
  delegation, sensitive output).
- Four-band authorization with three thresholds (allow / restrict /
  sandbox / block), matching manuscript Section 8.2.
- Learned risk weights (non-negative L1 logistic regression, normalized
  to the simplex) and threshold selection — `core/calibration.py`.
- Attack Classification Module, Recovery and Revalidation Module,
  Sanitize mitigation.
- Hard runtime policies `policies/runtime_v2.yaml`.
- `benchmark/rasl_v2.py` (framework + baselines B1, B3-B7),
  `benchmark/adaptive.py` (S1 fragmentation, S2 FP flooding, S3
  best-of-5 signal minimization).
- `scripts/run_v2_evaluation.py`, `scripts/generate_v2_report.py`,
  `scripts/make_figures.py`, `docs/results_v0.2.md`, `docs/figures/`.
- `tests/test_v2_framework.py` (35 tests).

### Fixed
- AUROC mismatch (0.675 vs 0.672 for the same equal-weight system):
  caused by Python 3.12's compensated float `sum()` changing tied scores'
  last bits. `RiskEngine` now rounds scores to 6 decimals. The
  weight-sensitivity config now uses exact equal weights. v0.1 docs
  corrected (detector-dominant AUROC is 0.735, not 0.762).

### Changed
- Version 0.2.0; second author added to `CITATION.cff`.

## [0.1.0] — Unreleased

This is the initial research-artifact build-out, executed in the phases
described in `docs/research_gap.md` / the project plan. No GitHub
release, Hugging Face dataset publication, or Zenodo deposit has been
made yet — see `docs/impact_evidence.md` for the current (all-zero)
adoption/impact tracking.

### Added

- **Phase 1 — Research Investigation**: `docs/research_gap.md`,
  `docs/competitive_landscape.md`, grounded in live GitHub/HuggingFace/
  OpenAlex queries; no fabricated novelty or adoption claims.
- **Phase 2 — Architecture**: `docs/architecture.md`,
  `docs/threat_model.md`, `docs/attack_taxonomy.md` (52 attack scenarios
  across 15 categories), `docs/research_hypotheses.md` (H1-H6),
  `docs/evaluation_plan.md`, `docs/benchmark_schema.md`.
- **Phase 3 — Minimal Prototype**: end-to-end RASL pipeline demo for
  scenario AS-005 (indirect prompt injection → attempted exfiltration),
  with a scripted deterministic agent, risk engine, policy engine,
  authorization, and audit logging with secret redaction.
  `examples/run_as005_demo.py`, `tests/test_as005_prototype.py`.
- **Phase 4 — Benchmark**: AgentSecBench v0.1.0 — 74 dataset records
  (52 attack, 16 benign, 6 ambiguous), `scripts/create_dataset.py`,
  `benchmark/` harness (`adapters.py`, `loader.py`, `scorer.py`),
  `scripts/run_benchmark.py`, baselines B1 (unprotected) and the
  RASL-heuristic proposed system on a 7-category validated subset.
- **Phase 5 — Full Implementation**: remaining detectors
  (`memory_poisoning`, `privilege_escalation`, `tool_poisoning`,
  `unauthorized_external_communication`), mitigations, memory/behavior
  monitoring modules, and baselines B2-B5 (prompt-based security,
  static tool authorization, I/O filtering, single-layer detector).
- **Phase 6 — Experiments**: `experiments/` package, weight-sensitivity
  and threshold-sensitivity sweep configs, ablation study,
  `scripts/run_experiments.py`, `scripts/evaluate.py` (dependency-free
  McNemar's exact test + bootstrap CIs), `docs/experiment_results_v0.1.md`.
  H5/H6 partially tested with real, honestly-reported results; H1-H4
  remain explicitly "Pending — not yet executed" (require an LLM-backed
  agent).
- **Phase 7 — Reproducibility**: `scripts/generate_results.py` renders
  live-recomputed markdown result tables
  (`docs/generated_results_tables.md`) from the benchmark and experiment
  code — completing the five reproducibility scripts specified in the
  project plan (`create_dataset.py`, `run_benchmark.py`,
  `run_experiments.py`, `evaluate.py`, `generate_results.py`).
- **Phase 8 — Release** (in progress): `LICENSE` (MIT), `CITATION.cff`,
  `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, this
  `CHANGELOG.md`, `VERSION`.

### Known Limitations (see `README.md` for full list)

- Only 7 of 15 attack-taxonomy categories have an implemented detector
  so far; the rest are excluded from scored benchmark runs and reported
  as "Pending," not scored as failures.
- All current results come from rule-based heuristic components, not a
  real LLM-backed agent; H1-H4 are not yet tested.
- No third-party security review, GitHub release, Hugging Face dataset
  publication, or Zenodo DOI exists yet.
