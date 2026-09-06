# Changelog

All notable changes to this project are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this
project has not yet made a tagged public release, so everything below is
tracked as `0.1.0` (in progress).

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
