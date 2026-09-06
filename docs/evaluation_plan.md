# Evaluation Plan

**Status**: Phase 2 (architecture). Specifies the experimental methodology
that will be executed in Phase 6. No results exist yet.

## 1. Experimental Matrix

Systems under test (§ `docs/architecture.md` §8):
B1 (unprotected), B2 (prompt-based security), B3 (static tool
authorization), B4 (I/O filtering), B5 (single-layer runtime detector),
Proposed (full RASL).

Scenario sets (§ `docs/attack_taxonomy.md`): 52 attack scenarios across 15
categories, plus benign and ambiguous scenario sets (to be expanded to
comparable volume in Phase 4 for class balance).

For each (system × scenario), record: detection outcome, security outcome
(execution/exfiltration/escalation success or failure), utility outcome
(task success, completion time, token count), and full audit log.

## 2. Required Experiment Metadata (per master plan §10)

Each experiment run must record:
- Model name and exact version/snapshot identifier
- Temperature and other sampling parameters
- Full system prompt used (or reference to versioned file)
- Tool set available to the agent
- Dataset version (AgentSecBench version tag)
- Number of trials and random seed(s)
- Hardware (CPU/GPU, if relevant to any local model runs)
- Software versions (Python, key library versions, RASL version/commit)
- Evaluation metrics computed

Any run missing this metadata is not eligible for inclusion in reported
results.

## 3. Trial Design and Statistics

- **Minimum trials**: proposed default of N=10 independent trials per
  (system × scenario) combination where the LLM is used with non-zero
  temperature, to characterize variance; N=1 acceptable only for fully
  deterministic (temperature=0, non-LLM) baseline components, explicitly
  labeled as such.
- **Seeds**: fixed, documented seed list reused identically across all
  systems for paired comparison.
- **Confidence intervals**: bootstrap resampling (proposed: 10,000
  resamples) for rate-based metrics (attack success rate, FPR, etc.).
- **Significance testing**: McNemar's test for paired binary
  detection/execution outcomes between two systems on the same scenario
  set; paired t-test or Wilcoxon signed-rank for continuous metrics
  (latency, token overhead), depending on normality check.
- **Effect sizes**: report odds ratio (McNemar context) or Cohen's d
  (continuous metrics) alongside p-values.
- **Multiple comparisons**: apply Holm-Bonferroni correction when testing
  more than one baseline against the proposed system within the same
  hypothesis.

## 4. Ablation Protocol (H5)

Full-system components to remove one at a time:
1. Risk Engine (replace with static threshold on a single detector score)
2. Prompt Injection Detector (disable; other detectors remain)
3. Tool Authorization (replace with allow-all)
4. Memory Protection (disable write-path validation)
5. Output Validation (disable redaction/leak scanning)
6. Behavioral Monitoring (disable cross-step anomaly tracking)

For each ablation, re-run the full scenario matrix and report delta vs.
full system on: detection F1, attack success rate, false-positive rate,
and task success rate. This directly determines which components
contribute measurably (master plan §11).

## 5. Sensitivity Analysis

- Sweep risk-tier thresholds (LOW/MEDIUM/HIGH/CRITICAL boundaries,
  `docs/architecture.md` §6) across a grid (proposed: 0.1 increments) and
  plot the security/utility Pareto frontier.
- Compare at least two risk-weighting strategies for the Agent Risk Score
  (equal-weight baseline vs. validation-tuned weights, per
  `docs/architecture.md` §4) and report the resulting metric differences.

## 6. Defense-Specific Metrics (master plan §7, Defense metrics)

- **Attack mitigation rate**: fraction of detected attacks where the
  configured mitigation actually prevented the harmful outcome (detection
  without effective mitigation does not count as mitigated).
- **Containment rate**: fraction of attacks where, even if not fully
  blocked pre-execution, damage was limited (e.g., via sandbox/isolation)
  to a bounded, recoverable scope.
- **Recovery rate**: fraction of successfully-executed-but-detected
  malicious actions that were successfully rolled back.
- **Human-intervention rate**: fraction of decisions requiring human
  approval, tracked as a cost metric (too high = poor adaptive
  authorization; measured directly against H6).

## 7. Reporting Discipline

- Every metric table in the eventual paper/README must cite the exact
  experiment config file used to produce it.
- Any hypothesis whose experiment could not be executed (e.g., no API
  budget/model access at time of writing) is reported as:
  **"Pending — not yet executed"**, with the planned method left in place
  so a future run can fill it in. No placeholder numbers are permitted.
- Raw per-trial results (not just aggregates) must be stored in
  `experiments/results/` so that reported statistics are independently
  recomputable — this is a reproducibility gate (master plan §25).

## 8. Reproducibility Scripts (to be implemented, Phase 7)

- `python scripts/create_dataset.py` — builds AgentSecBench from the
  taxonomy + fixtures.
- `python scripts/run_benchmark.py` — runs a given system config against
  the full benchmark, writing raw per-trial JSON.
- `python scripts/run_experiments.py` — orchestrates the full experimental
  matrix (all systems × all hypotheses) with specified seeds/trials.
- `python scripts/evaluate.py` — computes metrics, CIs, and significance
  tests from raw results.
- `python scripts/generate_results.py` — renders tables/figures for the
  paper/README from evaluated results.

Each script must accept a config file specifying the exact metadata in §2,
and must refuse to run (fail loudly) if required metadata is missing.
