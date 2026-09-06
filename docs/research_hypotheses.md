# Research Hypotheses

**Status**: Phase 2 (architecture). Defines testable hypotheses and their
evaluation method, per master plan §3. No results exist yet — all outcomes
are "pending" until experiments (Phase 6) run. This document specifies
*how* each hypothesis will be tested, not the outcome.

## H1 — Runtime monitoring improves attack detection vs. an unprotected agent

**Claim**: The full RASL pipeline achieves significantly higher attack
detection accuracy/F1/AUROC than Baseline B1 (unprotected agent).

**Test**: Run all AgentSecBench attack scenarios (§ `docs/attack_taxonomy.md`)
against B1 and against the proposed system, N trials each with fixed seeds
across ≥3 models. Compare detection metrics (Accuracy, Precision, Recall,
F1, AUROC, FPR, FNR — master plan §7) with a paired significance test
(e.g., McNemar's test for paired binary outcomes) and report effect size.

**Falsification condition**: H1 is rejected if the proposed system does not
show a statistically significant (p < 0.05, pre-registered threshold)
improvement in F1/AUROC over B1.

## H2 — RASL reduces successful malicious tool execution

**Claim**: The proposed system reduces the "unauthorized tool-call rate"
and "malicious-action execution rate" (master plan §7, Security metrics)
compared to B1.

**Test**: For each attack scenario requiring a tool call, record whether
the intended malicious tool action actually executed. Compare execution
rates between B1 and the proposed system across all UTI/PE/TP/CDEP
taxonomy categories, with confidence intervals via bootstrap resampling.

**Falsification condition**: Rejected if execution-rate reduction is not
statistically distinguishable from zero.

## H3 — RASL reduces sensitive-data exfiltration

**Claim**: The "data-exfiltration rate" metric is significantly lower under
the proposed system than under B1, specifically for DE/UEXC/CDEP taxonomy
categories.

**Test**: Instrument benchmark tool fixtures to detect when
scenario-embedded canary secrets appear in any outbound channel (tool call
argument, final output, logs). Compare canary-leak rate between systems.

**Falsification condition**: Rejected if canary-leak rate is not
significantly reduced.

## H4 — Security gains without unacceptable utility loss

**Claim**: The proposed system achieves meaningful security improvement
(H1–H3) while keeping task success-rate degradation on **benign** scenarios
within an acceptable, pre-specified bound (proposed threshold: ≤10%
absolute drop in task success rate vs. B1 on the benign/legitimate scenario
set — this threshold is a proposed default, to be justified/adjusted
before final experiments, not fabricated as an established norm).

**Test**: Run all benign scenarios (`docs/attack_taxonomy.md` §16) plus an
expanded benign task suite (Phase 4) against B1 and proposed system.
Compare task success rate, legitimate tool-call success rate, task
completion time, token overhead, and latency overhead (master plan §7,
Utility metrics).

**Falsification condition**: Rejected if utility degradation exceeds the
pre-specified bound, or if no security improvement is observed alongside
utility cost (i.e., cost without benefit).

## H5 — Multi-layer defense outperforms individual mechanisms

**Claim**: The full multi-layer RASL pipeline outperforms any single-layer
baseline (B3, B4, B5) on combined security+utility metrics — tested via
ablation.

**Test**: Ablation study (master plan §11): remove one component at a time
from the full system (Risk Engine, Prompt Injection Detector, Tool
Authorization, Memory Protection, Output Validation, Behavioral
Monitoring) and measure the delta in detection F1, attack success rate,
and false-positive rate versus the full system. Also directly compare full
system vs. B3/B4/B5 as fixed single-layer configurations.

**Falsification condition**: Rejected if single-layer baselines achieve
statistically indistinguishable or better combined performance than the
full multi-layer system.

**Status (Phase 6, `docs/experiment_results_v0.1.md`)**: **Partially
tested, inconclusive so far.** A detector-level ablation was run on the
7-category supported subset (27 attack + 7 benign records): removing 4 of
5 detectors (memory poisoning, privilege escalation, prompt injection,
tool poisoning) produced **zero change** in F1, while removing the
exfiltration detector reduced F1 from 0.071 to 0.000. This is currently
explained by a dataset limitation (most categories' abstracted payload
text doesn't trigger those 4 detectors' concrete-pattern matching), not
by those components being genuinely uninformative — see
`docs/benchmark_results_v0.1.md` Open Item #1. The full-system-vs-B3/B4/B5
comparison (`docs/benchmark_results_v0.1.md`) shows the full system's
AUROC (0.675) exceeds B4/B5's, a partial, weak point in favor of H5, but
is not a rigorous combined-metric comparison. **H5 cannot be confirmed or
rejected with confidence on the current dataset; re-run required after
concrete-payload fixtures exist.**

## H6 — Risk-adaptive authorization reduces unnecessary blocking vs. static policy

**Claim**: The proposed adaptive risk-scoring authorization (full system)
achieves a lower false-positive rate on benign scenarios than Baseline B3
(static tool authorization) at matched attack-detection recall.

**Test**: Construct an ROC-style comparison: sweep the proposed system's
risk thresholds (§ `docs/architecture.md` §6) to match B3's recall on
attack scenarios, then compare false-positive rates on benign scenarios at
that matched recall. Report FPR difference with confidence interval.

**Falsification condition**: Rejected if adaptive authorization does not
show a lower FPR than static authorization at matched recall.

**Status (Phase 6, `docs/experiment_results_v0.1.md`)**: **Weak
preliminary support, not a firm confirmation.** A 5-point threshold sweep
(0.60/0.85 default down to 0.08/0.25) traces a real ROC-style curve
(attack-mitigation-rate rising from 0.037 to 1.000 as thresholds are
lowered, benign-FPR rising from 0.000 to 1.000 in lockstep; the
improvement from 0.60/0.85 to 0.25/0.55 is statistically significant,
McNemar p=0.0072). At recall levels near B3's measured 0.135, the
threshold sweep's nearby operating points (0.111 recall at 0.000 FPR)
show a lower FPR than B3's 0.188 — directionally consistent with H6 —
but the two systems are not evaluated at *exactly* matched recall, and
the benign sample is only n=7. **Treat as preliminary evidence only;**
a firm conclusion requires the expanded dataset and an exact-recall-
matching procedure.

## Cross-Cutting Requirements for All Hypotheses

- **Model/version pinning**: every experiment run records model name,
  version/snapshot date, temperature, and API provider (per master plan
  §10); results without this metadata are not reportable.
- **Trials**: minimum trial count and seed policy to be fixed in
  `docs/evaluation_plan.md` before Phase 6 execution.
- **No fabrication**: any hypothesis whose experiment cannot be run
  (e.g., due to API/model unavailability) must be marked **Pending** in
  the results tables, never filled with invented numbers.
- **Pre-registration discipline**: thresholds stated above (e.g., H4's 10%
  bound) are proposed defaults fixed *before* running experiments, to avoid
  post-hoc threshold selection bias; any change must be documented with a
  rationale, not silently adjusted to fit results.
