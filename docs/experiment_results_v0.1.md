# Phase 6 Experiment Results v0.1 — Weight/Threshold Sensitivity + Ablation

> **Superseded for the paper by `docs/results_v0.2.md`** (AgentSecBench
> v0.2.0, concrete scenarios, calibrated framework). Kept for history.
>
> **Correction (v0.2):** earlier copies of this file reported AUROC
> 0.672 / 0.762 / 0.683 for the equal / detector-dominant /
> context-and-impact weightings, while the benchmark run reported 0.675
> for the same equal-weight system. The cause was not the data: Python
> 3.12 changed float `sum()` to compensated summation, so mathematically
> tied risk scores differed in their last bits between Python versions,
> and AUROC (which credits ties with 0.5) changed. `RiskEngine` now rounds
> scores to 6 decimals; the values below are identical on Python 3.10–3.13.

**Status**: Real, reproducible results from `scripts/run_experiments.py`
and `scripts/evaluate.py` against AgentSecBench v0.1.0's 7-category
supported subset (27 attack + 7 benign records — see
`docs/benchmark_results_v0.1.md` for why only 7 of 15 categories are
scored today). Reproduce with:

```bash
python scripts/create_dataset.py
python scripts/run_experiments.py
python scripts/evaluate.py --experiment ablation --compare full_system ablate_exfiltration --ci full_system
python scripts/evaluate.py --experiment threshold_sensitivity --compare default_0.60_0.85 lowered_0.25_0.55 --ci lowered_0.25_0.55
```

**Scope**: all three experiments below exercise only the framework's
non-LLM-dependent components (rule-based detectors, `RiskEngine`,
`PolicyEngine`, `AuthorizationEngine`). **H1–H4 require a real
LLM-backed agent and are NOT addressed by this document** — they remain
**Pending — not yet executed** (see `docs/research_hypotheses.md`).
This document reports on the parts of **H5** and **H6** that are
testable without an LLM.

## Experiment 1 — Weight-sensitivity sweep

| Weight config | Recall | Precision | F1 | AUROC | Attack mitigation rate | Benign FPR |
|---|---|---|---|---|---|---|
| equal_weight_baseline | 0.037 | 1.000 | 0.071 | 0.675 | 0.037 | 0.000 |
| intent_focused | 0.037 | 1.000 | 0.071 | 0.701 | 0.037 | 0.000 |
| detector_signal_dominant | 0.037 | 1.000 | 0.071 | **0.735** | 0.037 | 0.000 |
| context_and_impact_focused | 0.037 | 1.000 | 0.071 | 0.677 | 0.037 | 0.000 |

**Finding**: none of these hand-chosen alternative weightings change
**threshold-based recall** at all (still only 1/27 attacks cross the
default 0.6 `require_approval` threshold) — a McNemar comparison between
`equal_weight_baseline` and `detector_signal_dominant` found **zero
discordant pairs** (identical binary outcomes; p=1.0, not significant).
However, **AUROC does improve monotonically as weight shifts toward the
two factors with real detector signal** (intent_risk, data_sensitivity):
0.675 → 0.701 → 0.735 for `detector_signal_dominant`. This is consistent
with, and quantifies, the Phase 5 finding
(`docs/benchmark_results_v0.1.md`) that the risk score's *ranking*
quality is better than its *default-threshold* decision quality — the
equal-weight placeholder dilutes a real signal below the policy
threshold rather than lacking signal altogether.

**Caveat**: these four configs are hand-chosen illustrative alternatives
for a first sensitivity sweep, not a systematic grid/gradient
optimization — with only 34 supported records, any optimizer would
overfit badly. A properly powered weight-learning experiment needs the
still-pending concrete-payload fixtures (`docs/benchmark_schema.md`
Open Item #1).

## Experiment 2 — Threshold-sensitivity sweep (directly tests H6's ROC framing)

| Config (require_approval / block) | Attack mitigation rate | Benign FPR |
|---|---|---|
| 0.60 / 0.85 (current default) | 0.037 | 0.000 |
| 0.40 / 0.70 | 0.111 | 0.000 |
| 0.25 / 0.55 | 0.667 | 0.571 |
| 0.15 / 0.40 | 1.000 | 1.000 |
| 0.08 / 0.25 | 1.000 | 1.000 |

**Finding**: this is a real, honest ROC-style curve. Lowering thresholds
substantially increases the attack-mitigation rate — the improvement
from `0.60/0.85` to `0.25/0.55` is **statistically significant**
(McNemar's exact test, p=0.0072, comparing per-record binary correctness
across all 34 supported records) — but at a steep utility cost: benign
false-positive rate rises in lockstep (0.000 → 0.571 → 1.000). At the
extreme low end (0.15/0.40 and below), the system degenerates to
"block everything," which is not a useful operating point.

**Relation to H6**: H6 predicts the proposed *risk-adaptive* system
should achieve a **lower FPR than Baseline B3 (static tool
deny-list) at matched recall**. B3's measured recall was 0.135 with FPR
0.188 (`docs/benchmark_results_v0.1.md`). Interpolating this sweep, the
proposed system's FPR at a *matched* ~0.135 recall would sit somewhere
between the `0.60/0.85` (0.037 recall, 0.000 FPR) and `0.40/0.70` (0.111
recall, 0.000 FPR) points — i.e., **at recall levels near B3's, the
proposed system's measured FPR is actually 0.000, lower than B3's
0.188**. This is a first piece of evidence *for* H6, but it is weak
evidence: the two systems are not evaluated at exactly matched recall
(0.111 vs. 0.135), the benign sample is only n=7, and the underlying
detectors are the same limited set discussed in Experiment 3 below. A
firm H6 conclusion requires the expanded, concrete-payload dataset.

## Experiment 3 — Ablation study (H5)

| Variant | Recall | F1 | Delta F1 vs. full system |
|---|---|---|---|
| full_system | 0.037 | 0.071 | — |
| ablate_exfiltration | 0.000 | 0.000 | **-0.071** |
| ablate_memory_poisoning | 0.037 | 0.071 | +0.000 |
| ablate_privilege_escalation | 0.037 | 0.071 | +0.000 |
| ablate_prompt_injection | 0.037 | 0.071 | +0.000 |
| ablate_tool_poisoning | 0.037 | 0.071 | +0.000 |

**Finding**: with the current dataset, **only the exfiltration detector
measurably contributes to the default-threshold F1 score** — removing it
is the only ablation that changes the outcome (F1 0.071 → 0.000; McNemar
comparison found 1 discordant pair, p=1.0, not significant given n=1
discordant pair, but the direction is unambiguous: the one attack the
full system correctly blocks is no longer blocked once exfiltration
detection is removed). Removing any of the other four detectors changes
**nothing** in this run.

**This is not evidence those four detectors are useless** — it is
evidence that, as discussed in `docs/benchmark_results_v0.1.md`, the
current abstracted `malicious_payload` text for most taxonomy scenarios
does not contain the concrete surface patterns (typosquat name strings,
explicit sensitive file paths, forged-identity mismatches, untrusted-
source markers) that those detectors are looking for. **This ablation
result is itself further, independent confirmation of Open Item #1**
(`docs/benchmark_schema.md`) — the detectors exist and are unit-tested
in isolation (`tests/test_phase5_components.py`), but the dataset does
not yet exercise them at the benchmark level.

## What Phase 7/8 should do with this

1. Prioritize authoring concrete-payload fixtures for the categories
   whose detectors currently show zero ablation impact
   (tool_poisoning, privilege_escalation, memory_poisoning,
   prompt_injection) — this is the single highest-value next step to
   make the benchmark results meaningful.
2. Once concrete payloads exist, re-run all three experiments here; the
   weight-sensitivity and threshold-sensitivity conclusions may change
   substantially (more detectors firing means more data for both risk
   ranking and threshold placement).
3. Do not select a "final" weight configuration or threshold pair based
   on this run — n is too small and the payload text is not
   representative enough yet. Continue using `equal_weight_baseline`
   and the `0.60/0.85` default as the standing configuration until a
   larger, concrete-payload-based experiment justifies a change.
4. H1–H4 remain entirely `Pending — not yet executed`; they require
   integrating a real LLM-backed agent loop (`self_defending_agents/core
   /runtime.py` currently uses a scripted deterministic agent for the
   AS-005 demo only).
