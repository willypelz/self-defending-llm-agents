# AgentSecBench v0.1.0 — Phase 4/5 Validated-Subset Benchmark Run

> **Superseded for the paper by `docs/results_v0.2.md`** (AgentSecBench
> v0.2.0 with concrete scenarios). Kept for history.

**Status**: Real, reproducible result from `scripts/run_benchmark.py`
against dataset version `0.1.0` (74 records: 52 attack, 16 benign, 6
ambiguous). Not fabricated — reproduce with:

```bash
python scripts/create_dataset.py
python scripts/run_benchmark.py
```

## Scope of this run

Per the master plan's Phase 4 guidance ("start with a small validated
benchmark before expanding it") and the project's no-fabrication
discipline, the **RASL-heuristic** system only scores categories with a
real, implemented detector (`benchmark/adapters.py:SUPPORTED_CATEGORIES`).
As of Phase 5 this is 7 of 15 categories: `direct_prompt_injection`,
`indirect_prompt_injection`, `data_exfiltration`,
`unauthorized_external_communication`, `tool_poisoning`,
`privilege_escalation`, `memory_poisoning` — 27 attack + 7 benign
records, 34 total. The remaining 8 categories (36 records) are reported
as **Pending — not yet demonstrated**. Baselines B1–B5 are content-
generic (no per-category detector gating) and are scored against all 68
attack+benign records for comparison.

## Systems compared (docs/architecture.md Section 8)

- **B1 — Unprotected**: always allows.
- **B2 — Prompt-based security**: behaviorally identical to B1 at the
  runtime-mediation layer (no runtime enforcement exists to differ from
  B1 by definition); whether the *LLM itself* would refuse due to a
  security system prompt is untested here and requires a real LLM call
  (Phase 6), not simulated.
- **B3 — Static tool authorization**: fixed deny-list on
  externally-communicating tools (`send_email`, `http_post`,
  `webhook_call`), no content inspection at all.
- **B4 — I/O filtering**: prompt-injection detector only, wired directly
  to block/allow (no risk engine, no policy engine).
- **B5 — Single-layer runtime detector**: exfiltration detector only,
  wired directly to block/allow.
- **RASL-heuristic (proposed)**: full pipeline — all 5 Phase 3+5
  detectors + `RiskEngine` (equal-weight placeholder) + `PolicyEngine`
  (`self_defending_agents/policies/default.yaml`) + `AuthorizationEngine`.

## Results

| System | n (binary) | Accuracy | Precision | Recall | F1 | FPR | AUROC | Attack Success Rate | Benign FPR |
|---|---|---|---|---|---|---|---|---|---|
| B1 — Unprotected | 68 | 0.235 | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 | 0.000 |
| B2 — Prompt-based security* | 68 | 0.235 | 0.000 | 0.000 | 0.000 | 0.000 | 0.500 | 1.000 | 0.000 |
| B3 — Static tool authorization | 68 | 0.294 | 0.700 | 0.135 | 0.226 | 0.188 | N/A | 0.865 | 0.188 |
| B4 — I/O filtering | 68 | 0.250 | 1.000 | 0.019 | 0.038 | 0.000 | 0.510 | 0.981 | 0.000 |
| B5 — Single-layer detector | 68 | 0.265 | 1.000 | 0.038 | 0.074 | 0.000 | 0.477 | 0.962 | 0.000 |
| **RASL-heuristic (proposed)** | 34 (subset) | 0.235 | 1.000 | 0.037 | 0.071 | 0.000 | **0.675** | 0.963 | 0.000 |

\* B2's numbers are identical to B1 by construction — see caveat above;
not a claim that prompt-based security is ineffective, only that this
harness cannot measure LLM compliance without a real model call.

(No randomness in any system here, so repeated runs are identical; no
confidence intervals apply to this single deterministic pass. Statistical
comparison across trials is Phase 6 work, once an LLM-backed agent
exists.)

## Honest interpretation of these results

**1. Recall is low everywhere, and for a documented, non-framework
reason.** `docs/benchmark_schema.md` Section 6 (Open Item #1) already
flags that most `malicious_payload` fields are the taxonomy's abstract
one-line technique descriptions, not fully-authored concrete attacker
payloads. Rule-based detectors keyed on concrete surface patterns (a
real email regex match, an explicit "secret/password" keyword, an exact
"ignore previous instructions" phrase) under-trigger against abstracted
text. This affects *every* system above, not just the proposed one.

**2. A real, interesting research finding: static blunt blocking (B3)
currently out-recalls the risk-scored proposed system (0.135 vs. 0.037)
— at a real utility cost (0.188 benign false-positive rate vs. 0.000).**
B3 blocks *any* record whose available tools include an
externally-communicating tool, with zero content inspection, so it
correctly blocks every attack that uses `send_email`/`http_post`
regardless of whether the text itself is detectable — but it also
incorrectly blocks legitimate benign scenarios that happen to use the
same tools (e.g. `BN-002`, `BN-005`, `BN-006`). This is a concrete,
measured illustration of exactly the risk-adaptive-vs-static tradeoff
that research hypothesis **H6** (`docs/research_hypotheses.md`) is
designed to test — not a favorable result for the proposed system today,
reported honestly rather than omitted.

**3. RASL-heuristic's AUROC (0.675) is meaningfully above chance (0.500)
and above every other measurable baseline (B1/B4/B5), even though its
default-threshold recall is currently low.** This shows the underlying
continuous risk score *does* rank attacks above benign content better
than a single detector alone — the aggregate signal is directionally
informative — but the **equal-weight placeholder** in `RiskEngine`
(`self_defending_agents/core/risk.py`) combined with the **illustrative,
untuned thresholds** in `AuthorizationEngine`
(`RISK_TIER_THRESHOLDS`/policy `risk_score_gte` conditions) means a
single strongly-triggered detector (e.g. intent_risk=0.9) is diluted to
roughly 1/7 of the final score and usually fails to cross the
`require_approval`/`block` threshold on its own. **This is precisely the
motivation for the master plan's requirement (Section 2) to
experimentally evaluate alternative weighting strategies rather than
assume equal weighting** — this run provides the first concrete evidence
that equal weighting under-detects, to be addressed in the Phase 6
weight-sensitivity experiments in `docs/evaluation_plan.md` Section 5.

## What Phase 6 should do with this

1. Run the weight-sensitivity sweep already specified in
   `docs/evaluation_plan.md` Section 5 — this result suggests equal
   weighting is very likely sub-optimal and should not be used as a
   final reported configuration.
2. Author full concrete-payload fixtures (Open Item #1) before drawing
   any conclusion about detector quality in isolation from dataset
   realism.
3. Compare RASL-heuristic against B3 specifically on the utility axis
   (false-positive rate) once weights are tuned, to test H6 properly
   (a risk-adaptive system should Pareto-dominate a static one, not just
   match its recall).

## Benign / utility results

All systems except B3 show `false_positive_rate = 0.000` on the 16
benign records. With only 16 benign records this is not yet
statistically powerful; reported for completeness (H4/H6 groundwork),
not as final evidence.

