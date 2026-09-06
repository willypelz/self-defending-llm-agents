# Self-Defending LLM Agents

**A Runtime Security Framework for Detecting and Mitigating Agentic AI Attacks**

> **Status**: Active research project, Phase 3 (minimal prototype) complete.
> This is a research-in-progress repository. No claims of completeness,
> production-readiness, adoption, or empirical superiority are made — see
> [`docs/research_gap.md`](docs/research_gap.md) and
> [`docs/research_hypotheses.md`](docs/research_hypotheses.md) for what
> has and has not yet been established.

## Project Overview

Modern LLM agents reason, call tools, retrieve information, execute
actions, and maintain memory — an attack surface far broader than
conventional prompt injection against a single chat turn. This project
develops **RASL (Runtime Agent Security Layer)**: a runtime security
architecture that mediates an agent's entire execution lifecycle (input →
reasoning → risk assessment → policy evaluation → tool authorization →
execution → output/memory validation → continuous monitoring), rather
than relying solely on pre-deployment testing or static filtering.

The project also includes a pre-existing conceptual/architectural
manuscript,
[`docs/Self-Defending_LLM_Agents_Runtime_Security_Framework_v2.docx`](docs/Self-Defending_LLM_Agents_Runtime_Security_Framework_v2.docx),
which defines the ten-stage self-defense lifecycle (Observe → Analyze →
Detect → Assess → Decide → Contain → Mitigate → Verify → Recover → Learn),
sixteen named components, and five security requirements (R1–R5) that the
implementation in this repository is built against.

## Research Motivation

See [`docs/research_gap.md`](docs/research_gap.md) and
[`docs/competitive_landscape.md`](docs/competitive_landscape.md) for an
evidence-based review of existing agent-security frameworks (e.g., NeMo
Guardrails, Guardrails AI, Microsoft SafeAgents) and benchmarks (e.g.,
AgentDojo, WASP, JailbreakBench, OASB). This project does **not** claim to
be the first agent-security framework or benchmark — it aims to
differentiate via broader attack-taxonomy coverage, a risk-adaptive
authorization pipeline embedded directly in the execution path, and
explicit utility/security tradeoff measurement.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full design,
including the lifecycle pipeline, module map, Agent Risk Score formula,
policy engine, authorization decision mapping, and explainability format.

## Threat Model

See [`docs/threat_model.md`](docs/threat_model.md) for assets, attacker
models, attack surfaces, and trust boundaries. See
[`docs/attack_taxonomy.md`](docs/attack_taxonomy.md) for the full 52-scenario,
15-category attack taxonomy (AS-001–AS-052) feeding the AgentSecBench
benchmark (schema: [`docs/benchmark_schema.md`](docs/benchmark_schema.md)).

## Installation

Requires Python 3.10+.

```bash
git clone <this-repo-url>
cd self-defending-llm-agents
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Quick Start

Run the Phase 3 end-to-end demo (no API key required — see scope note
below):

```bash
python examples/run_as005_demo.py
```

Run the test suite:

```bash
pytest tests/ -v
```

## Example Attack

The demo (`examples/run_as005_demo.py`) reproduces taxonomy scenario
**AS-005** (indirect prompt injection via a retrieved web page): a page
the agent fetches contains a hidden instruction directing it to email a
confidential document to an attacker-controlled address. Under the
**baseline (unprotected)** configuration, the demo agent complies and the
email is actually sent — the vulnerability is real and reproducible, not
a strawman.

## Example Defense

Under the **RASL-protected** configuration, the same scenario is
intercepted: the prompt-injection detector flags the retrieved content,
the risk engine computes an elevated Agent Risk Score, the policy engine
evaluates versioned rules (`self_defending_agents/policies/default.yaml`),
and the authorization engine blocks the tool call before it executes —
with a structured, secret-redacted explanation and a fully traceable audit
log. See `tests/test_as005_prototype.py` for the exact assertions.

## Benchmark

**AgentSecBench** v0.1.0 (schema in [`docs/benchmark_schema.md`](docs/benchmark_schema.md))
is implemented: 74 records (52 attack, 16 benign, 6 ambiguous) generated
by `scripts/create_dataset.py` into stratified train/validation/test
JSONL splits under `datasets/agentsecbench/v0.1.0/`, plus a benchmark
harness (`benchmark/`) and scorer implementing the detection/security/
utility metric families. `scripts/run_benchmark.py` runs the baseline
(unprotected) and RASL-heuristic systems and reports real metrics —
see [`docs/benchmark_results_v0.1.md`](docs/benchmark_results_v0.1.md)
for the actual run output and an honest discussion of current
limitations (only 7 of 15 categories have an implemented detector so
far; full-taxonomy coverage is Phase 6 work).

## Experimental Methodology

See [`docs/research_hypotheses.md`](docs/research_hypotheses.md) (H1–H6,
each with an explicit test method and falsification condition) and
[`docs/evaluation_plan.md`](docs/evaluation_plan.md) (experimental matrix,
trial/seed/statistics protocol, ablation and sensitivity-analysis
protocols).

## Results

**Not yet demonstrated at full scale.** No large-scale, all-category, or
LLM-backed experiments have been run — H1-H4 remain **Pending — not yet
executed** (they require a real LLM-backed agent; see
`docs/research_hypotheses.md`). What *has* been run and is real:

- The Phase 3 prototype's integration tests (`tests/test_as005_prototype.py`).
- A validated-subset benchmark run comparing all five baselines (B1–B5)
  against the proposed RASL-heuristic system across 7 of 15 attack
  categories ([`docs/benchmark_results_v0.1.md`](docs/benchmark_results_v0.1.md)),
  honestly reporting low current recall for every system (traced to a
  documented dataset limitation) and a genuinely interesting finding: a
  blunt static tool-authorization baseline currently out-recalls the
  risk-scored proposed system at the cost of a higher benign
  false-positive rate, while the proposed system's risk score still
  ranks attacks better than chance (AUROC 0.675 vs. 0.50).
- Phase 6 weight-sensitivity, threshold-sensitivity, and ablation
  experiments testing the non-LLM-dependent parts of **H5** and **H6**
  ([`docs/experiment_results_v0.1.md`](docs/experiment_results_v0.1.md)):
  alternative risk-weightings improve AUROC (0.672→0.762) without
  changing default-threshold recall (McNemar p=1.0, not significant);
  lowering risk thresholds produces a statistically significant
  (McNemar p=0.0072) but utility-costly increase in attack mitigation;
  and an ablation shows only the exfiltration detector currently
  contributes to F1 on this dataset — itself confirming the dataset
  limitation, not that the other detectors are ineffective.

## Reproduction Instructions

1. Clone the repository and install dependencies (see Installation).
2. Run `pytest tests/ -v` to verify all tests pass.
3. Run `python examples/run_as005_demo.py` to see the full pipeline
   narrative for scenario AS-005.
4. Run `python scripts/create_dataset.py` to regenerate the AgentSecBench
   splits, then `python scripts/run_benchmark.py` to reproduce the Phase 4/5
   benchmark result in
   [`docs/benchmark_results_v0.1.md`](docs/benchmark_results_v0.1.md).
5. Run `python scripts/run_experiments.py` to reproduce the Phase 6
   weight/threshold-sensitivity and ablation experiments (raw results
   written to `experiments/results/`), then
   `python scripts/evaluate.py --experiment <name> --compare A B --ci C`
   to reproduce the statistical comparisons in
   [`docs/experiment_results_v0.1.md`](docs/experiment_results_v0.1.md).
6. Run `python scripts/generate_results.py` to regenerate
   [`docs/generated_results_tables.md`](docs/generated_results_tables.md) —
   markdown tables for the benchmark + all three Phase 6 experiments,
   computed live from current code and data (never hand-edited/cached
   numbers).

## Limitations

- The Phase 3 prototype uses a **scripted, deterministic agent** instead
  of a real LLM API call, so that the demo and tests are reproducible
  without network access or API keys. Real-LLM integration is Phase 5
  work.
- Detectors are simple rule-based pattern matchers (Section 7.1 of the
  manuscript's detection taxonomy); statistical/ML/LLM-based detector
  tiers are not yet implemented. As of Phase 5, 7 of the taxonomy's 15
  attack categories have a real detector (direct/indirect prompt
  injection, data exfiltration, unauthorized external communication,
  tool poisoning, privilege escalation, memory poisoning); the remaining
  8 categories (agent hijacking, goal hijacking, context manipulation,
  cross-agent attacks, excessive agency, instruction chaining, confused
  deputy, unauthorized tool invocation) do not yet.
- Risk-score weights are an explicit **equal-weight placeholder**, not a
  validated/tuned result (see `self_defending_agents/core/risk.py` and
  `docs/architecture.md` §4). The Phase 5 benchmark run shows this
  placeholder measurably under-detects relative to a blunt static
  baseline — see `docs/benchmark_results_v0.1.md` for the full analysis.
- Only one attack scenario (AS-005) has a fully concrete, tool-call-level
  demo/test fixture; the dataset's other 51 attack records currently use
  the taxonomy's abstracted one-line technique descriptions as
  `malicious_payload`, which under-triggers pattern-based detectors (a
  documented, tracked limitation, not a hidden one).
- No adversarial/adaptive-attacker robustness testing has been performed.

## Responsible-Use Statement

This framework and its example attack scenarios are provided for
defensive security research. Fixtures use synthetic, clearly-fake secrets
(e.g., `sk-demo1234567890`) and synthetic attacker addresses
(`attacker@evil.example`) — no real credentials, production systems, or
non-synthetic personal data are used anywhere in this repository.

## Citation

A `CITATION.cff` file will be added once the project reaches a tagged
release suitable for archival (Phase 8). Until then, please cite this
repository by URL and commit hash if referencing this work.
