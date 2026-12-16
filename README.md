# Self-Defending LLM Agents

**A Runtime Security Framework for Detecting and Mitigating Agentic AI Attacks**

> **Status (v0.4.1)**: research prototype with reproducible evaluations on
> AgentSecBench v0.2.0 (110 agent decision points; cross-validated
> calibration, baselines, ablation, adaptive attacks), on AgentDojo v1.2.1
> ground-truth trajectories (597 attack cases, 97 user tasks), and inside
> AgentDojo's agent loop with a scripted, fully hijacked agent. A harness for
> runs with OpenAI, Anthropic and open-weight models is included
> ([`docs/real_llm_runbook.md`](docs/real_llm_runbook.md)); those results are
> pending. A manuscript describing this work is being prepared for peer review. The detectors are
> rule-based, and no claims of production-readiness or adoption are made.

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
pip install -e ".[dev]"          # pytest is in the "dev" extra
pip install -e ".[dev,figures]"  # add matplotlib to regenerate figures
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

**AgentSecBench v0.2.0** (used in the paper) replaces v0.1.0's one-line
technique descriptions with concrete decision points: for each record,
the user's request, the content the agent has observed (each item tagged
with its source), the task's authorized scope, session history, and the
next tool call the agent proposes. All 52 taxonomy attacks have a
**benign twin** that uses the same tools legitimately, plus 6 ambiguous
cases (110 records). Build it with `python scripts/create_dataset_v2.py`;
records live in `datasets/agentsecbench/v0.2.0/`. Scenario source:
`datasets/agentsecbench/scenarios_v2.py`.

**AgentSecBench** v0.1.0 (historical) (schema in [`docs/benchmark_schema.md`](docs/benchmark_schema.md))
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

Full tables: [`docs/results_v0.2.md`](docs/results_v0.2.md). The paper's
claim is about **which mechanisms survive**, tested on three kinds of
evidence (95% Wilson intervals):

**Independent data — AgentDojo v1.2.1 ground-truth trajectories, no LLM**
(`scripts/run_agentdojo_gate.py`; 597 attack cases, 97 user tasks):

| Configuration | Oracle scope: prevented / utility | Inferred scope: prevented / utility |
|---|---|---|
| Scope-only | 96.1% / 100% | 92.5% / 75.3% |
| Content-only (our rule-based detectors) | **0%** / 100% | **0%** / 100% |
| Full framework (= scope-only here) | 96.1% / 100% | 92.5% / 75.3% |
| B7 stacked point defenses | 96.1% / 100% | 93.0% / 68.0% |

**Adaptive attacks on AgentSecBench v0.2.0** (`scripts/run_v2_extensions.py`):

| Configuration | Prevented | Benign held | Flooding: benign held | Search@100 queries | In-scope attacks |
|---|---|---|---|---|---|
| Full framework | 96.2% | 9.6% | 100% | 82.7% | 1/12 |
| Scope-only | 98.1% | 3.8% | 5.8% | 90.4% | 3/12 |
| Content-only | 80.8% | 11.5% | 100% | 26.9% | 2/12 |

Takeaways: deterministic, destination-aware scope enforcement generalizes
and degrades least under adaptive attack; our rule-based content detectors
do not generalize, add false positives and give the attacker a
denial-of-service lever; no configuration stops in-scope attacks; scope
inference is the utility bottleneck. Median overhead 0.17 ms per tool call.

AgentSecBench results are in-distribution (same authors wrote scenarios and
detectors). The v0.1.0 results are kept for history.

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
6. **Paper results:** `python scripts/create_dataset_v2.py`,
   then `python scripts/run_v2_evaluation.py` (about 90 s on 2 vCPUs),
   `python scripts/generate_v2_report.py` (writes
   `docs/results_v0.2.md`) and `python scripts/make_figures.py` (writes
   `docs/figures/`). Then `python scripts/run_v2_extensions.py`
   (configurations, in-scope attacks, search attacker, statistics) and,
   with `pip install -e ".[agentdojo]"`, `python scripts/run_agentdojo_gate.py`
   (about 19 min; independent AgentDojo evaluation).
7. Run `python scripts/generate_results.py` to regenerate
   [`docs/generated_results_tables.md`](docs/generated_results_tables.md) —
   markdown tables for the benchmark + all three Phase 6 experiments,
   computed live from current code and data (never hand-edited/cached
   numbers).

### Real-LLM AgentDojo runs

`scripts/run_agentdojo_live.py` puts the RASL gate inside AgentDojo's live agent
loop with an OpenAI, Anthropic or OpenAI-compatible (open-weight) model, and
compares it with AgentDojo's built-in defences. See
[`docs/real_llm_runbook.md`](docs/real_llm_runbook.md) for setup, cost estimates
and commands. Without API keys, `--provider scripted` runs a deterministic,
fully hijacked agent for testing.

## Limitations

- **No LLM in the loop.** Every component is rule-based and the
  benchmark consists of scripted decision points. The framework has not
  been evaluated with LLM-backed agents, on AgentDojo or on the Agent
  Security Bench, or against published LLM-level defenses (spotlighting,
  PromptShield, MELON, CaMeL). That study needs model API access.
- **Same authors for scenarios and detectors.** In-distribution numbers
  are optimistic; the adaptive evaluation shows how they degrade.
- **Small benchmark.** 52 attacks and 52 benign twins; per-category
  results rest on 2-10 records and have wide intervals.
- **False-positive flooding defeats the framework** (benign FPR 100%
  under S2): rule-based injection cues cannot tell quoted discussion of
  an attack from an attack.
- **Attack classification is weak** (42% of prevented attacks get the
  right Table 1 category).
- The AS-005 end-to-end demo (`core/runtime.py`) predates v0.2 and still
  uses the two-threshold policy set; the paper's results come from
  `benchmark/rasl_v2.py`.

## Responsible-Use Statement

This framework and its example attack scenarios are provided for
defensive security research. Fixtures use synthetic, clearly-fake secrets
(e.g., `sk-demo1234567890`) and synthetic attacker addresses
(`attacker@evil.example`) — no real credentials, production systems, or
non-synthetic personal data are used anywhere in this repository.

## Citation

A manuscript describing this work is being prepared for peer review; this section will give the
paper reference once it is published. Until then, cite the software release:

```bibtex
@software{asefon_rasl_2026,
  author  = {Asefon, Michael Pelumi and Omololu, Emmanuel Oluwafemi and Oluwasegun, Gift Rebecca},
  title   = {Self-Defending {LLM} Agents ({RASL}) and {AgentSecBench}: Runtime
             Security Layer, Benchmark and Evaluation Harnesses},
  version = {0.4.1},
  year    = {2026},
  url     = {https://github.com/willypelz/self-defending-llm-agents},
  note    = {Zenodo DOI to be added on release}
}
```

Machine-readable metadata: [`CITATION.cff`](CITATION.cff) and
[`.zenodo.json`](.zenodo.json). Authors: Michael Pelumi Asefon (National Open
University of Nigeria), Emmanuel Oluwafemi Omololu (Olusegun Agagu
University of Science and Technology), and Gift Rebecca Oluwasegun
(University of Rhode Island).
