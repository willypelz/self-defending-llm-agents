# Research Gap Analysis (Phase 1)

**Status**: Phase 1 investigation. Claims here are provisional and must be
revisited after the full 20–40 paper systematic review (tracked as a
follow-up todo) is complete. Nothing in this document should be read as a
final novelty claim — see Section 4 ("What we are NOT claiming").

## 1. Summary of the Landscape (see `docs/competitive_landscape.md` for detail)

Three categories of existing, verifiable prior art were identified:

1. **Guardrail/runtime-control frameworks** (NeMo Guardrails, Guardrails AI,
   AgentGuard) — programmable input/output rails, largely conversation- or
   schema-validation-centric. They do not, based on public documentation
   reviewed, maintain a continuously updated per-execution **risk state**
   that flows through intent analysis → tool authorization → output/memory
   validation as a single coupled pipeline.
2. **Evaluation-only benchmarks** (AgentDojo, WASP, JailbreakBench, OASB,
   AgentHarm) — these measure whether an agent or a bolted-on detector
   resists attacks, but are explicitly designed as **external evaluation
   harnesses**, not as embeddable runtime defense layers. OASB's own
   documentation states it evaluates "whether a runtime security product
   can detect and respond to threats" — i.e., it assumes the runtime
   product already exists and is supplied by the user of the benchmark.
3. **Multi-agent orchestration + safety-eval frameworks** (Microsoft
   SafeAgents) — provide a framework-agnostic orchestration layer with
   attached benchmarks (ARIA, DHARMA, AgentHarm, ASB), but is oriented
   around *building* multi-agent systems and *plugging in* existing
   benchmarks, rather than *hardening execution* via an internal
   risk-adaptive authorization pipeline with structured, policy-traceable
   explainability for every decision.

## 2. The Gap (provisional)

Based on the evidence gathered so far, no single publicly available,
actively maintained open-source project was found that combines **all** of
the following in one coupled system:

- A **runtime execution-lifecycle pipeline** (input → LLM reasoning intent
  analysis → risk assessment → policy evaluation → tool authorization →
  execution → output validation → memory validation → continuous
  monitoring) implemented as the actual control flow of the agent, not an
  external evaluator bolted on afterward.
- A **quantified, multi-factor risk score** that is recomputed per step and
  drives graduated authorization decisions (allow / allow-with-monitoring /
  require-approval / block-and-quarantine), with the specific weighting
  scheme experimentally justified and compared against alternatives (not
  just a survey-level taxonomy of risk factors, which does already exist,
  e.g., the TRiSM survey).
- A **broad attack taxonomy (≥50 scenarios across ≥15 categories)** spanning
  prompt injection, tool poisoning, privilege escalation, memory poisoning,
  exfiltration, cross-agent attacks, and confused-deputy attacks, paired
  1:1 with detectors and mitigations in the same codebase, with an
  explicit utility/security tradeoff benchmark (task success rate vs.
  attack success rate) rather than a security-only scorecard.
- **Structured, secret-safe explainability** attached to every block/allow
  decision, tied to versioned, testable policy definitions.

**Closest prior art requiring explicit differentiation:**
- `opena2a-org/oasb` — broadest existing open scenario count (222) and
  MITRE ATLAS mapping, but is explicitly an *evaluation suite for
  externally supplied products*, not a reference runtime implementation.
- `microsoft/SafeAgents` — closest in spirit to a coupled
  framework+benchmark, but oriented around multi-framework agent
  orchestration and adapter compatibility (AutoGen/LangGraph/OpenAI
  Agents) rather than a first-class adaptive risk/policy/authorization
  pipeline as the primary contribution.
- `ethz-spylab/agentdojo` — most rigorous peer-reviewed dynamic
  attack/defense environment, but scoped to prompt injection rather than
  the full requested taxonomy.

## 3. Proposed Differentiated Contribution

Given the above, the defensible novelty angle (pending full literature
review) is **not** "the first agent security framework" or "the first
agent security benchmark" — both framings are false given OASB, AgentDojo,
SafeAgents, and AgentHarm already exist. The defensible contribution is
narrower and must be stated precisely once implemented and evaluated:

> A reference implementation of a **risk-adaptive runtime authorization
> pipeline** ("Runtime Agent Security Layer") that (a) couples detection,
> quantified risk scoring, policy evaluation, and mitigation into the
> agent's actual execution path rather than an external evaluator, (b) is
> evaluated against the broadest attack taxonomy assembled in one benchmark
> to date within this project's own experiments (comparison to OASB's 222
> scenarios and AgentDojo's suite to be performed empirically, not
> assumed), and (c) explicitly measures the utility/security tradeoff and
> false-positive rate of adaptive vs. static authorization (H6), which is
> not the primary focus of OASB, AgentDojo, or SafeAgents' public
> documentation.

This framing must be re-validated against the full literature review
before appearing in any paper draft, README, or dataset card.

## 4. What We Are NOT Claiming (guardrails against fabrication)

- We are **not** claiming this is the first LLM agent security framework,
  benchmark, or dataset — multiple prior projects exist (documented above).
- We are **not** claiming adoption, citations, stars, or downloads for our
  own (not-yet-built) artifact — all such figures are labeled "Not yet
  demonstrated" until real and independently verifiable.
- We are **not** claiming the risk-scoring formula is theoretically novel
  until the TRiSM survey and related risk-management literature are fully
  reviewed; the contribution, if any, is in experimental weighting
  validation, not the existence of a weighted-sum risk formula.
- We are **not** claiming completeness of the literature review in this
  document — it is a Phase 1 seed set (see `docs/competitive_landscape.md`
  §4) pending expansion to 20–40 papers with IEEE Xplore / ACM Digital
  Library coverage.

## 5. Open Questions for Phase 1 Completion

1. Does OASB's 222-scenario taxonomy already cover most of the 17 attack
   categories in the master plan? (Requires cloning/reading OASB's scenario
   source, not just its README — tracked as follow-up.)
2. Does the TRiSM survey (or a cited paper within it) already propose a
   weighted multi-factor agent risk score equivalent to the one drafted in
   `plan.md`? (Requires full-text read.)
3. Is there an existing dataset with the exact structured schema proposed
   in the master plan (attack_type, expected_security_decision, risk_score,
   mitigation fields)? Lakera's b3 benchmark dataset is the closest
   candidate and needs schema-level comparison.

These questions must be resolved (or explicitly marked "unresolved,
proceeding under stated assumption") before Phase 2 architecture documents
are finalized, since they directly affect the taxonomy and risk-model
design.

## 6. Partial Resolution of Open Questions (this session)

- **Q1 (OASB taxonomy overlap)** — partially resolved. OASB's corpus
  directory (`opena2a-org/oasb/corpus/`) is organized into batch files:
  `benign`, `dataexfil`/`exfil`, `injection`, `persist`, `priv`
  (privilege escalation), `rce`, `social`, `stego`, `supply-chain` — roughly
  8–9 categories. This is narrower than the 17 attack categories in the
  master plan (it does not appear to name memory poisoning, cross-agent
  attacks, goal hijacking, or context manipulation as distinct categories,
  though some may be subsumed under existing ones — full scenario-level
  review not yet performed). **Assumption to validate later**: our broader
  categorical taxonomy is a genuine point of differentiation, not just a
  relabeling of OASB's categories.
- **Q2 (TRiSM risk-formula overlap)** — unresolved at abstract level. The
  TRiSM survey (`aiopen.2026.02.006`) is confirmed to be a **review/survey
  paper**, not an empirical framework or benchmark implementation. This
  supports treating it as related-work/citation material rather than a
  competing implementation, but does not rule out that it (or a paper it
  cites) already proposes a similar weighted risk formula. Full-text
  review still required before finalizing risk-model novelty language.
- **Q3 (dataset schema overlap)** — unresolved; Lakera b3 benchmark schema
  was not inspected in detail this session (no public API/download
  performed). Tracked as a follow-up before dataset card finalization.
