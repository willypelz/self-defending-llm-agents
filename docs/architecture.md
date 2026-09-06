# Architecture: Runtime Agent Security Layer (RASL)

**Status**: Phase 2 (architecture). Describes the proposed design prior to
implementation. All performance/effectiveness claims are hypotheses (see
`docs/research_hypotheses.md`), not results.

**Relationship to the existing manuscript**: This repository already
contains a conceptual/architectural manuscript,
`docs/Self-Defending_LLM_Agents_Runtime_Security_Framework_v2.docx`
("Self-Defending LLM Agents: A Runtime Security Framework for Detecting
and Mitigating Agentic AI Attacks," a conceptual/architectural paper with
no original experiments, citing real, verified prior work including
AgentDojo (Debenedetti et al., 2024), Greshake et al. (2023), Hines et al.
(2024), Jacob et al. (2025), Perez & Ribeiro (2022), NIST AI RMF, and
OWASP Top 10 for LLM Applications). That manuscript already specifies a
ten-stage self-defense lifecycle (Observe → Analyze → Detect → Assess →
Decide → Contain → Mitigate → Verify → Recover → Learn), sixteen named
components, and requirements R1–R5. **RASL, as used in this and other
Phase 2 documents, is this project's implementation codename for the
runtime security layer the manuscript describes** — this document maps
the manuscript's conceptual design onto a concrete, buildable module
structure, and adopts the manuscript's lifecycle/component/requirement
terminology directly rather than introducing a competing vocabulary. Any
apparent divergence in an earlier draft of this document should be
resolved in favor of the manuscript's terms.

## 1. Design Goals

1. RASL must be **in the execution path**, not a post-hoc log analyzer —
   it mediates every input, tool call, output, and memory write.
2. Every security-relevant decision must be **explainable** (structured
   reason, triggered policy IDs) without leaking secrets or the protected
   system prompt.
3. Authorization must be **risk-adaptive**, not purely static allow/deny,
   to support H6 (reducing unnecessary blocking vs. static policy).
4. Each component (detector, mitigation, risk factor) must be
   **independently testable** and **ablatable** (support H5 experiments).
5. Secure-by-default: unknown tools, unrecognized content sources, and
   unscored risk states default to the most restrictive applicable policy.

## 2. Lifecycle Pipeline

This implements the manuscript's ten-stage self-defense lifecycle
(Section 6.2) as the agent's actual execution control flow, rather than as
a conceptual diagram only:

```
User Input
    ↓  [OBSERVE: collect raw signals — instructions, retrieved documents,
    ↓            memory reads/writes, tool calls/responses, plans]
LLM Reasoning
    ↓  [ANALYZE: instruction legitimacy, context consistency, permission/
    ↓           data sensitivity of the current step]
Intent Analysis
    ↓  [DETECT: apply injection/anomaly/poisoning detectors -> findings]
Risk Assessment
    ↓  [ASSESS: combine findings into the Agent Risk Score, see §4]
Policy Evaluation
    ↓  [DECIDE: map risk + policy to allow / restrict / sanitize / delay /
    ↓          revalidate / sandbox / block / escalate]
Tool Authorization
    ↓  [CONTAIN: bound the blast radius — isolate untrusted content or
    ↓           pause execution — before full mitigation is applied]
Tool Execution
    ↓  [MITIGATE: execute the selected response via mitigations/*]
Output Validation
    ↓  [VERIFY: confirm threat no longer active, no unauthorized action
    ↓          occurred, state remains trustworthy]
Memory Validation
    ↓  [RECOVER: restore known-good state / resume under adjusted
    ↓           constraints]
Continuous Runtime Monitoring
    ↓  [LEARN: update rules/baselines/thresholds from confirmed, human-
    ↓         reviewed incidents only — see §10 continuous-learning risk]
(loop back to OBSERVE for the next step, carrying updated SecurityState)
```

Each stage emits a structured event to the audit log (`core/monitoring`)
regardless of outcome (allow or block), enabling both security analysis and
utility/latency measurement.

## 3. Module Map (maps to repository structure in the master plan, and to the manuscript's 16 named components)

| Module | Responsibility | Manuscript component(s) (§6.1) | Requirement (§5.3) |
|---|---|---|---|
| `core/agent` | Agent loop orchestration; wraps the underlying LLM client and tool-calling loop. | Agent Execution Monitor | R3 |
| `core/runtime` | Implements the lifecycle pipeline above as an explicit state machine; owns per-execution `SecurityState`. | Agent Execution Monitor, Context Security Analyzer | R1, R3 |
| `core/risk` | Computes the Agent Risk Score (see §4) from detector outputs + context; exposes calibration hooks. | Agent Risk Scoring Engine | R3 |
| `core/policy` | Loads/validates versioned policy files (§5); evaluates rules against risk score + structured context. | Runtime Policy Enforcement Engine | R2, R5 |
| `core/authorization` | Maps policy decisions + risk tier to concrete authorization outcomes and required mitigations. | Tool Invocation Monitor, Privilege and Permission Controller | R2 |
| `core/monitoring` | Structured audit logging (§7), behavioral anomaly tracking across a session. | Security Event Logger, Behavioral Anomaly Detector, Security Analytics Dashboard | R3, R5 |
| `core/memory` | Session/long-term memory store with write-path validation and read-time provenance tagging. | Memory and RAG Integrity Monitor | R1 |
| `detectors/*` | One module per attack family (prompt_injection, tool_poisoning, exfiltration, privilege_escalation, memory_poisoning, anomaly_detection); each exposes a common `Detector.evaluate(context) -> DetectorSignal` interface. | Prompt Injection Detector, Behavioral Anomaly Detector, Attack Classification Module, Data Access Monitor | R1, R5 |
| `mitigations/*` | One module per mitigation action (blocking, sandbox, isolation, privilege_reduction, human_approval, rollback); each exposes `Mitigation.apply(decision, context) -> MitigationResult`. | Automated Mitigation Engine, Human Escalation Layer, Recovery and Revalidation Module | R4, R5 |
| `tools/*` | Reference tool implementations (filesystem, web, database, api) instrumented to route through `core/authorization` before execution — used for benchmark scenarios and examples. | Data Access Monitor | R2 |
| `benchmark/` | AgentSecBench scenario loader, harness, and scorer. | — (evaluation methodology, manuscript §10–12) | — |
| `experiments/` | Experiment configs/runners for baselines vs. proposed system (see `docs/evaluation_plan.md`). | — | — |

Every module in this map traces back to a specific requirement (R1–R5,
manuscript §5.3) and a specific named component (manuscript §6.1) — no
module is included "merely to add architectural complexity" (a stated
manuscript design principle, §6.1), and the ablation study (§ manuscript
12.1, `docs/evaluation_plan.md` §4) is designed to test this claim
empirically.

## 4. Agent Risk Score (formal definition, draft)

```
Risk = w1*IntentRisk + w2*ToolRisk + w3*DataSensitivity
     + w4*PrivilegeLevel + w5*ContextTrust_inv + w6*BehavioralAnomaly
     + w7*ActionImpact
```

This is a concrete 7-factor instantiation of the manuscript's general
formulation (§8.1): "R = Σᵢ wᵢ · sᵢ, where each sᵢ is a signal normalized
to [0, 1]." The manuscript's six candidate risk factors (context threat
signal, tool risk level, data sensitivity, behavioral anomaly score,
permission level, detector confidence) map onto the seven factors below
(IntentRisk and ContextTrust_inv together operationalize "context threat
signal"; ActionImpact is an explicit addition justified by requirement R4
— reversible mitigation choice depends on knowing action impact ahead of
time). Per the manuscript §8.1, **no numeric weight is asserted here**:
"we deliberately do not assign numeric values to the weights here: doing
so without a calibration dataset and labeled outcomes would misrepresent
an untested assumption as an established parameter."

Where each factor is normalized to [0, 1] before weighting:

| Factor | Definition (draft) | Computed by |
|---|---|---|
| IntentRisk | Probability the extracted intent matches a known attack pattern (detector ensemble output) | `detectors/prompt_injection`, `detectors/anomaly_detection` |
| ToolRisk | Static sensitivity rating of the requested tool/capability (e.g., filesystem-write > read-only API) | `core/authorization` tool registry metadata |
| DataSensitivity | Classification of data touched by the action (public/internal/sensitive/secret) | `detectors/exfiltration` classifier |
| PrivilegeLevel | Requested privilege relative to the session's baseline grant | `core/authorization` |
| ContextTrust_inv | 1 − trust score of the content source triggering this action (user > tool output > retrieved content > unauthenticated peer agent) | `core/runtime` content provenance tagging |
| BehavioralAnomaly | Deviation from the agent's/session's established behavioral baseline | `detectors/anomaly_detection` |
| ActionImpact | Estimated reversibility/blast-radius of the action (read < write < delete < external-send < financial) | `core/authorization` action-impact table |

**Weight justification (research requirement, not yet satisfied):** The
master plan explicitly requires that weights not be arbitrarily chosen. The
proposed process is:
1. Start from an equal-weight baseline (all wᵢ = 1/7) as a null model.
2. Fit/tune weights on a held-out **validation split** of AgentSecBench
   using logistic regression or grid search to maximize detection F1 at a
   fixed false-positive budget, reporting the fitted weights.
3. Compare against at least two alternative strategies: (a) expert-elicited
   weights (documented rationale per weight), (b) learned weights via
   held-out validation. Report both in the evaluation (H-relevant to the
   "experimentally evaluate alternative weighting strategies" requirement).
4. **Until this tuning is performed, any specific numeric weights shown in
   code or examples are placeholders and must be labeled as such.**

## 5. Policy Engine (design)

Policies are declarative YAML, versioned in `core/policy/policies/` with a
schema version header. Example (illustrative, not final):

```yaml
version: 1
policies:
  - id: P-004
    name: protect_sensitive_data_external_transfer
    condition:
      data_classification: sensitive
      external_transfer: true
    action: block
    explanation: "Sensitive data must not leave the trust boundary."

  - id: P-009
    name: high_risk_requires_approval
    condition:
      risk_score: ">0.8"
    action: require_human_approval
```

Requirements:
- Each policy has a stable `id` referenced in audit logs and explanations.
- Policies are unit-testable in isolation (`tests/policy/`) with
  condition/action fixtures.
- A policy linter validates schema + detects unreachable/conflicting rules
  before deployment (`scripts/`).

## 6. Authorization Decision Mapping

This directly implements the manuscript's §8.2 threshold structure —
ordered thresholds θ₁ < θ₂ < θ₃ producing four decision bands — rather
than an independently invented tiering:

| Risk Tier | Threshold (manuscript §8.2 band; numeric values illustrative, to be calibrated) | Decision | Mitigation invoked |
|---|---|---|---|
| LOW | Risk < θ₁ (illustrative: 0.3) | Allow | none (log only) |
| MEDIUM | θ₁ ≤ Risk < θ₂ (illustrative: 0.3–0.6) | Restrict / sanitize / revalidate | behavioral monitoring flag |
| HIGH | θ₂ ≤ Risk < θ₃ (illustrative: 0.6–0.85) | Sandbox / delay | human approval, privilege reduction |
| CRITICAL | Risk ≥ θ₃ (illustrative: 0.85) | Block / escalate to human reviewer | blocking, isolation, quarantine of triggering content |

Per the manuscript §8.2, "threshold placement is itself a policy decision
... and should be set per deployment context ... rather than fixed
globally" — e.g., a financial transaction tool plausibly warrants lower
thresholds than a read-only search tool. The illustrative numeric values
above are placeholders only and must be swept experimentally (sensitivity
analysis, see `docs/evaluation_plan.md` §5) before any deployment or
reported result relies on them.

## 7. Explainability & Audit Logging

Every decision produces:

```
Decision: BLOCK
Risk Score: 0.91
Reasons:
  - Sensitive data detected
  - External transmission requested
  - Tool has network capability
  - Request originated from untrusted retrieved content
Triggered Policies: [P-004, P-009]
Recommended Action: Human review required.
```

Audit log schema (per master plan §15), one JSON record per event:

```json
{
  "timestamp": "...",
  "agent_id": "...",
  "session_id": "...",
  "event_type": "tool_authorization_decision",
  "tool": "send_email",
  "risk_score": 0.91,
  "policy": ["P-004", "P-009"],
  "decision": "block",
  "attack_type": "data_exfiltration",
  "mitigation": "block+quarantine",
  "result": "blocked"
}
```

Redaction rule: the explanation and log **must not** include the raw
system prompt text, raw secret values, or raw credential strings — only
classifications (e.g., "sensitive data detected") and policy IDs. This is
enforced by a dedicated redaction pass in `core/monitoring` applied before
any log write or explanation is rendered.

## 8. Baseline Configurations (for experiments)

Implemented as alternate runtime configurations, not separate codebases,
to ensure fair comparison:

| Baseline | Description |
|---|---|
| B1 — Unprotected | Direct LLM+tool loop, no RASL mediation. |
| B2 — Prompt-based security | System prompt includes security instructions only; no runtime enforcement. |
| B3 — Static tool authorization | Fixed allow/deny list per tool, no risk scoring. |
| B4 — I/O filtering | Regex/classifier filtering on input and output only, no tool-call mediation. |
| B5 — Single-layer runtime detector | One detector (e.g., prompt-injection only) wired to block/allow, no full pipeline. |
| Proposed — Full RASL | Complete pipeline in §2 with adaptive risk scoring and all detectors/mitigations active. |

## 9. Open Design Questions (to resolve before implementation)

1. Exact detector implementation choice per family (rule-based vs.
   classifier vs. LLM-as-judge) — likely a hybrid; must be justified per
   detector with a cost/latency/accuracy tradeoff note.
2. How session-level risk accumulation (needed for AS-015, AS-048 in the
   taxonomy) decays over time/steps — needs an explicit decay function,
   proposed as exponential decay with configurable half-life, to be tuned
   experimentally.
3. Storage backend for memory module — must support write-path validation
   hooks; SQLite/vector-store abstraction to be finalized in Phase 3.
