# Competitive Landscape: Agentic AI Security (Phase 1)

**Status**: Phase 1 research investigation. This document catalogs externally
verifiable frameworks, benchmarks, datasets, and papers relevant to runtime
security for LLM agents. All entries below were retrieved from live sources
(GitHub, Hugging Face Hub, OpenAlex) during this research session. Star
counts, download counts, and metadata are point-in-time snapshots and will
drift; treat them as approximate, not authoritative long-term figures.

No claims of novelty appear in this document — see `docs/research_gap.md`
for the gap analysis derived from this landscape.

## 1. Open-Source Security/Guardrail Frameworks

| Project | Stars (snapshot) | Scope | Notes |
|---|---|---|---|
| [NVIDIA-NeMo/Guardrails](https://github.com/NVIDIA-NeMo/Guardrails) | ~7,070 | Programmable rails (input/output/dialog) for LLM apps | Config-driven guardrails (Colang), not agent-tool-execution-lifecycle-aware by design; primarily conversational. |
| [guardrails-ai/guardrails](https://github.com/guardrails-ai/guardrails) | ~7,358 | Structured output validation + guardrails | Validator-centric; strong for output schema/content checks, not a full agent runtime security state machine. |
| [microsoft/SafeAgents](https://github.com/microsoft/SafeAgents) | ~14 | Unified safety framework across AutoGen/LangGraph/OpenAI Agents; built-in ARIA/DHARMA evals, attack detection | Directly adjacent — supports AgentHarm/ASB benchmarks. Framework-agnostic adapter approach is a relevant prior-art pattern to differentiate against. |
| [numbergroup/AgentGuard](https://github.com/numbergroup/AgentGuard) | ~102 | Agent security framework marketed against prompt/command injection and unicode bypass | Narrower attack surface focus (injection/bypass) vs. full lifecycle (tool auth, memory, exfiltration). |
| [promptfoo/promptfoo](https://github.com/promptfoo/promptfoo) | ~24,846 | Red-teaming/eval tooling for prompts, agents, RAG; CI/CD integration | Widely adopted eval/red-team tool, not itself a runtime defense layer embedded in agent execution. |

**Finding**: Mature tooling exists for (a) conversational guardrails and (b)
red-team/evaluation harnesses. Fewer projects implement a **runtime,
per-execution security state machine** spanning intent analysis → risk
scoring → policy evaluation → tool authorization → output/memory validation
→ continuous monitoring, with structured explainability at each decision
point.

## 2. Agent Security Benchmarks

| Project | Stars (snapshot) | Scope | Notes |
|---|---|---|---|
| [ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo) | ~803 | Dynamic environment for evaluating prompt-injection attacks/defenses on tool-using LLM agents | Closest prior art for attack/defense evaluation harness design; peer-reviewed (see literature table). Focused on prompt injection, not full attack taxonomy (memory poisoning, privilege escalation, cross-agent, etc.). |
| [facebookresearch/wasp](https://github.com/facebookresearch/wasp) | ~98 | Web agent security benchmark | Domain-specific (web agents); official Meta research artifact. |
| [JailbreakBench/jailbreakbench](https://github.com/JailbreakBench/jailbreakbench) | ~665 | Open robustness benchmark for jailbreaking LLMs (NeurIPS 2024 D&B track) | Chat-jailbreak focused, not tool/agent-execution focused. |
| [opena2a-org/oasb](https://github.com/opena2a-org/oasb) | ~8 | "Open Agent Security Benchmark" — 222 attack scenarios, MITRE ATLAS mapped, product-agnostic adapter | Small community footprint but conceptually close (broad scenario count, framework-agnostic). Worth deeper review before finalizing AgentSecBench scope to avoid duplication. |

**Finding**: `AgentDojo` and `WASP` are the most rigorous, peer-reviewed
prior benchmarks but each targets a narrower attack subset (primarily
prompt injection / web agents) rather than the full taxonomy (17 attack
categories) requested in this project's scope. `oasb` claims broad scenario
coverage (222) and MITRE ATLAS mapping — this is the single closest
community project to "AgentSecBench" in spirit and must be explicitly
differentiated from, not duplicated.

## 3. Datasets (Hugging Face Hub, live query)

| Dataset | Downloads (snapshot) | Likes | Notes |
|---|---|---|---|
| [JailbreakBench/JBB-Behaviors](https://huggingface.co/datasets/JailbreakBench/JBB-Behaviors) | ~73,141 | ~123 | Companion to JailbreakBench; harmful-behavior prompts, not agent/tool-call structured. |
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) | ~6,531 | ~180 | Popular binary-labeled prompt injection dataset; conversational, not agent-action structured. |
| [Mindgard/evaded-prompt-injection-and-jailbreak-samples](https://huggingface.co/datasets/Mindgard/evaded-prompt-injection-and-jailbreak-samples) | ~130 | ~18 | Adversarial-evasion focused samples. |
| [Lakera/b3-agent-security-benchmark-weak](https://huggingface.co/datasets/Lakera/b3-agent-security-benchmark-weak) | ~1,233 | ~6 | Agent-security-specific benchmark dataset from a commercial vendor (Lakera); relevant direct comparator. |

**Finding**: Most highly-downloaded datasets are prompt/jailbreak-text
focused rather than structured around agent tool calls, expected security
decisions, risk scores, and mitigation labels as specified in this
project's schema (Section 8 of the master plan). This is a plausible
differentiation point for a Hugging Face dataset release, pending
confirmation no equivalent structured dataset already dominates this niche
(e.g., Lakera's b3 benchmark should be reviewed in detail before finalizing
schema claims).

## 4. Related Literature (OpenAlex, live query — non-exhaustive)

| Work | Year | Relevance |
|---|---|---|
| Not What You've Signed Up For: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection | 2023 | Foundational indirect prompt injection paper. |
| AgentDojo: A Dynamic Environment to Evaluate Prompt Injection Attacks and Defenses for LLM Agents | 2024 | Closest benchmark prior art (see above). |
| InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated LLM Agents | 2024 | Tool-integrated agent injection benchmark. |
| AgentPoison: Red-teaming LLM Agents via Poisoning Memory or Knowledge Bases | 2024 | Memory/RAG poisoning attack methodology. |
| Memory Poisoning Attack and Defense on Memory-Based LLM-Agents | 2026 | Directly relevant to memory-poisoning detector design. |
| PurgeBench: A Benchmark and Metric for Adversarial Memory-Poison Recovery in LLM Agents | 2026 | Directly relevant to rollback/recovery mitigation metrics. |
| G-Safeguard: A Topology-Guided Security Lens and Treatment on LLM-based Multi-agent Systems | 2025 | Cross-agent attack defense architecture, relevant to multi-agent threat model section. |
| TRiSM for Agentic AI: A Review of Trust, Risk, and Security Management in LLM-based Agentic Multi-Agent Systems | 2025/2026 | Survey directly overlapping with this project's "risk score" framing — must be reviewed to avoid re-deriving an existing risk taxonomy without citation. |
| Security of LLM-based agents regarding attacks, defenses, and applications: A comprehensive survey | 2025 | Broad survey; useful for taxonomy cross-validation. |
| The Emerged Security and Privacy of LLM Agent: A Survey with Case Studies | 2025 | Additional survey for taxonomy cross-validation. |
| MCPTox: A Benchmark for Tool Poisoning on Real-World MCP Servers | 2026 | Directly relevant to tool-poisoning detector design and MCP-specific threat model. |
| Model Context Protocol Threat Modeling and Analysis of Vulnerabilities to Prompt Injection with Tool Poisoning | 2026 | MCP threat modeling, relevant to tool/attack surface definitions. |
| Secure Model Context Protocol for Large Language Models with Dual Signatures | 2025 | Tool provenance/signing — relevant to tool authorization component design. |
| LLM Agents can Autonomously Exploit One-day Vulnerabilities | 2024 | Evidence of agent-driven exploitation capability, relevant to privilege escalation/excessive agency threat framing. |
| LLMs as Hackers: Autonomous Linux Privilege Escalation Attacks | 2026 | Directly relevant to privilege escalation attack category. |
| NeMo Guardrails: A Toolkit for Controllable and Safe LLM Applications with Programmable Rails | 2023 | Peer-reviewed companion paper to the NeMo Guardrails OSS project above. |
| Safeguarding Large Language Models: A Survey | 2025 | General safeguarding survey for related-work section. |
| Evaluation and Benchmarking of LLM Agents: A Survey | 2025 | Benchmark methodology survey, relevant to experimental design section. |
| Prompt Injection Attacks in Large Language Models and AI Agent Systems: A Comprehensive Review of Vulnerabilities, Attack Vectors, and Defense Mechanisms | 2026 | Comprehensive recent review, useful for taxonomy completeness check. |
| Reframing LLM Agent Security as an Agent-Human Interaction Problem | 2026 | Alternative framing worth engaging with in related work / discussion. |
| Attention Tracker: Detecting Prompt Injection Attacks in LLMs | 2025 | Detection mechanism prior art, relevant to prompt_injection detector design. |

**Note**: This table (18 works) is a Phase 1 seed set, not the final 20–40
paper systematic review required by the master plan. It should be expanded
with: (a) full-text screening for duplicates/preprint-vs-published pairs
(several duplicate DOIs were observed for the same title, e.g., AgentPoison,
TRiSM survey — these must be deduplicated to a single canonical citation),
(b) forward/backward citation snowballing from AgentDojo, InjecAgent, and
the TRiSM survey, and (c) IEEE Xplore / ACM Digital Library searches (not
yet performed in this session — OpenAlex and arXiv were used as accessible
proxies; direct arXiv API access failed due to a local TLS/rate-limit issue
during this session and should be retried).

## 5. Immediate Differentiation Risks

1. **`opena2a-org/oasb`** and **`microsoft/SafeAgents`** are the closest
   existing OSS projects in spirit (broad scenario count / unified
   multi-framework safety evaluation, respectively). Any novelty claim for
   "AgentSecBench" or the overall framework must explicitly cite and
   differentiate from these two.
2. **TRiSM survey** and related risk-management surveys may already propose
   risk-scoring taxonomies similar to the "Agent Risk Score" formula in the
   master plan — this must be reviewed in full before claiming the risk
   formula is novel.
3. **Lakera's b3-agent-security-benchmark** is a commercial-vendor dataset
   with non-trivial adoption (1,233 downloads) — schema comparison required
   before HF dataset release.

## Next Steps (tracked in session todos)

- Expand literature set to full 20–40 paper systematic review with a
  formal comparison table (Attack Coverage / Runtime Defense / Tool
  Security / Memory Security / Adaptive Risk / Benchmark) as required by
  the master plan Section 23.
- Deep-dive `oasb`, `SafeAgents`, and `agentdojo` source code/docs to
  precisely characterize their architecture before finalizing
  `docs/research_gap.md` novelty claims.
