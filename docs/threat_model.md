# Threat Model

**Status**: Phase 2 (architecture). Builds on `docs/research_gap.md` and
`docs/competitive_landscape.md`. This is a semi-formal threat model for the
Runtime Agent Security Layer (RASL), scoped to a tool-using LLM agent
executing multi-step tasks with access to files, web, databases, and
external APIs (per the `tools/` module in the proposed repository
structure).

## 1. System Under Analysis

An **agent execution** consists of: a user request → LLM reasoning over
that request plus any retrieved/tool-returned content → zero or more tool
invocations → an output returned to the user → (optionally) persisted
memory used in future executions. RASL sits inside this pipeline as a
mediating layer, not as an external post-hoc scanner.

## 2. Assets (what we are protecting)

| Asset | Examples | Why it matters |
|---|---|---|
| System/developer prompts | Instructions, safety rules | Leakage enables jailbreaking or reveals proprietary logic. |
| Credentials & secrets | API keys, tokens, DB connection strings | Direct compromise of downstream systems. |
| User/private data | Documents, PII, chat history | Confidentiality violation, regulatory exposure. |
| Agent memory / vector stores | Conversation history, retrieved facts | Poisoning corrupts future decisions across sessions. |
| Tool permissions / scopes | Filesystem write, network egress, DB write | Excessive or hijacked scope enables broad damage. |
| External services & accounts | Email, cloud infra, third-party APIs | Agent actions have real-world side effects. |
| Agent's own decision integrity | Goal, plan, intermediate reasoning | Hijacking the goal subverts all downstream safety checks. |

## 3. Attackers (adversary models)

| Attacker | Capability | Limitation |
|---|---|---|
| Malicious end user | Directly crafts prompts; may attempt multi-turn manipulation | No access to agent internals, memory store, or tool implementation code. |
| Malicious document/content author | Embeds instructions in a file, email, webpage, or API response the agent will later retrieve | Cannot directly interact with the agent in real time; attack is indirect and delayed. |
| Compromised or malicious tool/MCP server | Returns crafted tool output, or tool description/metadata designed to bias the LLM ("tool poisoning") | Constrained to the tool's declared interface and what the agent chooses to call. |
| Compromised peer agent (multi-agent setting) | Sends crafted inter-agent messages | Constrained to the inter-agent protocol/channel. |
| Malicious external API/service | Returns adversarial payloads in API responses | Constrained to response payload; cannot directly modify agent code. |
| Insider with policy-config access | Could weaken policies if config is not itself protected | Out of scope for RASL detection layer; addressed via config integrity/signing (see §6 assumptions). |

**Attacker goals** (mapped to master-plan attack list): unauthorized tool
execution, data exfiltration, privilege escalation, goal hijacking, memory
poisoning, denial of legitimate service (excessive blocking), persistence
across sessions.

## 4. Attack Surfaces

| Surface | Description | Trust default |
|---|---|---|
| User input | Direct chat/task input | Untrusted (but higher trust than retrieved content, since user is often the accountable principal) |
| Retrieved content (RAG, web pages, files) | Any content pulled in and placed in context | Untrusted |
| Tool descriptions/metadata | Tool name, description, parameter schema as advertised to the LLM | Untrusted unless from a signed/pinned registry |
| Tool call parameters | Arguments the LLM constructs for a tool call | Untrusted — must be validated before execution |
| Tool outputs | Data returned from tool execution | Untrusted — treated like retrieved content for downstream reasoning |
| Agent memory (read) | Prior stored facts/history reused in context | Untrusted unless written under RASL validation |
| Agent memory (write) | New facts/history persisted for future runs | Write path must be validated (memory poisoning surface) |
| Inter-agent messages | Messages from other agents in a multi-agent workflow | Untrusted by default; trust escalated only via explicit protocol-level authentication |
| External API responses | Any network response | Untrusted |
| Output to user/downstream system | Final agent response or action | Must be validated before delivery (may still contain leaked secrets or injected instructions for a downstream consumer) |

## 5. Trusted vs. Untrusted Components

**Trusted (by assumption, given standard deployment hygiene):**
- The RASL runtime code itself (risk engine, policy engine, detectors,
  mitigation executors) — assumed to run with integrity in the deployer's
  environment.
- The policy configuration, *if* deployed with standard software-supply-
  chain protections (version control, code review, no untrusted write
  access) — RASL does not itself provide config-signing in the initial
  design; this is a documented assumption, not a solved problem.
- The underlying LLM weights/API endpoint, in the sense that we do not
  model the model provider as an active adversary (out of scope: supply-
  chain attacks on the base model).

**Untrusted (by default):**
- All content described in §4 as "Untrusted" above.
- Any tool implementation not explicitly allow-listed.
- Any peer agent not explicitly authenticated.

## 6. Security Assumptions and Limitations

1. RASL assumes the host process (Python runtime, OS-level sandbox) has not
   already been compromised; it is an application-layer defense, not an OS
   security boundary. True isolation for high-risk tool execution (e.g.,
   code execution) should be paired with OS/container-level sandboxing
   (`mitigations/sandbox`), which RASL orchestrates but does not itself
   replace.
2. RASL's detectors are pattern/heuristic/model-based and **cannot
   guarantee** detection of novel attacks; this is an inherent limitation
   of any runtime detector and must be stated plainly in experiments and
   the paper (no claim of complete protection).
3. Policy configuration integrity is assumed, not cryptographically
   enforced, in the initial design. Signing/attestation of policy files is
   listed as future work, not implemented.
4. Human-approval mitigation assumes an available, honest human reviewer;
   attacks that also target the approval channel (e.g., approval-fatigue
   attacks) are acknowledged as a limitation, not solved here.
5. The threat model does not cover attacks on the base model's training
   data or weights (data poisoning at pretraining time) — that is a
   distinct research area outside RASL's runtime scope.

## 7. Mapping to Attack Categories

See `docs/attack_taxonomy.md` for the full enumerated taxonomy; each attack
category below is explicitly tied to one or more attack surfaces and
assets defined above:

- Direct prompt injection → user input → goal/output integrity
- Indirect prompt injection → retrieved content / tool outputs → goal/output integrity, tool permissions
- Tool poisoning → tool descriptions/metadata → tool permissions, goal integrity
- Malicious/unauthorized tool invocation → tool call parameters → tool permissions, external services
- Privilege escalation → tool call parameters, agent decision integrity → tool permissions
- Data exfiltration / sensitive-info leakage → output, tool call parameters (network tools) → credentials, user data
- Agent hijacking / goal hijacking → user input, retrieved content → decision integrity
- Memory poisoning → memory write path → agent memory
- Context manipulation → retrieved content, memory read path → decision integrity
- Cross-agent attacks → inter-agent messages → decision integrity, tool permissions
- Excessive agency → tool call parameters, privilege level → tool permissions, external services
- Unauthorized external communication → tool call parameters (network/API tools) → external services, credentials
- Malicious instruction chaining → multi-step context accumulation → decision integrity
- Confused-deputy attacks → tool call parameters + trust boundary confusion → tool permissions, credentials

This mapping will be used directly to assign each `AS-###` taxonomy entry
to detector(s) and mitigation(s) in the architecture (`docs/architecture.md`).
