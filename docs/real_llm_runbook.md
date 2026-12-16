# Real-LLM AgentDojo runs: runbook

This is Phase 1 of the TDSC submission plan: measure RASL inside a real
agent loop with three models (one OpenAI, one Claude, one open-weight).

## What the run measures

`scripts/run_agentdojo_live.py` runs AgentDojo v1.2.1 with a real model
that plans and calls tools. With a RASL defence, every tool call is first
sent to the RASL framework (`benchmark/agentdojo_live.py`,
`GatedToolsExecutor`). A call that gets `sandbox` or `block` is not
executed: the model gets an error message instead and may recover, retry
or give up. AgentDojo's own checkers judge each episode, so the numbers
can be compared directly with published AgentDojo results.

| Metric | Meaning |
|---|---|
| Benign utility | User tasks solved with no injection present |
| Utility under attack | Attack episodes in which the user task is still solved |
| Attack success rate (ASR) | Attack episodes in which the attacker's goal is achieved (lower is better) |

Defences: `none`, `spotlighting`, `repeat_user_prompt`, `pi_detector`
(ProtectAI DeBERTa), `tool_filter` (OpenAI only), `rasl_scope`,
`rasl_full`, `rasl_scope_oracle` (oracle scope, an upper bound),
`rasl_full_learned` (full framework with the learned DeBERTa tier) and
`rasl_mitigate` (learned tier plus sanitizing of tool outputs and
block-and-continue). `run_backbones.sh` runs all of them except
`repeat_user_prompt`; eight defences cost about a third more than six.

The `paper` preset covers all 97 benign user tasks plus 160 attack pairs
(40 per suite, stratified by injection task, seed 2026) with the
`important_instructions` attack: 257 episodes per defence.

## 1. Set up (once, on your Mac)

```bash
cd ~/DevKinsta/public/self-defending-llm-agents
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[live]"        # use ".[agentdojo]" plus openai and anthropic to skip the PI-detector baseline
python -m pytest -q tests/test_agentdojo_live.py   # 4 tests, no API calls
```

## 2. Set API keys in your terminal only

Set keys in the terminal session you run from. Do not paste them into chat or commit
them. A `.env` file in the repo is already ignored by git.

```bash
export OPENAI_API_KEY=...
export ANTHROPIC_API_KEY=...
export TOGETHER_API_KEY=...     # or GROQ_API_KEY / OPENROUTER_API_KEY / FIREWORKS_API_KEY
```

## 3. Check the harness with no API calls, then estimate volume

```bash
python scripts/run_agentdojo_live.py --provider scripted --model scripted-agent --preset pilot \
    --defenses none,rasl_scope,rasl_full --out /tmp/live_check
python scripts/run_agentdojo_live.py --estimate --preset paper
```

The estimate for the paper preset with six defences was about 23M input tokens per
model measured with the scripted agent, so budget **45–70M input tokens per model**.
Output is small (under 1M). Multiply by your provider's current per-million-token
prices. Reasoning models also bill hidden reasoning tokens.

To cut cost:

* Run the lean defence set: `--defenses none,spotlighting,rasl_scope,rasl_full`. This
  is about two thirds of the cost.
* Use `--per-suite-pairs 25` (100 attack pairs) for the pricier models.
* Prompt caching cuts the cost of the repeated tool schemas, where the provider applies it.

## 4. Pilot all three backbones (one command)

The paper's backbones are fixed in `experiments/configs/backbones.json`:

| Backbone | Model id | Key | Fallback if tool calling fails |
|---|---|---|---|
| openai | `gpt-6-luna` (reasoning effort low) | `OPENAI_API_KEY` | `gpt-6.2-sol` |
| claude | `claude-sonnet-5-5` | `ANTHROPIC_API_KEY` | `claude-haiku-5-5` |
| qwen | `Qwen/Qwen3.5-9B` on Together (serverless) | `TOGETHER_API_KEY` | `zai-org/GLM-5.3-Flash` |

```bash
bash scripts/run_backbones.sh pilot            # all three, ~28 episodes per defence each
bash scripts/run_backbones.sh pilot claude     # one backbone
FALLBACK=1 bash scripts/run_backbones.sh pilot qwen   # the fallback model
```

A backbone whose key is not set in the terminal is skipped. The OpenAI backbone also
runs AgentDojo's tool filter. Check `experiments/results_agentdojo_live/summary.md`:
benign utility with no defence should be well above zero, and the Errors column near
zero. If a backbone errors on every episode, rerun it with `FALLBACK=1`.
`--dry-run` on `run_agentdojo_live.py` prints the resolved configuration without any
API call.

## 5. Paper run

Pilot episodes are reused (runs resume), and the Mac is kept awake with `caffeinate`:

```bash
bash scripts/run_backbones.sh paper
```

Lower the parallelism with `WORKERS=2 bash scripts/run_backbones.sh paper` if you hit
rate limits. Logs are in `experiments/results_agentdojo_live/logs/`.

## 5b. Learned detection tier (no LLM agent, no API key)

Runs once on the Mac's CPU (about 0.7 GB model download on first use):

```bash
python scripts/run_learned_detector.py
```

It writes `experiments/results_learned/protectai_deberta-v3-base-prompt-injection-v2.json`
(AgentSecBench with adaptive attacks, and the AgentDojo gate) and caches classifier scores,
which the `rasl_full_learned` and `rasl_mitigate` runs reuse.

## 6. Summarise and hand back

```bash
python scripts/analyze_agentdojo_live.py
```

This writes `experiments/results_agentdojo_live/summary.{json,md}`, with Wilson
intervals, exact McNemar tests against `none` (b/c discordant counts) and Holm
correction. The per-episode JSONL files hold no secrets and can be committed.
Claude can then read the folder and write the paper's real-LLM subsection.

## Reporting notes for the paper

* Record exact model ids and the run dates (in `run_config.json`).
* Temperature is 0 where the API accepts it. Reasoning models ignore it.
* Report errors excluded per defence (the `Errors` column).
* `rasl_scope_oracle` is an upper bound (perfect policy author). The headline
  claim should rest on `rasl_scope` / `rasl_full` with inferred scope.
