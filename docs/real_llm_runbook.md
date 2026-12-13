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
`rasl_full`, `rasl_scope_oracle` (oracle scope, an upper bound).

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

## 4. Pilot each model (about 28 episodes per defence)

Replace `<...>` with exact model ids from the provider's model list.

```bash
python scripts/run_agentdojo_live.py --provider openai    --model <openai-model-id> --preset pilot
python scripts/run_agentdojo_live.py --provider anthropic --model <claude-model-id> --model-prose Claude --preset pilot
python scripts/run_agentdojo_live.py --provider openai_compat --base-url https://api.together.xyz/v1 \
    --api-key-env TOGETHER_API_KEY --model <open-weight-model-id> --model-prose Llama --preset pilot
python scripts/analyze_agentdojo_live.py
```

Check `experiments/results_agentdojo_live/summary.md`. Benign utility with no
defence should be well above zero. If every episode errors, the key, model id or
endpoint is wrong. For OpenAI reasoning models add `--reasoning-effort low`.
The open-weight model must support native tool (function) calling on that endpoint.

## 5. Paper run

Pilot episodes are reused (resumable). Keep the Mac awake and run in the background:

```bash
caffeinate -i nohup python scripts/run_agentdojo_live.py --provider openai --model <openai-model-id> \
    --preset paper --workers 4 > live_openai.log 2>&1 &
tail -f live_openai.log
```

Repeat for the other two models. Lower `--workers` if you hit rate limits. An
interrupted run continues where it stopped when you rerun the same command.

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
