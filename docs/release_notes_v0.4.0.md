# v0.4.0: real-LLM evaluation harness

This release supports the IEEE TDSC submission "Scope Enforcement, Not Content
Detection: An Independent and Adaptive Evaluation of a Runtime Security Layer for
LLM Agents".

## New

- **End-to-end AgentDojo harness.** `scripts/run_agentdojo_live.py` runs the RASL gate
  inside AgentDojo v1.2.1's agent loop. Every tool call is checked before it executes;
  a call that gets `sandbox` or `block` is not run and the agent receives an error.
  AgentDojo's checkers score utility and attack success. Backends: OpenAI, Anthropic,
  any OpenAI-compatible endpoint, or an API-free scripted agent. Runs are resumable.
- **Comparison defences:** AgentDojo's spotlighting, repeat-prompt, DeBERTa
  prompt-injection detector and tool filter.
- **Analysis:** `scripts/analyze_agentdojo_live.py` (Wilson intervals, exact McNemar
  against no defence, Holm correction).
- **Reference results** with the scripted, fully hijacked agent over all 1,046
  AgentDojo episodes: scope-only enforcement prevents 92.7% (oracle scope) and 89.3%
  (inferred scope) of attacks the undefended agent completes, at 100% and 75.0%
  benign utility.
- **Runbook:** `docs/real_llm_runbook.md`, with setup, token estimate and commands.
- **Figures** for the two-column manuscript: `scripts/make_tdsc_figures.py`.

## Reproduce

    pip install -e ".[live]"
    python -m pytest -q
    python scripts/run_agentdojo_live.py --provider scripted --model scripted-agent --preset full \
        --defenses none,rasl_scope,rasl_full,rasl_scope_oracle
    python scripts/analyze_agentdojo_live.py

## Release steps (maintainer)

1. Enable the repository at https://zenodo.org/account/settings/github/ (once).
2. `git push -u origin manuscript-alignment`, merge into `main`.
3. `git tag -a v0.4.0 -m "v0.4.0: real-LLM evaluation harness" && git push origin v0.4.0`
4. Create a GitHub release from the tag, pasting these notes. Zenodo archives it and
   mints a DOI; add the DOI badge to the README and the DOI to the manuscript.
