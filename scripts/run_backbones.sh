#!/usr/bin/env bash
# scripts/run_backbones.sh — real-LLM AgentDojo runs for the three paper backbones.
#
#   bash scripts/run_backbones.sh pilot          # ~28 episodes per defence per model
#   bash scripts/run_backbones.sh paper          # 257 episodes per defence per model
#   bash scripts/run_backbones.sh pilot claude   # one backbone only
#   FALLBACK=1 bash scripts/run_backbones.sh pilot qwen   # use the backbone's fallback model
#
# Models come from experiments/configs/backbones.json:
#   openai -> gpt-6.2-sol (OPENAI_API_KEY), claude -> claude-sonnet-5-5 (ANTHROPIC_API_KEY),
#   qwen   -> Qwen/Qwen3.7-Plus on Together (TOGETHER_API_KEY).
# Set the keys in this terminal first (export ...). They are never printed or written.
# Runs are resumable: rerun the same command after an interruption.
set -u
cd "$(dirname "$0")/.."

PRESET="${1:-pilot}"
shift || true
BACKBONES=("$@")
[ ${#BACKBONES[@]} -eq 0 ] && BACKBONES=(openai claude qwen)
WORKERS="${WORKERS:-$([ "$PRESET" = "paper" ] && echo 4 || echo 2)}"
FB=""; [ "${FALLBACK:-0}" = "1" ] && FB="--fallback"
BASE="none,spotlighting,pi_detector,rasl_scope,rasl_full,rasl_scope_oracle,rasl_full_learned,rasl_mitigate"

python3 -c "import transformers, torch" 2>/dev/null || {
  echo "Note: transformers/torch not installed, so pi_detector and rasl_full_learned are skipped"
  echo "      and rasl_mitigate falls back to rule-based sanitizing."
  echo "      Install with: pip install -e '.[live]'"; }

KEEP_AWAKE=""; command -v caffeinate >/dev/null && KEEP_AWAKE="caffeinate -i"
mkdir -p experiments/results_agentdojo_live/logs

for b in "${BACKBONES[@]}"; do
  case "$b" in
    openai) KEY=OPENAI_API_KEY;   DEF="$BASE,tool_filter" ;;
    claude) KEY=ANTHROPIC_API_KEY; DEF="$BASE" ;;
    qwen)   KEY=TOGETHER_API_KEY;  DEF="$BASE" ;;
    *) echo "Unknown backbone $b (use openai, claude or qwen)"; continue ;;
  esac
  if [ -z "${!KEY:-}" ]; then
    echo "[$b] skipped: $KEY is not set in this terminal."
    continue
  fi
  LOG="experiments/results_agentdojo_live/logs/${b}_${PRESET}$([ -n "$FB" ] && echo _fallback).log"
  echo "[$b] running preset '$PRESET' with $WORKERS workers; log: $LOG"
  $KEEP_AWAKE python3 scripts/run_agentdojo_live.py --backbone "$b" $FB --preset "$PRESET" \
      --defenses "$DEF" --workers "$WORKERS" 2>&1 | tee "$LOG" | grep -E "^\[|episodes|skipped|stopping|Results in"
done

echo
python3 scripts/analyze_agentdojo_live.py >/dev/null && \
  echo "Summary: experiments/results_agentdojo_live/summary.md" && \
  sed -n '1,200p' experiments/results_agentdojo_live/summary.md
