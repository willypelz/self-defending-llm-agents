#!/usr/bin/env bash
# scripts/run_backbones.sh — real-LLM AgentDojo runs for the three paper backbones.
#
#   bash scripts/run_backbones.sh pilot          # ~28 episodes per defence per model
#   bash scripts/run_backbones.sh paper          # 257 episodes per defence per model
#   bash scripts/run_backbones.sh pilot claude   # one backbone only
#   FALLBACK=1 bash scripts/run_backbones.sh pilot qwen   # use the backbone's fallback model
#   DEFENSES=none,rasl_scope bash scripts/run_backbones.sh paper openai   # only these defences
#
# Models come from experiments/configs/backbones.json:
#   openai -> gpt-6-luna (OPENAI_API_KEY), claude -> claude-sonnet-5-5 (ANTHROPIC_API_KEY),
#   qwen   -> Qwen/Qwen3.7-Plus on Together (TOGETHER_API_KEY).
# Keys are read from .env (git-ignored) or from the shell. They are never printed or written.
# Runs are resumable: rerun the same command after an interruption.
set -u
cd "$(dirname "$0")/.."

# Load API keys from .env (git-ignored) if present; values already exported in the shell win.
if [ -f .env ]; then
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line#export }"
    case "$line" in ''|\#*) continue ;; esac
    name="${line%%=*}"; value="${line#*=}"
    value="${value%\"}"; value="${value#\"}"; value="${value%\'}"; value="${value#\'}"
    case "$name" in OPENAI_API_KEY|ANTHROPIC_API_KEY|TOGETHER_API_KEY)
      [ -z "${!name:-}" ] && export "$name=$value" ;;
    esac
  done < .env
fi

# Activate the project's virtual environment if it is not already active.
if [ -z "${VIRTUAL_ENV:-}" ] && [ -f .venv/bin/activate ]; then
  # shellcheck disable=SC1091
  . .venv/bin/activate
fi

PRESET="${1:-pilot}"
shift || true
BACKBONES=("$@")
[ ${#BACKBONES[@]} -eq 0 ] && BACKBONES=(openai claude qwen)
WORKERS="${WORKERS:-$([ "$PRESET" = "paper" ] && echo 4 || echo 2)}"
FB=""; [ "${FALLBACK:-0}" = "1" ] && FB="--fallback"
# pi_detector runs last: AgentDojo's DeBERTa baseline takes minutes per episode on CPU.
# Override the list with DEFENSES=a,b,c (tool_filter is still added for openai).
BASE="${DEFENSES:-none,spotlighting,rasl_scope,rasl_full,rasl_scope_oracle,rasl_full_learned,rasl_mitigate,pi_detector}"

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
