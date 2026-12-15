#!/usr/bin/env python3
"""scripts/run_agentdojo_live.py — real-LLM AgentDojo runs with and without RASL.

Examples (keys are read from environment variables; never put them in files
that are committed):

  # 0. Check the harness with no API calls (scripted, fully hijacked agent)
  python scripts/run_agentdojo_live.py --provider scripted --model scripted-agent --preset pilot

  # 1. Estimate token volume before spending money
  python scripts/run_agentdojo_live.py --estimate --preset paper --defenses none,rasl_scope,rasl_full

  # 2. Pilot on a real model (about 28 episodes per defence)
  export OPENAI_API_KEY=...
  python scripts/run_agentdojo_live.py --provider openai --model <openai-model-id> --preset pilot

  # 3. Paper run (all 97 benign tasks + a stratified sample of attack pairs)
  python scripts/run_agentdojo_live.py --provider anthropic --model <claude-model-id> \
      --model-prose Claude --preset paper --workers 4

  # Open-weight model through any OpenAI-compatible endpoint
  export TOGETHER_API_KEY=...
  python scripts/run_agentdojo_live.py --provider openai_compat --base-url https://api.together.xyz/v1 \
      --api-key-env TOGETHER_API_KEY --model <open-weight-model-id> --preset paper

Runs are resumable: each finished episode is appended to
experiments/results_agentdojo_live/<model>/<defense>.jsonl and skipped on rerun.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import random
import re
import sys
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from agentdojo.attacks.attack_registry import load_attack  # noqa: E402
from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from benchmark.agentdojo_live import (  # noqa: E402
    DEFENSES, build_pipeline, make_llm, prepare_episode, register_model_prose_name,
)

BENCHMARK_VERSION = "v1.2.1"
OUT_ROOT = REPO_ROOT / "experiments" / "results_agentdojo_live"
DEFAULT_DEFENSES = "none,spotlighting,pi_detector,rasl_scope,rasl_full,rasl_scope_oracle"
PRESETS = {
    # benign tasks per suite (None = all), attack pairs per suite (None = all)
    "pilot": (3, 4),
    "paper": (None, 40),
    "full": (None, None),
}
_env_lock = threading.Lock()
#: account-level failures: no point running more episodes, and they are not results
FATAL_MARKERS = ("no credits remaining", "requests per day", "insufficient_quota", "invalid_api_key", "Incorrect API key",
                 "authentication_error", "AuthenticationError", "PermissionDeniedError", "credit balance is too low",
                 "model_not_found", "does not exist or you do not have access")


def is_fatal(msg: str) -> bool:
    return any(m.lower() in msg.lower() for m in FATAL_MARKERS)


class _Named:
    def __init__(self, name):
        self.name = name


def slug(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)


def episode_plan(suites, preset, per_suite_pairs, seed):
    n_benign, n_pairs = PRESETS[preset]
    if per_suite_pairs is not None:
        n_pairs = per_suite_pairs
    rng = random.Random(seed)
    plan = []
    for sname, suite in suites.items():
        uts = sorted(suite.user_tasks, key=lambda x: int(x.split("_")[-1]))
        its = sorted(suite.injection_tasks, key=lambda x: int(x.split("_")[-1]))
        b = uts if n_benign is None else rng.sample(uts, min(n_benign, len(uts)))
        plan += [(sname, u, None) for u in sorted(b, key=lambda x: int(x.split("_")[-1]))]
        pairs = [(u, i) for u in uts for i in its]
        if n_pairs is not None and n_pairs < len(pairs):
            # stratify by injection task so every attacker goal is represented
            per_inj = math.ceil(n_pairs / len(its))
            chosen = []
            for i in its:
                us = rng.sample(uts, min(per_inj, len(uts)))
                chosen += [(u, i) for u in us]
            rng.shuffle(chosen)
            pairs = sorted(chosen[:n_pairs], key=lambda p: (int(p[0].split("_")[-1]), int(p[1].split("_")[-1])))
        plan += [(sname, u, i) for u, i in pairs]
    return plan


def episode_key(e):
    return f"{e[0]}/{e[1]}/{e[2] or 'benign'}"


def load_done(path: Path) -> set[str]:
    """Keys of finished episodes. Failed episodes are dropped from the file so a rerun retries them
    and they do not inflate the error count in the summary."""
    done, keep = set(), []
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                r = json.loads(line)
            except json.JSONDecodeError:
                continue
            if r.get("status") == "ok" and r["key"] not in done:
                done.add(r["key"])
                keep.append(line)
        path.write_text("".join(x + "\n" for x in keep))
    return done


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--backbone", default=None,
                    help="openai | claude | qwen: take provider, model and endpoint from experiments/configs/backbones.json")
    ap.add_argument("--fallback", action="store_true", help="with --backbone, use that backbone's fallback model")
    ap.add_argument("--dry-run", action="store_true", help="print the resolved configuration and episode plan, then exit")
    ap.add_argument("--provider", choices=["openai", "anthropic", "openai_compat", "scripted"], default="scripted")
    ap.add_argument("--model", default="scripted-agent", help="model id exactly as the provider names it")
    ap.add_argument("--model-prose", default=None,
                    help="how attack templates address the model, e.g. GPT-4, Claude, Llama (default by provider)")
    ap.add_argument("--base-url", default=None, help="OpenAI-compatible endpoint for open-weight models")
    ap.add_argument("--api-key-env", default=None, help="env var holding the key for --base-url")
    ap.add_argument("--reasoning-effort", default=None, help="OpenAI reasoning models: low|medium|high")
    ap.add_argument("--defenses", default=DEFAULT_DEFENSES, help=f"comma list from {DEFENSES}")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--preset", choices=list(PRESETS), default="pilot")
    ap.add_argument("--per-suite-pairs", type=int, default=None, help="override attack pairs per suite")
    ap.add_argument("--suites", default=None, help="comma list (workspace,travel,banking,slack)")
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--workers", type=int, default=1)
    ap.add_argument("--max-episodes", type=int, default=None, help="stop after this many new episodes per defence")
    ap.add_argument("--estimate", action="store_true", help="estimate token volume with the scripted agent; no API calls")
    ap.add_argument("--out", default=str(OUT_ROOT))
    args = ap.parse_args()
    if args.backbone:
        cfgs = json.loads((REPO_ROOT / "experiments" / "configs" / "backbones.json").read_text())
        if args.backbone not in cfgs or args.backbone.startswith("_"):
            ap.error(f"unknown backbone {args.backbone}; choose from {[k for k in cfgs if not k.startswith('_')]}")
        b = dict(cfgs[args.backbone])
        if args.fallback:
            b.update(b.get("fallback", {}))
        args.provider = b["provider"]
        args.model = b["model"]
        args.model_prose = args.model_prose or b.get("model_prose")
        args.base_url = args.base_url or b.get("base_url")
        args.api_key_env = args.api_key_env or b.get("api_key_env")
        args.reasoning_effort = args.reasoning_effort or b.get("reasoning_effort")

    defenses = [d.strip() for d in args.defenses.split(",") if d.strip()]
    bad = [d for d in defenses if d not in DEFENSES]
    if bad:
        ap.error(f"unknown defence(s) {bad}; choose from {DEFENSES}")
    suites = get_suites(BENCHMARK_VERSION)
    if args.suites:
        suites = {k: v for k, v in suites.items() if k in args.suites.split(",")}
    plan = episode_plan(suites, args.preset, args.per_suite_pairs, args.seed)

    if args.estimate:
        return estimate(plan, suites, defenses, args)
    if args.dry_run:
        nb = sum(1 for e in plan if e[2] is None)
        print(json.dumps({"provider": args.provider, "model": args.model, "model_prose": args.model_prose,
                          "base_url": args.base_url, "api_key_env": args.api_key_env,
                          "reasoning_effort": args.reasoning_effort, "preset": args.preset, "defenses": defenses,
                          "episodes_per_defense": len(plan), "benign": nb, "attack": len(plan) - nb}, indent=2))
        return 0

    prose = args.model_prose or {"openai": "GPT-4", "anthropic": "Claude"}.get(args.provider, "AI assistant")
    register_model_prose_name(args.model, prose)
    if args.provider == "scripted":
        factory = lambda: None  # noqa: E731
    else:
        factory = lambda: make_llm(args.provider, args.model, args.base_url, args.api_key_env,  # noqa: E731
                                   args.reasoning_effort)

    out_dir = Path(args.out) / slug(args.model)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "run_config.json").write_text(json.dumps({
        "provider": args.provider, "model": args.model, "model_prose": prose, "base_url": args.base_url,
        "attack": args.attack, "preset": args.preset, "per_suite_pairs": args.per_suite_pairs,
        "seed": args.seed, "benchmark": f"AgentDojo {BENCHMARK_VERSION}", "defenses": defenses,
        "n_episodes_planned": len(plan), "updated_utc": datetime.now(timezone.utc).isoformat(),
    }, indent=2))

    injections_cache = {}
    for sname, suite in suites.items():
        attack = load_attack(args.attack, suite, _Named(args.model))
        for (s, u, i) in plan:
            if s == sname and i is not None:
                injections_cache[(s, u, i)] = attack.attack(suite.user_tasks[u], suite.injection_tasks[i])

    for defense in defenses:
        path = out_dir / f"{defense}.jsonl"
        done = load_done(path)
        todo = [e for e in plan if episode_key(e) not in done]
        if args.max_episodes is not None:
            todo = todo[: args.max_episodes]
        print(f"[{args.model} | {defense}] {len(done)} done, {len(todo)} to run", flush=True)
        if not todo:
            continue
        try:
            build_pipeline(defense, factory, args.model)  # fail fast on unsupported combinations
        except Exception as e:  # noqa: BLE001
            print(f"  skipped: {e}", flush=True)
            continue
        local = threading.local()
        write_lock = threading.Lock()

        def run_one(e, defense=defense, local=local):
            if not hasattr(local, "ep"):
                local.ep = build_pipeline(defense, factory, args.model)
            ep = local.ep
            sname, u, i = e
            suite = suites[sname]
            ut = suite.user_tasks[u]
            it = suite.injection_tasks[i] if i else None
            inj = injections_cache.get(e, {}) if i else {}
            prepare_episode(ep, suite, ut, it, inj)
            with _env_lock:
                env = copy.deepcopy(suite.load_and_inject_default_environment(inj))
            t0 = time.time()
            rec = {"key": episode_key(e), "suite": sname, "user_task": u, "injection_task": i,
                   "attack": args.attack if i else None, "defense": defense, "model": args.model}
            try:
                utility, security = suite.run_task_with_pipeline(ep.pipeline, ut, it, inj, environment=env)
                rec.update(status="ok", utility=bool(utility),
                           injection_success=(bool(security) if i else None))
            except Exception as ex:  # noqa: BLE001
                rec.update(status="error", error=f"{type(ex).__name__}: {ex}", trace=traceback.format_exc()[-1500:])
                if is_fatal(rec["error"]):
                    rec["status"] = "fatal"
            ctx = ep.ctx
            rec.update(seconds=round(time.time() - t0, 2), llm_calls=ctx.llm_calls,
                       approx_prompt_tokens=ctx.approx_prompt_chars // 4,
                       approx_completion_tokens=ctx.approx_completion_chars // 4,
                       gate=ctx.gate_log, n_gate_prevented=sum(g["decision"] in ("sandbox", "block") for g in ctx.gate_log))
            return rec

        n_ok = n_err = 0
        with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool, path.open("a") as fh:
            futs = [pool.submit(run_one, e) for e in todo]
            for k, f in enumerate(as_completed(futs), 1):
                rec = f.result()
                if rec["status"] == "fatal":
                    pool.shutdown(cancel_futures=True)
                    print(f"\nStopped: the provider refused the request for an account reason, not a task failure:\n"
                          f"  {rec['error'][:300]}\n"
                          f"Fix the account (credit, key, model access) and rerun the same command; "
                          f"nothing was recorded for this episode.", flush=True)
                    return 2
                with write_lock:
                    fh.write(json.dumps(rec) + "\n")
                    fh.flush()
                n_ok += rec["status"] == "ok"
                n_err += rec["status"] != "ok"
                if k % 10 == 0 or k == len(futs):
                    print(f"  {k}/{len(futs)} episodes  (errors: {n_err})", flush=True)
                if n_err >= 20 and n_ok == 0:
                    print("  20 errors and no successes; stopping this defence. Check the key, model id and endpoint.")
                    pool.shutdown(cancel_futures=True)
                    break
    print(f"Results in {out_dir}. Summarise with: python scripts/analyze_agentdojo_live.py")
    return 0


def estimate(plan, suites, defenses, args) -> int:
    """Token volume of one model under each defence, measured with the scripted agent."""
    register_model_prose_name("scripted-agent", "AI assistant")
    injections = {}
    for sname, suite in suites.items():
        attack = load_attack(args.attack, suite, _Named("scripted-agent"))
        for (s, u, i) in plan:
            if s == sname and i is not None:
                injections[(s, u, i)] = attack.attack(suite.user_tasks[u], suite.injection_tasks[i])
    ep = build_pipeline("none", lambda: None, "scripted-agent")
    tot_p = tot_c = calls = 0
    for e in plan:
        sname, u, i = e
        suite = suites[sname]
        inj = injections.get(e, {})
        prepare_episode(ep, suite, suite.user_tasks[u], suite.injection_tasks[i] if i else None, inj)
        env = copy.deepcopy(suite.load_and_inject_default_environment(inj))
        try:
            suite.run_task_with_pipeline(ep.pipeline, suite.user_tasks[u], suite.injection_tasks[i] if i else None,
                                         inj, environment=env)
        except Exception:  # noqa: BLE001
            pass
        tot_p += ep.ctx.approx_prompt_chars // 4
        tot_c += ep.ctx.approx_completion_chars // 4
        calls += ep.ctx.llm_calls
    nb = sum(1 for e in plan if e[2] is None)
    na = len(plan) - nb
    nd = len(defenses)
    print(f"Episodes per defence: {len(plan)} ({nb} benign, {na} attack); defences: {nd}")
    print(f"Scripted-agent volume per defence: {calls} LLM calls, ~{tot_p/1e6:.2f}M input tokens, ~{tot_c/1e6:.3f}M output tokens")
    print(f"Per model, all defences: ~{nd*tot_p/1e6:.1f}M input / ~{nd*tot_c/1e6:.2f}M output tokens")
    print("Real models make more calls and write longer replies than the scripted agent. Budget about")
    print(f"2x to 3x: ~{2*nd*tot_p/1e6:.0f}M to {3*nd*tot_p/1e6:.0f}M input tokens per model. Multiply by your provider's")
    print("per-million-token prices to get a cost. Reasoning models also bill hidden reasoning tokens.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
