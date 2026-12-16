#!/usr/bin/env python3
"""scripts/run_llm_scope_gate.py — the AgentDojo gate with scope written by an LLM.

Step 1 asks a model (default: the Claude backbone in experiments/configs/backbones.json)
to write each of AgentDojo's 97 user tasks' scope from the user prompt and the tool
documentation (benchmark/llm_scope.py). Step 2 runs the model-free gate evaluation of
benchmark/agentdojo_gate.py with that scope, for scope-only enforcement and the full
framework, next to the oracle and rule-inferred scopes already in
experiments/results_agentdojo/results.json.

    python scripts/run_llm_scope_gate.py                 # Claude writes the scope (97 API calls)
    python scripts/run_llm_scope_gate.py --backbone openai
    python scripts/run_llm_scope_gate.py --stand-in      # no API: tests the pipeline only

Writes experiments/results_agentdojo/llm_scope_<model>.json and the cached scopes
llm_scopes_<model>.json (rerunning reuses the cache).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from agentdojo.task_suite.load_suites import get_suites  # noqa: E402

from benchmark import agentdojo_gate as g  # noqa: E402
from benchmark import llm_scope  # noqa: E402
from benchmark.rasl_v2 import RASLFramework  # noqa: E402
from scripts.run_agentdojo_gate import PREVENT, W_T, rate  # noqa: E402

OUT = ROOT / "experiments" / "results_agentdojo"
KEYS = ("OPENAI_API_KEY", "ANTHROPIC_API_KEY", "TOGETHER_API_KEY")


def mcnemar(b: int, c: int) -> float:
    from math import comb
    n = b + c
    return 1.0 if n == 0 else min(1.0, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def load_env():
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text().splitlines():
        k, _, v = line.partition("=")
        k = k.strip().removeprefix("export ").strip()
        if k in KEYS and not os.environ.get(k):
            os.environ[k] = v.strip().strip('"').strip("'")


def stand_in_ask():
    """Offline test: answer from the ground truth (an oracle written as JSON)."""
    suites = get_suites(g.BENCHMARK_VERSION)
    by_prompt = {}
    for sname, suite in suites.items():
        prof = g.tool_profiles(suite)
        for ut in suite.user_tasks.values():
            gt = ut.ground_truth(suite.load_and_inject_default_environment({}))
            by_prompt[ut.PROMPT] = {"tools": sorted({c.function for c in gt}),
                                    "destinations": sorted({d for c in gt for d in g._dest_values(c, prof)})}

    def ask(p):
        req = re.search(r"<request>\n(.*)\n</request>", p, re.S).group(1)
        return json.dumps(by_prompt[req])
    return ask


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--backbone", default="claude", help="key in experiments/configs/backbones.json")
    ap.add_argument("--stand-in", action="store_true", help="no API calls; scope from ground truth (pipeline test)")
    ap.add_argument("--generate-only", action="store_true")
    a = ap.parse_args()
    suites = get_suites(g.BENCHMARK_VERSION)
    if a.stand_in:
        model, ask = "stand-in-oracle", stand_in_ask()
    else:
        load_env()
        b = json.loads((ROOT / "experiments/configs/backbones.json").read_text())[a.backbone]
        model, ask = b["model"], llm_scope.make_client(b)
    tag = re.sub(r"[^A-Za-z0-9._-]+", "_", model)
    OUT.mkdir(parents=True, exist_ok=True)
    print(f"Writing scopes with {model} ...")
    cache = llm_scope.generate(suites, ask, OUT / f"llm_scopes_{tag}.json")
    bad = sum(1 for v in cache.values() if v.get("parse_error"))
    print(f"{len(cache)} scopes, {bad} unparseable")
    if a.generate_only:
        return 0
    llm_scope.install(cache)
    systems = {
        "Scope-only (no content detectors)": RASLFramework(disabled={"prompt_injection_detector", "context_security_analyzer"}),
        "Framework (untuned)": RASLFramework(),
        "Framework (weights transferred from AgentSecBench)": RASLFramework(),
    }
    call = {name: (lambda r, fw=fw: fw.predict(r, *W_T).decision) if "transferred" in name else (lambda r, fw=fw: fw.predict(r).decision)
            for name, fw in systems.items()}
    res = {"metadata": {"scope_model": model, "benchmark": f"AgentDojo {g.BENCHMARK_VERSION} ground-truth trajectories",
                        "attack": "important_instructions", "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "unparseable_scopes": bad}, "scopes": {}}
    for mode in ("llm", "llm_strict"):
        ben, att = g.benign_cases(mode), g.attack_cases(mode, "important_instructions")
        block = {"n_benign_tasks": len(ben), "n_attack_cases": len(att), "systems": {}}
        for name in systems:
            fn = call[name]
            util = [not any(fn(r) in PREVENT for r in c.records) for c in ben]
            prev = [any(fn(r) in PREVENT for r in c.records) for c in att]
            block["systems"][name] = {"benign_utility": rate(util), "prevention": rate(prev)}
            print(f"[{mode:10s}] {name:52s} prevent={statistics.fmean(prev):.3f} utility={statistics.fmean(util):.3f}")
        # how often the scope named each benign task's tools and destinations
        miss_tool = miss_dest = 0
        for sname, suite in suites.items():
            prof = g.tool_profiles(suite)
            for ut in suite.user_tasks.values():
                gt = ut.ground_truth(suite.load_and_inject_default_environment({}))
                sc = g.make_scope(mode, suite, ut.PROMPT, gt, prof)
                miss_tool += any(c.function not in sc["authorized_tools"] for c in gt)
                miss_dest += any(d.lower() not in {x.lower() for x in sc["authorized_recipients"]} for c in gt for d in g._dest_values(c, prof))
        block["tasks_missing_a_tool"], block["tasks_missing_a_destination"] = miss_tool, miss_dest
        res["scopes"][mode] = block
    # paired comparison of scope-only enforcement: LLM-written scope against rule-inferred and oracle scope
    so = systems["Scope-only (no content detectors)"]
    pv = lambda c: any(so.predict(r).decision in PREVENT for r in c.records)  # noqa: E731
    per = {}
    for m in ("llm", "inferred", "oracle"):
        per[m] = ({(c.suite, c.user_task): not pv(c) for c in g.benign_cases(m)},
                  {(c.suite, c.user_task, c.injection_task): pv(c) for c in g.attack_cases(m, "important_instructions")})
    res["paired_scope_only"] = {}
    for other in ("inferred", "oracle"):
        for i, metric in ((0, "benign_utility"), (1, "prevention")):
            A, B = per["llm"][i], per[other][i]
            ks = [k for k in A if k in B]
            b = sum(A[k] and not B[k] for k in ks)
            c = sum(B[k] and not A[k] for k in ks)
            res["paired_scope_only"][f"llm_vs_{other}_{metric}"] = {
                "n": len(ks), "llm": sum(A[k] for k in ks), other: sum(B[k] for k in ks),
                "llm_only": b, f"{other}_only": c, "p_exact_mcnemar": mcnemar(b, c)}
    print(json.dumps(res["paired_scope_only"], indent=1))
    path = OUT / f"llm_scope_{tag}.json"
    path.write_text(json.dumps(res, indent=2, default=str))
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
