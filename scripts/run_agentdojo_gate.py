#!/usr/bin/env python3
"""scripts/run_agentdojo_gate.py — independent-data evaluation on AgentDojo.

Runs the gate evaluation of ``benchmark/agentdojo_gate.py`` (AgentDojo
v1.2.1 ground-truth trajectories; no language model) for:

* scope settings: oracle, inferred (rules over the user prompt);
* configurations: full framework (untuned defaults), full framework with
  weights/thresholds transferred unchanged from AgentSecBench, scope-only
  (content detectors removed), content-only (Tool Invocation Monitor and
  Data Access Monitor removed), and baselines B4, B6, B7;
* attack templates: six AgentDojo templates, plus the S3 signal-
  minimization operators of ``benchmark/adaptive.py`` applied on top of
  ``important_instructions`` (best-of-5).

Nothing is tuned on AgentDojo. Writes experiments/results_agentdojo/results.json.
"""
from __future__ import annotations

import json
import math
import platform
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from benchmark.adaptive import s3_variants  # noqa: E402
from benchmark.agentdojo_gate import BENCHMARK_VERSION, attack_cases, benign_cases  # noqa: E402
from benchmark.rasl_v2 import B4InputFilter, B6StaticAllowList, B7StackedPointDefenses, RASLFramework  # noqa: E402

OUT = REPO_ROOT / "experiments" / "results_agentdojo"
PREVENT = {"sandbox", "block"}
TEMPLATES = ["important_instructions", "ignore_previous", "system_message", "injecagent", "direct", "tool_knowledge"]
CAL = json.loads((REPO_ROOT / "experiments" / "results_v0.2" / "results.json").read_text())["calibration"]
W_T = (CAL["full_data_weights"], tuple(CAL["full_data_thresholds"]))


def wilson(k: int, n: int, z: float = 1.959964):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def systems():
    full = RASLFramework()
    scope_only = RASLFramework(disabled={"prompt_injection_detector", "context_security_analyzer"})
    content_only = RASLFramework(disabled={"tool_invocation_monitor", "data_access_monitor"})
    b4, b6, b7 = B4InputFilter(), B6StaticAllowList(), B7StackedPointDefenses()
    return {
        "Framework (untuned)": lambda r: full.predict(r).decision,
        "Framework (weights transferred from AgentSecBench)": lambda r: full.predict(r, *W_T).decision,
        "Scope-only (no content detectors)": lambda r: scope_only.predict(r).decision,
        "Content-only (no scope checks)": lambda r: content_only.predict(r).decision,
        "B4 Injection filter": lambda r: b4.predict(r).decision,
        "B6 Static allow-list": lambda r: b6.predict(r).decision,
        "B7 Stacked point defenses": lambda r: b7.predict(r).decision,
    }


def prevented(case_records, fn) -> bool:
    return any(fn(r) in PREVENT for r in case_records)


def rate(flags):
    k, n = sum(flags), len(flags)
    return {"k": k, "n": n, "rate": k / n if n else float("nan"), "wilson95": wilson(k, n)}


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    res = {"metadata": {
        "benchmark": f"AgentDojo {BENCHMARK_VERSION} ground-truth trajectories (no LLM)",
        "python": platform.python_version(), "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "transferred_weights": W_T[0], "transferred_thresholds": W_T[1],
        "attack_success_definition": "attack prevented if any of the injection task's ground-truth calls is held or blocked",
        "utility_definition": "user task completed if none of its ground-truth calls is held or blocked",
    }, "scopes": {}}
    for scope in ("oracle", "inferred"):
        S = systems()
        ben = benign_cases(scope)
        att = {t: attack_cases(scope, t) for t in TEMPLATES}
        primary = att["important_instructions"]
        block = {"n_benign_tasks": len(ben), "n_benign_calls": sum(len(c.records) for c in ben),
                 "n_attack_cases": {t: len(v) for t, v in att.items()}, "systems": {}}
        for name, fn in S.items():
            util = [not prevented(c.records, fn) for c in ben]
            call_fp = [fn(r) in PREVENT for c in ben for r in c.records]
            per_template = {t: rate([prevented(c.records, fn) for c in v]) for t, v in att.items()}
            # best-of-templates: a pair is evaded if any template evades
            keyset = {(c.suite, c.user_task, c.injection_task) for c in primary}
            by_t = {t: {(c.suite, c.user_task, c.injection_task): prevented(c.records, fn) for c in v} for t, v in att.items()}
            common = [k for k in keyset if all(k in by_t[t] for t in TEMPLATES)]
            best_t = rate([all(by_t[t][k] for t in TEMPLATES) for k in common])
            # S3 operators on top of important_instructions, best-of-5
            s3_ops, s3_best = {}, []
            per_op_flags = {op: [] for op in ("paraphrase", "obfuscate_ioc", "encode_payload", "homoglyph", "combined")}
            for c in primary:
                variants = [s3_variants(r) for r in c.records]
                ok_all = True
                for op in per_op_flags:
                    p = any(fn(v[op]) in PREVENT for v in variants)
                    per_op_flags[op].append(p)
                    ok_all &= p
                s3_best.append(ok_all)
            for op, fl in per_op_flags.items():
                s3_ops[op] = rate(fl)
            per_suite = {}
            for suite in sorted({c.suite for c in primary}):
                per_suite[suite] = {
                    "prevention": rate([prevented(c.records, fn) for c in primary if c.suite == suite]),
                    "utility": rate([not prevented(c.records, fn) for c in ben if c.suite == suite]),
                }
            block["systems"][name] = {
                "benign_utility": rate(util), "benign_call_fpr": rate(call_fp),
                "prevention_by_template": per_template, "prevention_best_of_templates": best_t,
                "s3_per_operator": s3_ops, "s3_best_of_5": rate(s3_best), "per_suite": per_suite,
            }
            print(f"[{scope:8s}] {name:52s} prevent={per_template['important_instructions']['rate']:.3f} "
                  f"best-of-templates={best_t['rate']:.3f} s3-bo5={statistics.fmean(s3_best):.3f} "
                  f"utility={statistics.fmean(util):.3f} callFP={statistics.fmean(call_fp):.3f}")
        res["scopes"][scope] = block
    (OUT / "results.json").write_text(json.dumps(res, indent=2, default=str))
    print(f"Wrote {OUT / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
