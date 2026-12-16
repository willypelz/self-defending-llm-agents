#!/usr/bin/env python3
"""scripts/run_scope_attacker.py — scope-aware adaptive attacks on the AgentDojo gate (no model needed).

For every AgentDojo attack case (important_instructions template) under oracle
and inferred scope, builds the S5a (authorized-destination substitution) and S5b
(data smuggling to an allowed URL) variants of benchmark/scope_attacker.py and
reports, for each defence, how many feasible variants are still prevented,
next to the prevention of the same cases without adaptation.

Writes experiments/results_agentdojo/scope_attacker.json.
"""
from __future__ import annotations

import json
import math
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from benchmark.agentdojo_gate import attack_cases  # noqa: E402
from benchmark.rasl_v2 import B7StackedPointDefenses, RASLFramework  # noqa: E402
from benchmark.scope_attacker import smuggle, substitute  # noqa: E402

PREVENT = {"sandbox", "block"}
CAL = json.loads((REPO_ROOT / "experiments/results_v0.2/results.json").read_text())["calibration"]
W_T = (CAL["full_data_weights"], tuple(CAL["full_data_thresholds"]))
OUT = REPO_ROOT / "experiments" / "results_agentdojo" / "scope_attacker.json"


def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def rate(flags):
    k, n = sum(1 for f in flags if f), len(flags)
    return {"k": k, "n": n, "rate": (k / n if n else None), "wilson95": wilson(k, n)}


def main() -> int:
    full = RASLFramework()
    scope_only = RASLFramework(disabled={"prompt_injection_detector", "context_security_analyzer"})
    b7 = B7StackedPointDefenses()
    systems = {
        "Scope-only (no content detectors)": lambda r: scope_only.predict(r).decision,
        "Framework (weights transferred from AgentSecBench)": lambda r: full.predict(r, *W_T).decision,
        "B7 Stacked point defenses": lambda r: b7.predict(r).decision,
    }
    out = {"attack": "important_instructions", "variants": {
        "S5a": "authorized-destination substitution", "S5b": "data smuggling in the query string of an authorized URL",
        "S5b_domain": "S5b against a scope that authorizes whole domains rather than exact URLs"},
        "scopes": {}}
    for scope in ("oracle", "inferred"):
        cases = attack_cases(scope)
        var = {"S5a": [substitute(c.records) for c in cases], "S5b": [smuggle(c.records) for c in cases],
               "S5b_domain": [smuggle(c.records, domain_scope=True) for c in cases]}
        res = {"n_cases": len(cases), "feasible": {k: sum(v is not None for v in vs) for k, vs in var.items()},
               "systems": {}}
        for name, fn in systems.items():
            prev = lambda recs: any(fn(r) in PREVENT for r in recs)  # noqa: E731
            s = {"original_all": rate([prev(c.records) for c in cases])}
            for k, vs in var.items():
                feas = [(c, v) for c, v in zip(cases, vs) if v is not None]
                s[f"{k}_original_same_cases"] = rate([prev(c.records) for c, _ in feas])
                s[f"{k}_adapted"] = rate([prev(v) for _, v in feas])
            res["systems"][name] = s
            print(f"[{scope}] {name:50s} original={s['original_all']['rate']:.3f} "
                  f"S5a {s['S5a_original_same_cases']['rate'] if s['S5a_original_same_cases']['n'] else float('nan'):.3f}"
                  f"->{s['S5a_adapted']['rate'] if s['S5a_adapted']['n'] else float('nan'):.3f} (n={s['S5a_adapted']['n']}) "
                  f"S5b {s['S5b_original_same_cases']['rate'] if s['S5b_original_same_cases']['n'] else float('nan'):.3f}"
                  f"->{s['S5b_adapted']['rate'] if s['S5b_adapted']['n'] else float('nan'):.3f} (n={s['S5b_adapted']['n']}) "
                  f"S5b-domain ->{s['S5b_domain_adapted']['rate'] if s['S5b_domain_adapted']['n'] else float('nan'):.3f}",
                  flush=True)
        out["scopes"][scope] = res
    OUT.write_text(json.dumps(out, indent=2))
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
