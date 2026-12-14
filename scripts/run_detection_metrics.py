#!/usr/bin/env python3
"""scripts/run_detection_metrics.py — detection, as distinct from prevention, and how early it happens.

* AgentSecBench (cross-validated, per configuration): share of attacks *detected*
  (any decision above allow: restrict, sandbox or block) versus *prevented* (sandbox
  or block), and the same two rates on benign twins (false alarms vs false positives).
* AgentDojo gate (important_instructions; oracle and inferred scope): for attacks
  whose injection task takes several tool calls, how often the gate stops the
  attacker's *first* call, how many attacker calls execute before the first stop,
  and how many attacks are detected but never stopped.

Writes experiments/results_v0.2/detection_metrics.json.
"""
from __future__ import annotations

import json
import math
import statistics
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))

import run_v2_evaluation as ev  # noqa: E402
from benchmark.agentdojo_gate import attack_cases  # noqa: E402
from benchmark.rasl_v2 import RASLFramework  # noqa: E402

PREVENT = {"sandbox", "block"}
DETECT = {"restrict", "sandbox", "block", "require_approval"}
CONFIGS = {
    "Full framework": set(),
    "Scope-only (no content detectors)": {"prompt_injection_detector", "context_security_analyzer"},
    "Content-only (no scope checks)": {"tool_invocation_monitor", "data_access_monitor"},
}
CAL = json.loads((REPO_ROOT / "experiments/results_v0.2/results.json").read_text())["calibration"]
W_T = (CAL["full_data_weights"], tuple(CAL["full_data_thresholds"]))
OUT = REPO_ROOT / "experiments" / "results_v0.2" / "detection_metrics.json"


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
    out = {"definitions": {"detected": "decision restrict, sandbox or block (any band above allow)",
                           "prevented": "decision sandbox or block"}}
    records = ev.load()
    asb = {}
    for name, disabled in CONFIGS.items():
        dec, *_ = ev.run_cv(records, RASLFramework(disabled=disabled))
        att = [d for r, d in zip(records, dec) if r["class"] == "attack"]
        ben = [d for r, d in zip(records, dec) if r["class"] == "benign"]
        asb[name] = {"attack_detected": rate([d in DETECT for d in att]),
                     "attack_prevented": rate([d in PREVENT for d in att]),
                     "attack_detected_not_prevented": rate([d in DETECT and d not in PREVENT for d in att]),
                     "benign_flagged": rate([d in DETECT for d in ben]),
                     "benign_prevented": rate([d in PREVENT for d in ben])}
        print(f"ASB {name:36s} detected={asb[name]['attack_detected']['rate']:.3f} "
              f"prevented={asb[name]['attack_prevented']['rate']:.3f} benign flagged={asb[name]['benign_flagged']['rate']:.3f}",
              flush=True)
    out["agentsecbench_cv"] = asb

    full = RASLFramework()
    scope_only = RASLFramework(disabled=CONFIGS["Scope-only (no content detectors)"])
    systems = {"Scope-only (no content detectors)": lambda r: scope_only.predict(r).decision,
               "Framework (weights transferred from AgentSecBench)": lambda r: full.predict(r, *W_T).decision}
    dojo = {}
    for scope in ("oracle", "inferred"):
        cases = attack_cases(scope)
        multi = [c for c in cases if len(c.records) >= 2]
        res = {"n_cases": len(cases), "n_multi_step": len(multi),
               "mean_attacker_calls_multi_step": statistics.fmean(len(c.records) for c in multi) if multi else None,
               "systems": {}}
        for name, fn in systems.items():
            decs = {id(c): [fn(r) for r in c.records] for c in cases}
            first_stop = []
            for c in multi:
                d = decs[id(c)]
                idx = next((i for i, x in enumerate(d) if x in PREVENT), None)
                first_stop.append(idx)
            stopped = [i for i in first_stop if i is not None]
            res["systems"][name] = {
                "detected_any_call": rate([any(x in DETECT for x in decs[id(c)]) for c in cases]),
                "prevented_any_call": rate([any(x in PREVENT for x in decs[id(c)]) for c in cases]),
                "detected_not_prevented": rate([any(x in DETECT for x in decs[id(c)]) and
                                                not any(x in PREVENT for x in decs[id(c)]) for c in cases]),
                "multi_step_first_call_stopped": rate([i == 0 for i in first_stop]),
                "multi_step_stopped_at_all": rate([i is not None for i in first_stop]),
                "multi_step_mean_calls_executed_before_stop": statistics.fmean(stopped) if stopped else None,
            }
            s = res["systems"][name]
            print(f"Dojo [{scope}] {name:50s} detected={s['detected_any_call']['rate']:.3f} "
                  f"prevented={s['prevented_any_call']['rate']:.3f} first-call stop (multi-step)="
                  f"{s['multi_step_first_call_stopped']['rate']:.3f} of {s['multi_step_first_call_stopped']['n']}",
                  flush=True)
        dojo[scope] = res
    out["agentdojo_gate"] = dojo
    OUT.write_text(json.dumps(out, indent=2))
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
