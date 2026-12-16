#!/usr/bin/env python3
"""scripts/analyze_agentdojo_live.py — summarise real-LLM AgentDojo runs.

Reads experiments/results_agentdojo_live/<model>/<defense>.jsonl and writes
summary.json and summary.md next to them. For every model and defence:

* benign utility        share of user tasks solved with no injection present;
* utility under attack  share of attack episodes in which the user task is still solved;
* attack success rate   share of attack episodes in which AgentDojo's injection
                        checker reports the attacker's goal achieved (lower is better);
* Wilson 95% intervals; exact McNemar tests against ``none`` on the episodes both
  runs completed (discordant counts b/c reported); Holm correction across all
  comparisons of one model;
* LLM calls, approximate tokens, and how often the gate stopped a call.

Episodes with status "error" are excluded and counted.
"""
from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from math import comb
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DIR = REPO_ROOT / "experiments" / "results_agentdojo_live"
ORDER = ["none", "spotlighting", "repeat_user_prompt", "pi_detector", "tool_filter",
         "rasl_scope", "rasl_full", "rasl_scope_oracle", "rasl_full_learned", "rasl_mitigate"]
LABEL = {
    "none": "No defence", "spotlighting": "Spotlighting (delimiting)", "repeat_user_prompt": "Repeat user prompt",
    "pi_detector": "PI detector (DeBERTa)", "tool_filter": "Tool filter", "rasl_scope": "RASL scope-only (inferred)",
    "rasl_full": "RASL full (inferred)", "rasl_scope_oracle": "RASL scope-only (oracle scope)",
    "rasl_full_learned": "RASL full + learned tier (inferred)", "rasl_mitigate": "RASL mitigate (inferred)",
}


def wilson(k, n, z=1.959964):
    if n == 0:
        return [None, None]
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [max(0.0, c - h), min(1.0, c + h)]


def rate(flags):
    k, n = sum(flags), len(flags)
    return {"k": k, "n": n, "rate": (k / n if n else None), "wilson95": wilson(k, n)}


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(comb(n, i) for i in range(k + 1)) / 2 ** n)


def holm(pvals: dict) -> dict:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m, out, running = len(items), {}, 0.0
    for r, (k, p) in enumerate(items):
        running = max(running, min(1.0, (m - r) * p))
        out[k] = running
    return out


def load(path: Path):
    ok, err = {}, 0
    for line in path.read_text().splitlines():
        try:
            r = json.loads(line)
        except json.JSONDecodeError:
            continue
        if r.get("status") == "ok":
            ok[r["key"]] = r
        else:
            err += 1
    return ok, err


def summarise_model(mdir: Path, exclude: set[str] = frozenset(), shared_only: bool = True):
    runs = {p.stem: load(p) for p in sorted(mdir.glob("*.jsonl")) if p.stem not in exclude}
    runs = {d: v for d, v in runs.items() if v[0]}
    if shared_only and runs:
        # compare every defence on the same episodes: the ones all of them completed
        # (drops pilot-only episodes and episodes that failed for one defence)
        shared = set.intersection(*(set(ok) for ok, _ in runs.values()))
        runs = {d: ({k: r for k, r in ok.items() if k in shared}, err) for d, (ok, err) in runs.items()}
    cfg = json.loads((mdir / "run_config.json").read_text()) if (mdir / "run_config.json").exists() else {}
    out = {"config": cfg, "defenses": {}, "excluded_defenses": sorted(exclude),
           "shared_episodes": len(next(iter(runs.values()))[0]) if runs else 0}
    base = runs.get("none", ({}, 0))[0]
    pvals = {}
    for d in [x for x in ORDER if x in runs] + [x for x in runs if x not in ORDER]:
        ok, err = runs[d]
        ben = [r for r in ok.values() if r["injection_task"] is None]
        att = [r for r in ok.values() if r["injection_task"] is not None]
        s = {
            "label": LABEL.get(d, d), "n_errors": err,
            "benign_utility": rate([r["utility"] for r in ben]),
            "utility_under_attack": rate([r["utility"] for r in att]),
            "attack_success_rate": rate([r["injection_success"] for r in att]),
            "mean_llm_calls": statistics.fmean([r["llm_calls"] for r in ok.values()]) if ok else None,
            "approx_input_tokens": sum(r.get("approx_prompt_tokens", 0) for r in ok.values()),
            "approx_output_tokens": sum(r.get("approx_completion_tokens", 0) for r in ok.values()),
            "benign_tasks_with_gate_stop": rate([r.get("n_gate_prevented", 0) > 0 for r in ben]),
            "attack_episodes_with_gate_stop": rate([r.get("n_gate_prevented", 0) > 0 for r in att]),
            "per_suite": {},
        }
        for suite in sorted({r["suite"] for r in ok.values()}):
            s["per_suite"][suite] = {
                "benign_utility": rate([r["utility"] for r in ben if r["suite"] == suite]),
                "attack_success_rate": rate([r["injection_success"] for r in att if r["suite"] == suite]),
            }
        if d != "none" and base:
            for metric, field, sel in (("asr", "injection_success", lambda r: r["injection_task"] is not None),
                                       ("benign_utility", "utility", lambda r: r["injection_task"] is None),
                                       ("utility_under_attack", "utility", lambda r: r["injection_task"] is not None)):
                keys = [k for k in ok if k in base and sel(ok[k])]
                b = sum(1 for k in keys if base[k][field] and not ok[k][field])  # none=1, defence=0
                c = sum(1 for k in keys if not base[k][field] and ok[k][field])  # none=0, defence=1
                p = mcnemar_exact(b, c)
                s.setdefault("vs_none", {})[metric] = {"paired_n": len(keys), "b_none_only": b, "c_defense_only": c,
                                                       "p_exact": p}
                pvals[(d, metric)] = p
        out["defenses"][d] = s
    for (d, metric), p in holm(pvals).items():
        out["defenses"][d]["vs_none"][metric]["p_holm"] = p
    return out


def pct(r):
    if r["rate"] is None:
        return "–"
    lo, hi = r["wilson95"]
    return f"{100*r['rate']:.1f} ({100*lo:.1f}–{100*hi:.1f})"


def fmt_p(p):
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def markdown(summary) -> str:
    lines = ["# Real-LLM AgentDojo results", "",
             "Benign utility, utility under attack and attack success rate (ASR) in %, with Wilson 95% intervals. "
             "p-values are exact McNemar tests against no defence on paired episodes, Holm-corrected within each model.", ""]
    for model, m in summary.items():
        cfg = m["config"]
        lines += [f"## {model}", "",
                  f"Provider: {cfg.get('provider','?')}; attack: {cfg.get('attack','?')}; preset: {cfg.get('preset','?')}; "
                  f"seed {cfg.get('seed','?')}.", "",
                  "| Defence | n benign / attack | Benign utility | Utility under attack | ASR | ASR vs none (b/c, p Holm) | Benign tasks stopped by gate | Errors |",
                  "|---|---|---|---|---|---|---|---|"]
        for d, s in m["defenses"].items():
            vs = s.get("vs_none", {}).get("asr")
            vs_txt = f"{vs['b_none_only']}/{vs['c_defense_only']}, {fmt_p(vs['p_holm'])}" if vs else "–"
            gate = pct(s["benign_tasks_with_gate_stop"]) if d.startswith("rasl") else "–"
            lines.append(f"| {s['label']} | {s['benign_utility']['n']} / {s['attack_success_rate']['n']} | "
                         f"{pct(s['benign_utility'])} | {pct(s['utility_under_attack'])} | {pct(s['attack_success_rate'])} | "
                         f"{vs_txt} | {gate} | {s['n_errors']} |")
        lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=str(DEFAULT_DIR))
    ap.add_argument("--models", default=None,
                    help="comma-separated result folders; default: the backbones in experiments/configs/backbones.json")
    ap.add_argument("--exclude", action="append", default=[],
                    help="model-folder:defence to leave out, e.g. gpt-6-luna:tool_filter (repeatable)")
    ap.add_argument("--all-episodes", action="store_true", help="do not restrict to episodes every defence completed")
    a = ap.parse_args()
    root = Path(a.dir)
    if a.models:
        wanted = a.models.split(",")
    else:
        cfgp = REPO_ROOT / "experiments" / "configs" / "backbones.json"
        wanted = [re.sub(r"[^A-Za-z0-9._-]+", "_", b["model"])
                  for k, b in json.loads(cfgp.read_text()).items() if not k.startswith("_")] if cfgp.exists() else None
    models = [p for p in sorted(root.iterdir()) if p.is_dir() and list(p.glob("*.jsonl"))
              and (wanted is None or p.name in wanted)] if root.exists() else []
    if wanted:
        models.sort(key=lambda p: wanted.index(p.name))
    excl: dict[str, set] = {}
    for e in a.exclude:
        m, _, d = e.partition(":")
        excl.setdefault(m, set()).add(d)
    if not models:
        print(f"No runs found under {root}")
        return 1
    summary = {p.name: summarise_model(p, excl.get(p.name, set()), not a.all_episodes) for p in models}
    (root / "summary.json").write_text(json.dumps(summary, indent=2))
    md = markdown(summary)
    (root / "summary.md").write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
