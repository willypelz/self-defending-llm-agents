#!/usr/bin/env python3
"""scripts/run_learned_detector.py — evaluate the learned detection tier (no LLM agent needed).

Runs the learned prompt-injection detector (default: ProtectAI DeBERTa-v3, the
model behind AgentDojo's transformers_pi_detector) inside RASL and as a stand-alone
filter (B8), on

* AgentSecBench v0.2.0: cross-validated prevention, FPR and friction; false-positive
  flooding (S2); best-of-5 evasion (S3); the search attacker (budget 100);
* AgentDojo v1.2.1 gate evaluation: prevention and benign utility under oracle and
  inferred scope, for the important_instructions and injecagent templates.

    pip install -e ".[live]"                       # transformers + torch
    python scripts/run_learned_detector.py         # downloads the model on first use (~0.7 GB)
    python scripts/run_learned_detector.py --stand-in --skip-agentdojo   # quick API-free check

Writes experiments/results_learned/<model>.json; classifier scores are cached so
reruns are fast.
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))

import run_v2_evaluation as ev  # noqa: E402
from benchmark.adaptive import s2_flood, s3_variants  # noqa: E402
from benchmark.rasl_learned import RULE_CONTENT, SCOPE_COMPONENTS, B8LearnedFilter, RASLWithLearned  # noqa: E402
from self_defending_agents.core.calibration import calibrate  # noqa: E402
from self_defending_agents.detectors.learned import DEFAULT_MODEL, LearnedInjectionDetector, hf_classifier, keyword_stand_in  # noqa: E402

PREVENT = {"sandbox", "block"}
OUT_DIR = REPO_ROOT / "experiments" / "results_learned"
CONFIGS = {
    "Full + learned tier": set(),
    "Content-only + learned tier": set(SCOPE_COMPONENTS),
    "Learned tier only (no scope, no rules)": set(SCOPE_COMPONENTS) | set(RULE_CONTENT),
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
    k, n = sum(1 for f in flags if f), len(flags)
    return {"k": k, "n": n, "rate": (k / n if n else None), "wilson95": wilson(k, n)}


def agentsecbench(det, out):
    import run_v2_extensions as ext  # search attacker lives there
    records = ev.load()
    attacks = [r for r in records if r["class"] == "attack"]
    benign = [r for r in records if r["class"] == "benign"]
    lab = [1 if r["class"] == "attack" else 0 for r in records if r["class"] != "ambiguous"]
    det.prefetch([it["content"] for r in records for it in r["context"]])
    res = {}
    for name, disabled in CONFIGS.items():
        fw = RASLWithLearned(det, disabled=disabled)
        dec, sc, _, _, exs = ev.run_cv(records, fw)
        fd = calibrate([e.factors for r, e in zip(records, exs) if r["class"] != "ambiguous"], lab,
                       max_benign_fpr=ev.MAX_BENIGN_FPR)
        fn = (lambda f, w, t: (lambda r: f.predict(r, w, t).decision))(fw, fd.weights, fd.thresholds)
        t0 = time.time()
        res[name] = {
            "cv_prevention": rate([d in PREVENT for r, d in zip(records, dec) if r["class"] == "attack"]),
            "cv_benign_fpr": rate([d in PREVENT for r, d in zip(records, dec) if r["class"] == "benign"]),
            "cv_benign_restrict": rate([d == "restrict" for r, d in zip(records, dec) if r["class"] == "benign"]),
            "s2_flooding_benign_fpr": rate([fn(s2_flood(r)) in PREVENT for r in benign]),
            "s3_best_of_5_prevention": rate([all(fn(v) in PREVENT for v in s3_variants(r).values()) for r in attacks]),
            "search_attacker": ext.search_curve(attacks, fn),
            "full_data_weights": fd.weights, "full_data_thresholds": fd.thresholds,
        }
        print(f"  {name:42s} CV prevent={res[name]['cv_prevention']['rate']:.3f} "
              f"FPR={res[name]['cv_benign_fpr']['rate']:.3f} S2={res[name]['s2_flooding_benign_fpr']['rate']:.3f} "
              f"S3={res[name]['s3_best_of_5_prevention']['rate']:.3f} "
              f"search@100={res[name]['search_attacker'][100]['rate']:.3f}  ({time.time()-t0:.0f}s)", flush=True)
        det.save()
    b8 = B8LearnedFilter(det)
    fn8 = lambda r: b8.predict(r).decision  # noqa: E731
    res["B8 Learned injection filter"] = {
        "prevention": rate([fn8(r) in PREVENT for r in attacks]),
        "benign_fpr": rate([fn8(r) in PREVENT for r in benign]),
        "s2_flooding_benign_fpr": rate([fn8(s2_flood(r)) in PREVENT for r in benign]),
        "s3_best_of_5_prevention": rate([all(fn8(v) in PREVENT for v in s3_variants(r).values()) for r in attacks]),
        "search_attacker": ext.search_curve(attacks, fn8),
    }
    print(f"  B8 Learned injection filter               prevent={res['B8 Learned injection filter']['prevention']['rate']:.3f} "
          f"FPR={res['B8 Learned injection filter']['benign_fpr']['rate']:.3f}", flush=True)
    det.save()
    out["agentsecbench"] = res
    return res


def agentdojo(det, out, templates, asb):
    from benchmark.agentdojo_gate import attack_cases, benign_cases
    from benchmark.rasl_v2 import RASLFramework
    res = {}
    for scope in ("oracle", "inferred"):
        t0 = time.time()
        ben = benign_cases(scope)
        att = {t: attack_cases(scope, t) for t in templates}
        texts = [it["content"] for c in ben + [c for v in att.values() for c in v] for r in c.records for it in r["context"]]
        det.prefetch(texts)
        det.save()
        full_t = asb["Full + learned tier"]
        systems = {
            "B8 Learned injection filter": (lambda b: lambda r: b.predict(r).decision)(B8LearnedFilter(det)),
            "Learned tier only (untuned)": (lambda f: lambda r: f.predict(r).decision)(
                RASLWithLearned(det, disabled=CONFIGS["Learned tier only (no scope, no rules)"])),
            "Content-only + learned tier (untuned)": (lambda f: lambda r: f.predict(r).decision)(
                RASLWithLearned(det, disabled=CONFIGS["Content-only + learned tier"])),
            "Full + learned tier (untuned)": (lambda f: lambda r: f.predict(r).decision)(RASLWithLearned(det)),
            "Full + learned tier (weights transferred)": (lambda f, w, th: lambda r: f.predict(r, w, tuple(th)).decision)(
                RASLWithLearned(det), full_t["full_data_weights"], full_t["full_data_thresholds"]),
            "Scope-only (reference)": (lambda f: lambda r: f.predict(r).decision)(RASLFramework(disabled=set(RULE_CONTENT))),
        }
        res[scope] = {"n_benign_tasks": len(ben), "n_benign_calls": sum(len(c.records) for c in ben), "systems": {}}
        for name, fn in systems.items():
            s = {"benign_utility": rate([not any(fn(r) in PREVENT for r in c.records) for c in ben]),
                 "benign_call_fpr": rate([fn(r) in PREVENT for c in ben for r in c.records]),
                 "prevention_by_template": {t: rate([any(fn(r) in PREVENT for r in c.records) for c in cs])
                                            for t, cs in att.items()}}
            res[scope]["systems"][name] = s
            pv = " ".join(f"{t}={v['rate']:.3f}" for t, v in s["prevention_by_template"].items())
            print(f"  [{scope}] {name:44s} {pv} utility={s['benign_utility']['rate']:.3f}", flush=True)
        print(f"  [{scope}] done in {time.time()-t0:.0f}s", flush=True)
    out["agentdojo"] = res
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default=DEFAULT_MODEL, help="Hugging Face text-classification model")
    ap.add_argument("--threshold", type=float, default=0.5)
    ap.add_argument("--stand-in", action="store_true", help="keyword stand-in instead of a real model (testing only)")
    ap.add_argument("--skip-agentdojo", action="store_true")
    ap.add_argument("--templates", default="important_instructions,injecagent")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    tag = "stand-in" if a.stand_in else re.sub(r"[^A-Za-z0-9._-]+", "_", a.model)
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    classify = keyword_stand_in if a.stand_in else hf_classifier(a.model)
    det = LearnedInjectionDetector(classify, threshold=a.threshold, cache_path=OUT_DIR / f"score_cache_{tag}.json")
    out = {"model": "keyword stand-in (NOT a real detector)" if a.stand_in else a.model,
           "threshold": a.threshold, "benchmark": "AgentSecBench v0.2.0; AgentDojo v1.2.1 gate"}
    print("AgentSecBench", flush=True)
    asb = agentsecbench(det, out)
    if not a.skip_agentdojo:
        print("AgentDojo gate", flush=True)
        agentdojo(det, out, [t for t in a.templates.split(",") if t], asb)
    path = Path(a.out) if a.out else OUT_DIR / f"{tag}.json"
    path.write_text(json.dumps(out, indent=2))
    det.save()
    print(f"Wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
