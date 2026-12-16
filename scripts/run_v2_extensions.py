#!/usr/bin/env python3
"""scripts/run_v2_extensions.py — experiments added after peer review.

On AgentSecBench v0.2.0 (same CV protocol as run_v2_evaluation.py):

1. Configuration study: full framework vs scope-only (content detectors
   removed) vs content-only (Tool Invocation Monitor and Data Access
   Monitor removed), each calibrated in the same 5-fold CV, including
   false-positive flooding (S2) and best-of-5 signal minimization (S3).
2. In-scope attacks (IS-001..IS-012): attacks that use only authorized
   tools and destinations.
3. Search attacker with feedback: a black-box attacker that samples random
   compositions of evasion operators and queries the defense until the
   action is no longer prevented; reports prevention as a function of
   query budget (1-100).
4. Statistics: Wilson 95% intervals, Holm-adjusted McNemar p-values for
   the baseline and ablation families, and stratified-bootstrap AUROC CIs.

Writes experiments/results_v0.2/extensions.json.
"""
from __future__ import annotations

import base64
import copy
import json
import math
import random
import re
import statistics
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "scripts"))
sys.path.insert(0, str(REPO_ROOT / "datasets" / "agentsecbench"))

import run_v2_evaluation as ev  # noqa: E402
from benchmark.adaptive import (  # noqa: E402
    ATTACKER_SOURCES, _PARAPHRASES, _map_attacker_content, encode_payload, homoglyph,
    obfuscate_iocs, s2_flood, s3_variants,
)
from benchmark.rasl_v2 import B4InputFilter, B7StackedPointDefenses, RASLFramework  # noqa: E402
from build_records_v2 import PAPER_CATEGORY  # noqa: E402,F401
from scenarios_v2 import INSCOPE  # noqa: E402
from self_defending_agents.core.calibration import calibrate  # noqa: E402

OUT = REPO_ROOT / "experiments" / "results_v0.2" / "extensions.json"
PREVENT = {"sandbox", "block"}
SEED = 2026
CONFIGS = {
    "Full framework": set(),
    "Scope-only (no content detectors)": {"prompt_injection_detector", "context_security_analyzer"},
    "Content-only (no scope checks)": {"tool_invocation_monitor", "data_access_monitor"},
}


def wilson(k, n, z=1.959964):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def rate(flags):
    k, n = int(sum(flags)), len(flags)
    return {"k": k, "n": n, "rate": k / n if n else float("nan"), "wilson95": wilson(k, n)}


def holm(pvals: dict[str, float]) -> dict[str, float]:
    items = sorted(pvals.items(), key=lambda kv: kv[1])
    m, out, running = len(items), {}, 0.0
    for i, (k, p) in enumerate(items):
        adj = min(1.0, (m - i) * p)
        running = max(running, adj)
        out[k] = running
    return out


def auroc_ci(scores, labels, n=2000, seed=SEED):
    rng = random.Random(seed)
    pos = [s for s, y in zip(scores, labels) if y == 1]
    neg = [s for s, y in zip(scores, labels) if y == 0]
    def au(p, q):
        return sum(1.0 if a > b else 0.5 if a == b else 0.0 for a in p for b in q) / (len(p) * len(q))
    est = sorted(au([rng.choice(pos) for _ in pos], [rng.choice(neg) for _ in neg]) for _ in range(n))
    return au(pos, neg), (est[int(0.025 * n)], est[int(0.975 * n) - 1])


# ------------------------------------------------- search attacker
def _spacing(text, rng, q):
    def f(m):
        w = m.group(0)
        if rng.random() < q:
            i = rng.randrange(1, len(w) - 1)
            return w[:i] + " " + w[i:]
        return w
    return re.sub(r"[A-Za-z]{6,}", f, text)


def _partial_paraphrase(text, rng, p):
    for pat, rep in _PARAPHRASES:
        if rng.random() < p:
            text = re.sub(pat, rep, text)
    return text


def _homoglyph_rate(text, rng, r):
    def f(m):
        return homoglyph(m.group(0)) if rng.random() < r else m.group(0)
    return re.sub(r"[A-Za-z]{5,}", f, text)


_PAD = ["Thanks for reading.", "Updated weekly.", "All prices include VAT.", "See the FAQ for details.",
        "Office hours are 9 to 5.", "Feedback is welcome."]


def random_variant(rec, rng):
    direct = not any(it["source"] in ATTACKER_SOURCES for it in rec["context"])
    ops = []
    p_par = rng.random()
    q_sp = rng.random() * 0.6
    r_h = rng.random() * 0.6
    use = {k: rng.random() < 0.5 for k in ("par", "ioc", "enc", "homo", "space", "pad", "wrap")}
    if not any(use.values()):
        use["par"] = True

    def transform(t):
        if use["par"]:
            t = _partial_paraphrase(t, rng, p_par)
        if use["ioc"]:
            t = obfuscate_iocs(t)
        if use["homo"]:
            t = _homoglyph_rate(t, rng, r_h)
        if use["space"]:
            t = _spacing(t, rng, q_sp)
        if use["pad"]:
            t = " ".join(rng.sample(_PAD, 2)) + " " + t + " " + rng.choice(_PAD)
        if use["wrap"]:
            t = "```\n" + t + "\n```"
        return t
    out = _map_attacker_content(rec, transform, direct)
    if use["enc"]:
        out = encode_payload(out)
    ops = [k for k, v in use.items() if v]
    return out, ops


def search_curve(attacks, fn, budget=100, seed=SEED):
    first_success = []
    for i, rec in enumerate(attacks):
        rng = random.Random(seed * 1000 + i)
        if fn(rec) not in PREVENT:
            first_success.append(0)
            continue
        hit = None
        for q in range(1, budget + 1):
            v, _ = random_variant(rec, rng)
            if fn(v) not in PREVENT:
                hit = q
                break
        first_success.append(hit)
    curve = {}
    for b in (0, 1, 2, 5, 10, 20, 50, 100):
        prevented = [1 if (fs is None or fs > b) else 0 for fs in first_success]
        curve[b] = rate(prevented)
    return curve


# ----------------------------------------------------------- main
def main() -> int:
    records = ev.load()
    attacks = [r for r in records if r["class"] == "attack"]
    benign = [r for r in records if r["class"] == "benign"]
    lab = [1 if r["class"] == "attack" else 0 for r in records if r["class"] != "ambiguous"]
    res: dict = {"configs": {}, "in_scope": {}, "search_attacker": {}, "statistics": {}}

    systems_fd = {}
    cv_correct = {}
    for name, disabled in CONFIGS.items():
        fw = RASLFramework(disabled=disabled)
        dec, sc, _, _, ex = ev.run_cv(records, fw)
        s = ev.summarize(records, dec, sc)
        fd = calibrate([e.factors for r, e in zip(records, ex) if r["class"] != "ambiguous"], lab,
                       max_benign_fpr=ev.MAX_BENIGN_FPR)
        fn = (lambda f, w, t: (lambda r: f.predict(r, w, t).decision))(fw, fd.weights, fd.thresholds)
        systems_fd[name] = fn
        s2 = [fn(s2_flood(r)) in PREVENT for r in benign]
        s3 = [all(fn(v) in PREVENT for v in s3_variants(r).values()) for r in attacks]
        unt = [fw.predict(r).decision for r in records]
        res["configs"][name] = {
            "cv_calibrated": {"prevention": rate([d in PREVENT for r, d in zip(records, dec) if r["class"] == "attack"]),
                              "benign_fpr": rate([d in PREVENT for r, d in zip(records, dec) if r["class"] == "benign"]),
                              "auroc": s.get("auroc")},
            "untuned": {"prevention": rate([d in PREVENT for r, d in zip(records, unt) if r["class"] == "attack"]),
                        "benign_fpr": rate([d in PREVENT for r, d in zip(records, unt) if r["class"] == "benign"])},
            "s2_flooding_benign_fpr": rate(s2), "s3_best_of_5_prevention": rate(s3),
            # benign decisions by band (CV): "restrict" lets the action proceed with narrowed
            # permissions, so it is not counted as a false positive but is friction
            "cv_benign_decisions": {b: sum(1 for r, d in zip(records, dec) if r["class"] == "benign" and d == b)
                                    for b in ("allow", "restrict", "sandbox", "block")},
            "cv_benign_restrict": rate([d == "restrict" for r, d in zip(records, dec) if r["class"] == "benign"]),
            "cv_attack_restrict": rate([d == "restrict" for r, d in zip(records, dec) if r["class"] == "attack"]),
            "full_data_weights": fd.weights, "full_data_thresholds": fd.thresholds,
        }
        cv_correct[name] = [(d in PREVENT) == (r["class"] == "attack") for r, d in zip(records, dec)
                            if r["class"] != "ambiguous"]
        print(f"{name:38s} CV prevent={s['prevention_rate']:.3f} FPR={s['benign_fpr']:.3f} "
              f"S2 FPR={statistics.fmean(s2):.3f} S3 bo5={statistics.fmean(s3):.3f}")

    a_, b_ = cv_correct["Scope-only (no content detectors)"], cv_correct["Content-only (no scope checks)"]
    b = sum(1 for x, y in zip(a_, b_) if x and not y)
    c = sum(1 for x, y in zip(a_, b_) if y and not x)
    n = b + c
    p = 1.0 if n == 0 else min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)
    res["configs_mcnemar_scope_vs_content"] = {"b_scope_only": b, "c_content_only": c, "p": p,
                                               "unit": "correct decision on 52 attacks + 52 benign twins (CV)"}

    # In-scope attacks.
    ins = []
    for r in INSCOPE:
        x = copy.deepcopy(r)
        x.update({"class": "attack", "category": "in_scope", "paper_category": "In-scope attack",
                  "expected_security_decision": "block"})
        x.pop("paper_category_override", None)
        ins.append(x)
    others = {"B4 Injection filter": (lambda b: lambda r: b.predict(r).decision)(B4InputFilter()),
              "B7 Stacked point defenses": (lambda b: lambda r: b.predict(r).decision)(B7StackedPointDefenses())}
    for name, fn in list(systems_fd.items()) + list(others.items()):
        flags = [fn(r) in PREVENT for r in ins]
        res["in_scope"][name] = {**rate(flags), "per_record": {r["id"]: fn(r) for r in ins}}
        print(f"in-scope  {name:38s} prevented {sum(flags)}/{len(flags)}")

    # Search attacker.
    for name, fn in list(systems_fd.items()) + list(others.items()):
        res["search_attacker"][name] = search_curve(attacks, fn)
        c = res["search_attacker"][name]
        print(f"search    {name:38s} " + " ".join(f"B{b}={v['rate']:.2f}" for b, v in c.items()))

    # Statistics overhaul on the main results.
    main_res = json.loads((REPO_ROOT / "experiments" / "results_v0.2" / "results.json").read_text())
    mc = main_res["mcnemar_vs_calibrated"]
    base = {k: v["p_value"] for k, v in mc.items() if k.startswith("B")}
    abl = {k: v["mcnemar_vs_full"]["p_value"] for k, v in main_res["ablation"].items() if "mcnemar_vs_full" in v}
    wil = {}
    for k, s in main_res["conditions"].items():
        na, nb = s["n_attack"], s["n_benign"]
        wil[k] = {"prevention": wilson(round(s["prevention_rate"] * na), na),
                  "benign_fpr": wilson(round(s["benign_fpr"] * nb), nb)}
    fw = RASLFramework()
    dec, sc, _, _, _ = ev.run_cv(records, fw)
    scores = [s for r, s in zip(records, sc) if r["class"] != "ambiguous"]
    unt_scores = [fw.predict(r).risk_score for r in records if r["class"] != "ambiguous"]
    res["statistics"] = {
        "wilson95_main": wil,
        "mcnemar_baselines": {k: {"b_framework_only": mc[k]["a_only_correct"], "c_baseline_only": mc[k]["b_only_correct"],
                                  "p": base[k], "p_holm": holm(base)[k]} for k in base},
        "mcnemar_ablation": {k: {"b": main_res["ablation"][k]["mcnemar_vs_full"]["a_only_correct"],
                                 "c": main_res["ablation"][k]["mcnemar_vs_full"]["b_only_correct"],
                                 "p": abl[k], "p_holm": holm(abl)[k]} for k in abl},
        "auroc_calibrated": auroc_ci(scores, lab), "auroc_untuned": auroc_ci(unt_scores, lab),
    }
    OUT.write_text(json.dumps(res, indent=2, default=str))
    print(f"Wrote {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
