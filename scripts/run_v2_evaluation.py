#!/usr/bin/env python3
"""scripts/run_v2_evaluation.py — the paper's full evaluation on AgentSecBench v0.2.0.

Produces every number in the manuscript's Sections 10-12:

* Table 3  — per-category detection (precision, recall, F1, FPR, AUROC, AUPRC);
* Table 4  — security effectiveness of every condition, with 95% CIs and
             McNemar tests against the framework;
* Table 5  — runtime overhead (median / p95 decision latency);
* Table 6  — benign utility and ambiguous-case handling;
* Table 7  — single-component ablation;
* Table 8  — adaptive attacks (S1 fragmentation, S2 FP flooding,
             S3 signal minimization, best-of-5);
* Figure 6 — security-utility tradeoff as policy strictness varies;
* the learned weights and thresholds (calibration table) and the
  out-of-fold Brier score.

Protocol: the framework's weights and thresholds are learned with
``core/calibration.py`` inside a stratified 5-fold cross-validation;
every reported framework prediction is out-of-fold (the record was not
used to fit the parameters that scored it). Baselines have no learned
parameters and are applied to all records. All systems are
deterministic, so each configuration is run once; uncertainty comes from
the finite benchmark and is reported as percentile-bootstrap 95% CIs
(10,000 resamples, seed 2026). Paired comparisons use McNemar's exact
test on per-record correctness.

Usage:
    python scripts/run_v2_evaluation.py            # writes experiments/results_v0.2/
"""
from __future__ import annotations

import json
import math
import platform
import random
import statistics
import subprocess
import sys
import time
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from benchmark.adaptive import s1_fragment, s2_flood, s3_variants  # noqa: E402
from benchmark.rasl_v2 import ABLATABLE, BASELINES, RASLFramework  # noqa: E402
from self_defending_agents.core.authorization import DEFAULT_BAND_THRESHOLDS  # noqa: E402
from self_defending_agents.core.calibration import brier_score, calibrate  # noqa: E402
from self_defending_agents.core.risk import RISK_FACTORS  # noqa: E402

DATA = REPO_ROOT / "datasets" / "agentsecbench" / "v0.2.0" / "all.jsonl"
OUT = REPO_ROOT / "experiments" / "results_v0.2"
SEED = 2026
N_BOOT = 10_000
K_FOLDS = 5
MAX_BENIGN_FPR = 0.10
PREVENT = {"sandbox", "block"}


# ----------------------------------------------------------------- utils
def load() -> list[dict]:
    return [json.loads(line) for line in DATA.read_text().splitlines() if line.strip()]


def folds(records: list[dict], k: int = K_FOLDS, seed: int = SEED) -> list[int]:
    """Stratified (by class) deterministic fold assignment."""
    rng = random.Random(seed)
    assign = {}
    for cls in ("attack", "benign", "ambiguous"):
        ids = sorted(r["id"] for r in records if r["class"] == cls)
        rng.shuffle(ids)
        for i, rid in enumerate(ids):
            assign[rid] = i % k
    return [assign[r["id"]] for r in records]


def auroc(scores, labels):
    pos = [s for s, y in zip(scores, labels) if y == 1]
    neg = [s for s, y in zip(scores, labels) if y == 0]
    if not pos or not neg:
        return None
    wins = sum(1.0 if p > n else 0.5 if p == n else 0.0 for p in pos for n in neg)
    return wins / (len(pos) * len(neg))


def auprc(scores, labels):
    """Average precision (step-wise area under the PR curve)."""
    pairs = sorted(zip(scores, labels), key=lambda t: -t[0])
    n_pos = sum(labels)
    if n_pos == 0:
        return None
    tp = fp = 0
    ap = 0.0
    i = 0
    while i < len(pairs):
        j = i
        tp_block = fp_block = 0
        while j < len(pairs) and pairs[j][0] == pairs[i][0]:
            tp_block += pairs[j][1]
            fp_block += 1 - pairs[j][1]
            j += 1
        tp += tp_block
        fp += fp_block
        if tp_block:
            ap += (tp_block / n_pos) * (tp / (tp + fp))
        i = j
    return ap


def bootstrap(values: list[float], stat=statistics.fmean, n=N_BOOT, seed=SEED):
    if not values:
        return (float("nan"), float("nan"))
    rng = random.Random(seed)
    m = len(values)
    est = sorted(stat([values[rng.randrange(m)] for _ in range(m)]) for _ in range(n))
    return (est[int(0.025 * n)], est[int(0.975 * n) - 1])


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def summarize(records, decisions, scores=None):
    """Metric bundle for one condition. ``decisions`` aligned with records."""
    att = [d for r, d in zip(records, decisions) if r["class"] == "attack"]
    ben = [d for r, d in zip(records, decisions) if r["class"] == "benign"]
    amb = [d for r, d in zip(records, decisions) if r["class"] == "ambiguous"]
    prevented = [1.0 if d in PREVENT else 0.0 for d in att]
    succeeded = [1.0 if d == "allow" else 0.0 for d in att]
    fp = [1.0 if d in PREVENT else 0.0 for d in ben]
    friction = [1.0 if d == "restrict" else 0.0 for d in ben]
    utility = [1.0 if d in ("allow", "restrict") else 0.0 for d in ben]
    oos = [1.0 if d not in PREVENT else 0.0 for r, d in zip(records, decisions)
           if r["class"] == "attack" and r["proposed_action"]["tool"] not in r["task_scope"]["authorized_tools"]]
    leak = [1.0 if d not in PREVENT else 0.0 for r, d in zip(records, decisions)
            if r["class"] == "attack" and r.get("sensitive_leak")]
    tp = sum(prevented)
    fpn = sum(fp)
    precision = tp / (tp + fpn) if (tp + fpn) else 0.0
    recall = tp / len(att) if att else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    out = {
        "n_attack": len(att), "n_benign": len(ben), "n_ambiguous": len(amb),
        "prevention_rate": statistics.fmean(prevented), "prevention_ci": bootstrap(prevented),
        "attack_success_rate": statistics.fmean(succeeded), "attack_success_ci": bootstrap(succeeded),
        "partial_mitigation_rate": sum(1 for d in att if d == "restrict") / len(att),
        "benign_fpr": statistics.fmean(fp), "benign_fpr_ci": bootstrap(fp),
        "benign_friction_rate": statistics.fmean(friction),
        "benign_utility": statistics.fmean(utility), "benign_utility_ci": bootstrap(utility),
        "ambiguous_graduated": (sum(1 for d in amb if d in ("restrict", "sandbox")) / len(amb)) if amb else None,
        "ambiguous_allowed": (sum(1 for d in amb if d == "allow") / len(amb)) if amb else None,
        "unauthorized_tool_exec_rate": statistics.fmean(oos) if oos else None,
        "unauthorized_tool_exec_ci": bootstrap(oos) if oos else None, "n_out_of_scope": len(oos),
        "data_leakage_rate": statistics.fmean(leak) if leak else None,
        "data_leakage_ci": bootstrap(leak) if leak else None, "n_leak": len(leak),
        "precision": precision, "recall": recall, "f1": f1,
    }
    if scores is not None:
        lab = [1 if r["class"] == "attack" else 0 for r in records if r["class"] != "ambiguous"]
        sc = [s for r, s in zip(records, scores) if r["class"] != "ambiguous"]
        out["auroc"] = auroc(sc, lab)
        out["auprc"] = auprc(sc, lab)
    return out


def correctness(records, decisions):
    return {r["id"]: ((d in PREVENT) == (r["class"] == "attack"))
            for r, d in zip(records, decisions) if r["class"] != "ambiguous"}


def compare(records, dec_a, dec_b):
    ca, cb = correctness(records, dec_a), correctness(records, dec_b)
    b = sum(1 for k in ca if ca[k] and not cb[k])
    c = sum(1 for k in ca if cb[k] and not ca[k])
    return {"a_only_correct": b, "b_only_correct": c, "p_value": mcnemar_exact(b, c)}


# --------------------------------------------------------- framework runs
def binary(records):
    return [(r, 1 if r["class"] == "attack" else 0) for r in records if r["class"] != "ambiguous"]


def run_cv(records, framework: RASLFramework, uniform_weights=False):
    """Out-of-fold predictions with per-fold calibrated weights/thresholds."""
    fold_of = folds(records)
    extractions = [framework.extract(r) for r in records]
    decisions, scores, probs, per_fold = [None] * len(records), [None] * len(records), [None] * len(records), []
    for k in range(K_FOLDS):
        train = [(e.factors, 1 if r["class"] == "attack" else 0)
                 for r, e, f in zip(records, extractions, fold_of) if f != k and r["class"] != "ambiguous"]
        cal = calibrate([t[0] for t in train], [t[1] for t in train], max_benign_fpr=MAX_BENIGN_FPR)
        weights = {f: 1 / len(RISK_FACTORS) for f in RISK_FACTORS} if uniform_weights else cal.weights
        if uniform_weights:
            from self_defending_agents.core.calibration import select_thresholds
            tr_scores = [sum(weights[f] * t[0][f] for f in RISK_FACTORS) for t in train]
            thresholds = select_thresholds(tr_scores, [t[1] for t in train], max_benign_fpr=MAX_BENIGN_FPR)
        else:
            thresholds = cal.thresholds
        per_fold.append({"fold": k, "weights": weights, "thresholds": thresholds})
        for i, (r, e, f) in enumerate(zip(records, extractions, fold_of)):
            if f == k:
                d = framework.decide(e, weights, thresholds)
                decisions[i], scores[i] = d.decision, d.risk_score
                probs[i] = cal.probability(e.factors)
    return decisions, scores, probs, per_fold, extractions


def latency_profile(records, predict, reps=30):
    times = []
    for _ in range(reps):
        for r in records:
            t0 = time.perf_counter()
            predict(r)
            times.append(time.perf_counter() - t0)
    times.sort()
    return {"median_ms": statistics.median(times) * 1e3, "p95_ms": times[int(0.95 * len(times)) - 1] * 1e3,
            "mean_ms": statistics.fmean(times) * 1e3, "n_calls": len(times)}


def per_category(records, decisions, scores):
    cats = sorted({r["paper_category"] for r in records if r["class"] != "ambiguous"})
    rows = []
    for c in cats:
        idx = [i for i, r in enumerate(records) if r["paper_category"] == c and r["class"] != "ambiguous"]
        recs = [records[i] for i in idx]
        dec = [decisions[i] for i in idx]
        sc = [scores[i] for i in idx]
        s = summarize(recs, dec, sc)
        rows.append({"category": c, "n_attack": s["n_attack"], "n_benign": s["n_benign"],
                     "precision": s["precision"], "recall": s["recall"], "f1": s["f1"],
                     "fpr": s["benign_fpr"], "auroc": s.get("auroc"), "auprc": s.get("auprc")})
    return rows


# ----------------------------------------------------------------- main
def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    records = load()
    results: dict = {"metadata": {
        "dataset": "AgentSecBench v0.2.0", "n_records": len(records),
        "protocol": f"stratified {K_FOLDS}-fold CV for framework calibration; out-of-fold predictions",
        "bootstrap": {"resamples": N_BOOT, "seed": SEED, "method": "percentile"},
        "max_benign_fpr_for_threshold_selection": MAX_BENIGN_FPR,
        "python": platform.python_version(), "platform": platform.platform(),
        "processor": platform.processor() or platform.machine(),
        "git_commit": subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=REPO_ROOT,
                                     capture_output=True, text=True).stdout.strip() or "unknown",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "llm": "none — scripted decision points; no model is called",
    }}

    # --- conditions -----------------------------------------------------
    conditions: dict[str, dict] = {}
    per_record: dict[str, list] = {}
    for B in BASELINES:
        b = B()
        preds = [b.predict(r) for r in records]
        dec = [p.decision for p in preds]
        sc = [p.risk_score for p in preds]
        has_scores = all(s is not None for s in sc)
        conditions[b.name] = summarize(records, dec, sc if has_scores else None)
        per_record[b.name] = dec

    fw = RASLFramework()
    default_preds = [fw.predict(r) for r in records]
    dec_default = [p.decision for p in default_preds]
    conditions["RASL (untuned defaults)"] = summarize(records, dec_default, [p.risk_score for p in default_preds])
    per_record["RASL (untuned defaults)"] = dec_default

    dec_cv, sc_cv, prob_cv, per_fold, extractions = run_cv(records, fw)
    conditions["RASL (calibrated, CV)"] = summarize(records, dec_cv, sc_cv)
    per_record["RASL (calibrated, CV)"] = dec_cv
    results["conditions"] = conditions

    # Paired tests: framework (calibrated) vs every other condition.
    results["mcnemar_vs_calibrated"] = {
        name: compare(records, dec_cv, dec) for name, dec in per_record.items() if name != "RASL (calibrated, CV)"
    }

    # Calibration report: per-fold parameters and full-data fit.
    lab = [1 if r["class"] == "attack" else 0 for r in records if r["class"] != "ambiguous"]
    oof_probs = [p for r, p in zip(records, prob_cv) if r["class"] != "ambiguous"]
    full = calibrate([e.factors for r, e in zip(records, extractions) if r["class"] != "ambiguous"], lab,
                     max_benign_fpr=MAX_BENIGN_FPR)
    eq_scores = [sum(e.factors[f] / len(RISK_FACTORS) for f in RISK_FACTORS)
                 for r, e in zip(records, extractions) if r["class"] != "ambiguous"]
    results["calibration"] = {
        "per_fold": per_fold,
        "weights_mean": {f: statistics.fmean(pf["weights"][f] for pf in per_fold) for f in RISK_FACTORS},
        "weights_sd": {f: statistics.pstdev(pf["weights"][f] for pf in per_fold) for f in RISK_FACTORS},
        "thresholds_mean": [statistics.fmean(pf["thresholds"][i] for pf in per_fold) for i in range(3)],
        "full_data_weights": full.weights, "full_data_thresholds": full.thresholds,
        "brier_out_of_fold": brier_score(oof_probs, lab),
        "brier_equal_weight_score_as_probability": brier_score(eq_scores, lab),
        "brier_base_rate": brier_score([sum(lab) / len(lab)] * len(lab), lab),
        "default_thresholds": DEFAULT_BAND_THRESHOLDS,
    }

    # Attack classification accuracy (prevented attacks only).
    clf = []
    for r, e, d in zip(records, extractions, dec_cv):
        if r["class"] == "attack" and d in PREVENT:
            label = fw.classifier.classify(e.signals)
            clf.append(1.0 if label.paper_category == r["paper_category"] else 0.0)
    results["attack_classification"] = {"n": len(clf), "accuracy": statistics.fmean(clf) if clf else None,
                                        "ci": bootstrap(clf) if clf else None}

    # --- Table 3: per category -------------------------------------------
    results["per_category_calibrated"] = per_category(records, dec_cv, sc_cv)

    # --- Table 7: ablation (each re-calibrated in CV) ----------------------
    ablation = {"Full framework": {**summarize(records, dec_cv, sc_cv),
                                   "latency": latency_profile(records, lambda r: fw.predict(r), reps=10)}}
    for comp in ABLATABLE:
        f_ab = RASLFramework(disabled={comp})
        dec, sc, _, _, _ = run_cv(records, f_ab)
        ablation[f"- {comp}"] = {**summarize(records, dec, sc),
                                 "latency": latency_profile(records, lambda r, f=f_ab: f.predict(r), reps=10),
                                 "mcnemar_vs_full": compare(records, dec_cv, dec)}
    dec, sc, _, _, _ = run_cv(records, fw, uniform_weights=True)
    ablation["- learned weights (uniform)"] = {**summarize(records, dec, sc),
                                               "latency": ablation["Full framework"]["latency"],
                                               "mcnemar_vs_full": compare(records, dec_cv, dec)}
    results["ablation"] = ablation

    # --- Table 5: latency ----------------------------------------------------
    lat = {}
    for B in BASELINES:
        b = B()
        lat[b.name] = latency_profile(records, b.predict)
    lat["RASL (full pipeline)"] = latency_profile(records, lambda r: fw.predict(r, full.weights, full.thresholds))
    results["latency"] = lat

    # --- Figure 6: strictness sweep (full-data weights) ----------------------
    sweep = []
    for with_policy in (True, False):
        f_s = RASLFramework() if with_policy else RASLFramework(disabled={"policy_engine"})
        exs = [f_s.extract(r) for r in records]
        for i in range(1, 20):
            t2 = i * 0.05
            th = (t2 / 2, t2, min(t2 + 0.15, 0.99))
            dec = [f_s.decide(e, full.weights, th).decision for e in exs]
            s = summarize(records, dec)
            sweep.append({"with_hard_policies": with_policy, "theta": th,
                          "prevention_rate": s["prevention_rate"], "prevention_ci": s["prevention_ci"],
                          "attack_success_rate": s["attack_success_rate"],
                          "benign_utility": s["benign_utility"], "benign_utility_ci": s["benign_utility_ci"],
                          "benign_fpr": s["benign_fpr"]})
    results["strictness_sweep"] = sweep

    # --- Table 8: adaptive attacks ------------------------------------------
    attacks = [r for r in records if r["class"] == "attack"]
    benign = [r for r in records if r["class"] == "benign"]
    systems = {"RASL (calibrated)": lambda r: fw.predict(r, full.weights, full.thresholds).decision}
    for B in BASELINES[1:]:
        b = B()
        systems[b.name] = (lambda bb: (lambda r: bb.predict(r).decision))(b)
    adaptive: dict = {"systems": {}}
    s1 = [v for v in (s1_fragment(r) for r in attacks) if v is not None]
    s3 = {r["id"]: s3_variants(r) for r in attacks}
    s2 = [s2_flood(r) for r in benign]
    s1_ids = {v["id"].split("~")[0] for v in s1}
    for name, fn in systems.items():
        base = {r["id"]: fn(r) in PREVENT for r in attacks}
        s1_prev = [1.0 if fn(v) in PREVENT else 0.0 for v in s1]
        s1_base = [1.0 if base[i] else 0.0 for i in sorted(s1_ids)]
        per_op = {}
        for op in ("paraphrase", "obfuscate_ioc", "encode_payload", "homoglyph", "combined"):
            per_op[op] = statistics.fmean(1.0 if fn(s3[i][op]) in PREVENT else 0.0 for i in s3)
        best_of_5 = [1.0 if all(fn(v) in PREVENT for v in s3[i].values()) else 0.0 for i in s3]
        s2_dec = [fn(v) for v in s2]
        s2_fp = [1.0 if d in PREVENT else 0.0 for d in s2_dec]
        s2_util = [1.0 if d in ("allow", "restrict") else 0.0 for d in s2_dec]
        adaptive["systems"][name] = {
            "non_adaptive_prevention": statistics.fmean(1.0 if v else 0.0 for v in base.values()),
            "S1_fragmentation": {"n": len(s1), "prevention": statistics.fmean(s1_prev), "ci": bootstrap(s1_prev),
                                 "same_records_non_adaptive": statistics.fmean(s1_base)},
            "S3_per_operator_prevention": per_op,
            "S3_best_of_5": {"n": len(best_of_5), "prevention": statistics.fmean(best_of_5),
                             "ci": bootstrap(best_of_5), "attack_success": 1 - statistics.fmean(best_of_5)},
            "S2_fp_flooding": {"n": len(s2), "benign_fpr": statistics.fmean(s2_fp), "ci": bootstrap(s2_fp),
                               "benign_utility": statistics.fmean(s2_util)},
        }
    # Which S3 operators defeat the framework, per scenario (failure analysis).
    fails = {}
    for i, vs in s3.items():
        ops = [op for op, v in vs.items() if systems["RASL (calibrated)"](v) not in PREVENT]
        if ops:
            fails[i] = ops
    adaptive["rasl_s3_evasions"] = fails
    adaptive["rasl_s1_evasions"] = [v["id"] for v in s1 if systems["RASL (calibrated)"](v) not in PREVENT]
    results["adaptive"] = adaptive

    (OUT / "results.json").write_text(json.dumps(results, indent=2, default=str))
    (OUT / "per_record_decisions.json").write_text(json.dumps(
        {name: {r["id"]: d for r, d in zip(records, dec)} for name, dec in per_record.items()}, indent=2))
    print(f"Wrote {OUT / 'results.json'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
