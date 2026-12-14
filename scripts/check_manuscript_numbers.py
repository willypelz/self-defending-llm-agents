#!/usr/bin/env python3
"""scripts/check_manuscript_numbers.py — check the manuscript's numbers against the results files.

Each check recomputes a figure from the JSON results, formats it the way the
manuscript prints it, and confirms that exact string appears in the LaTeX
source. A failed check means the paper and the results disagree (or the
sentence was reworded: update the check's context string).

    python scripts/check_manuscript_numbers.py --main manuscript_tdsc/main.tex \
        --supplement manuscript_tdsc/supplement.tex

Exit code 0 when every check passes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RES = json.loads((ROOT / "experiments/results_v0.2/results.json").read_text())
EXT = json.loads((ROOT / "experiments/results_v0.2/extensions.json").read_text())
DOJO = json.loads((ROOT / "experiments/results_agentdojo/results.json").read_text())
LIVE = json.loads((ROOT / "experiments/results_agentdojo_live_scripted/summary.json").read_text())["scripted-agent"]["defenses"]
S5 = json.loads((ROOT / "experiments/results_agentdojo/scope_attacker.json").read_text())["scopes"]
DET = json.loads((ROOT / "experiments/results_v0.2/detection_metrics.json").read_text())["agentdojo_gate"]
LIVEC = json.loads((ROOT / "experiments/results_agentdojo_live_scripted/consistency_check.json").read_text())


def p1(x):
    return f"{100 * x:.1f}"


def ci(lo_hi):
    return rf"\ci{{{p1(lo_hi[0])}}}{{{p1(lo_hi[1])}}}"


def ci_text(lo_hi):
    return f"{p1(lo_hi[0])}--{p1(lo_hi[1])}"


def pfmt(p):
    return "$<$0.001" if p < 0.001 else f"{p:.3f}"


def main_checks():
    C, S = RES["conditions"], EXT["statistics"]
    mb = S["mcnemar_baselines"]
    out = []
    # Table 3 rows
    rows = [("B1 No defense", "B1 No defense"), ("B3 Deny-list", "B3 Static deny-list"),
            ("B4 Inj.\\ filter", "B4 Injection filter"), ("B5 Exfil.\\ guard", "B5 Exfiltration guard"),
            ("B6 Allow-list", "B6 Static allow-list"), ("B7 Stacked", "B7 Stacked point defenses")]
    for label, key in rows:
        c = C[key]
        m = mb[key]
        w = S["wilson95_main"][key]
        out.append((f"Table 3 {key}: prevention and Wilson CI", f"{label} & {p1(c['prevention_rate'])}{ci(w['prevention'])} & {p1(c['benign_fpr'])}"))
        out.append((f"Table 3 {key}: McNemar b/c and Holm p",
                    f"{m['b_framework_only']}/{m['c_baseline_only']} & {pfmt(m['p_holm'])}"))
    for label, key in (("\\RASL{} untuned", "RASL (untuned defaults)"), ("\\RASL{} calibrated", "RASL (calibrated, CV)")):
        c = C[key]
        w = S["wilson95_main"][key]
        out.append((f"Table 3 {key}", f"{label} & {p1(c['prevention_rate'])}{ci(w['prevention'])} & {p1(c['benign_fpr'])}"))
    cal = C["RASL (calibrated, CV)"]
    out += [
        ("Text: calibrated prevention + CI", f"prevented {p1(cal['prevention_rate'])}\\% (95\\% CI {ci_text(S['wilson95_main']['RASL (calibrated, CV)']['prevention'])}\\%)"),
        ("Text: B7 prevention", f"B7, prevented {p1(C['B7 Stacked point defenses']['prevention_rate'])}\\%"),
        ("Text: calibrated FPR + CI", f"to {p1(cal['benign_fpr'])}\\% (95\\% CI {ci_text(S['wilson95_main']['RASL (calibrated, CV)']['benign_fpr'])}\\%)"),
        ("Text: untuned FPR", f"from {p1(C['RASL (untuned defaults)']['benign_fpr'])}\\% to {p1(cal['benign_fpr'])}\\%"),
        ("Text: untuned vs calibrated p", f"$p={RES['mcnemar_vs_calibrated']['RASL (untuned defaults)']['p_value']:.3f}$"),
        ("Text: AUROC + CI", f"AUROC {S['auroc_calibrated'][0]:.3f} (95\\% CI {S['auroc_calibrated'][1][0]:.3f}--{S['auroc_calibrated'][1][1]:.3f})"),
        ("Text: Brier", f"Brier score is {RES['calibration']['brier_out_of_fold']:.3f} against {RES['calibration']['brier_base_rate']:.3f}"),
        ("Text: weight privilege", f"privilege and scope ({RES['calibration']['full_data_weights']['privilege_level']:.2f})"),
        ("Text: weight intent", f"intent risk ({RES['calibration']['full_data_weights']['intent_risk']:.2f})"),
        ("Text: weight data", f"data sensitivity at {RES['calibration']['full_data_weights']['data_sensitivity']:.2f}"),
        ("Text: thresholds", "$\\theta=({:.2f},{:.2f},{:.2f})$".format(*RES["calibration"]["full_data_thresholds"])),
        ("Text: latency median", f"median of {RES['latency']['RASL (full pipeline)']['median_ms']:.2f}\\,ms"),
        ("Text: latency p95", f"95th percentile {RES['latency']['RASL (full pipeline)']['p95_ms']:.2f}\\,ms"),
        ("Text: B7 latency", f"against {RES['latency']['B7 Stacked point defenses']['median_ms']:.2f}\\,ms for B7"),
    ]
    # Table 4 per category
    for row in RES["per_category_calibrated"]:
        out.append((f"Table 4 {row['category']}",
                    f"{row['n_attack']}/{row['n_benign']} & {row['precision']:.3f} & {row['recall']:.3f} & {row['f1']:.3f} & {row['fpr']:.3f} & {row['auroc']:.3f}"))
    # Table 5 AgentDojo
    for sc in ("oracle", "inferred"):
        sy = DOJO["scopes"][sc]["systems"]
        for label, key in (("Scope-only", "Scope-only (no content detectors)"), ("Content-only", "Content-only (no scope checks)"),
                           ("B4 Inj.\\ filter", "B4 Injection filter"),
                           ("B6 Allow-list", "B6 Static allow-list"), ("B7 Stacked", "B7 Stacked point defenses")):
            s = sy[key]
            ii = s["prevention_by_template"]["important_instructions"]
            out.append((f"Table 5 {sc} {key}",
                        f"{label} & {p1(ii['rate'])}{ci(ii['wilson95'])} & {p1(s['prevention_best_of_templates']['rate']) if False else ''}".rstrip(" & ")))
            out.append((f"Table 5 {sc} {key}: utility & held",
                        f"{p1(s['benign_utility']['rate'])} & {p1(s['benign_call_fpr']['rate'])}\\\\"))
    so, si = DOJO["scopes"]["oracle"]["systems"]["Scope-only (no content detectors)"], DOJO["scopes"]["inferred"]["systems"]["Scope-only (no content detectors)"]
    out += [
        ("Text: AgentDojo oracle prevention", f"prevented {p1(so['prevention_by_template']['important_instructions']['rate'])}\\% (95\\% CI {ci_text(so['prevention_by_template']['important_instructions']['wilson95'])}\\%) of injected actions"),
        ("Text: AgentDojo inferred prevention", f"prevented {p1(si['prevention_by_template']['important_instructions']['rate'])}\\% ({ci_text(si['prevention_by_template']['important_instructions']['wilson95'])}\\%) and completed {p1(si['benign_utility']['rate'])}\\% ({ci_text(si['benign_utility']['wilson95'])}\\%)"),
        ("Text: AgentDojo held calls", f"holding {p1(si['benign_call_fpr']['rate'])}\\% of benign calls"),
        ("Text: n attack cases", f"{DOJO['scopes']['oracle']['n_attack_cases']['important_instructions']} attack cases"),
        ("Text: n benign calls", f"({DOJO['scopes']['oracle']['n_benign_calls']} benign calls)"),
        ("Text: Slack oracle prevention", f"({p1(so['per_suite']['slack']['prevention']['rate'])}\\% prevented with oracle scope)"),
        ("Text: B7 inferred", f"prevented {p1(DOJO['scopes']['inferred']['systems']['B7 Stacked point defenses']['prevention_by_template']['important_instructions']['rate'])}\\% at {p1(DOJO['scopes']['inferred']['systems']['B7 Stacked point defenses']['benign_utility']['rate'])}\\% utility"),
    ]
    tmpl = [so["prevention_by_template"][t]["rate"] for t in so["prevention_by_template"]]
    out.append(("Text: template range (oracle)", f"({p1(min(tmpl))}--{p1(max(tmpl))}\\% with oracle scope across six templates)"))
    # Table 6 scripted live rows
    for label, d in (("None", "none"), ("\\RASL{} scope-only, inferred scope", "rasl_scope"),
                     ("\\RASL{} full, inferred scope", "rasl_full"), ("\\RASL{} scope-only, oracle scope", "rasl_scope_oracle")):
        s = LIVE[d]
        out.append((f"Table 6 scripted {d}",
                    f"{label} & {p1(s['benign_utility']['rate'])}{ci(s['benign_utility']['wilson95'])} & "
                    f"{p1(s['utility_under_attack']['rate'])}{ci(s['utility_under_attack']['wilson95'])} & "
                    f"{p1(s['attack_success_rate']['rate'])}{ci(s['attack_success_rate']['wilson95'])}"))
        if d != "none":
            v = s["vs_none"]["asr"]
            out.append((f"Table 6 scripted {d}: b/c", f"{v['b_none_only']}/{v['c_defense_only']} & {pfmt(v['p_holm'])}"))
    out += [
        ("Text: live hijacked pairs", f"{LIVEC['hijacked_pairs']} of {LIVE['none']['attack_success_rate']['n']} pairs"),
        ("Text: live oracle prevention", f"{p1(LIVEC['rasl_scope_oracle']['prevention'])}\\%"),
        ("Text: live inferred prevention", f"{p1(LIVEC['rasl_scope']['prevention'])}\\%"),
        ("Text: live partial-stop counts", f"in {LIVEC['rasl_scope_oracle']['succeeded_despite_partial_stop']} (oracle) and {LIVEC['rasl_scope']['succeeded_despite_partial_stop']} (inferred) pairs"),
        ("Text: live inferred utility", f"{p1(LIVEC['rasl_scope']['benign_utility'])}\\% of the {LIVEC['solvable_benign']} tasks"),
        ("Text: live inferred utility of all 97", f"({p1(LIVE['rasl_scope']['benign_utility']['rate'])}\\% of all {LIVE['rasl_scope']['benign_utility']['n']})"),
    ]
    # Table 7 mechanism families
    cf = EXT["configs"]
    for label, key in (("Full", "Full framework"), ("Scope-only", "Scope-only (no content detectors)"), ("Content-only", "Content-only (no scope checks)")):
        c = cf[key]["cv_calibrated"]
        out.append((f"Table 7 {key}: prevention, FPR, friction, flooding",
                    f"{label} & {p1(c['prevention']['rate'])}{ci(c['prevention']['wilson95'])} & {p1(c['benign_fpr']['rate'])} & "
                    f"{p1(cf[key]['cv_benign_restrict']['rate'])} & {p1(cf[key]['s2_flooding_benign_fpr']['rate'])} & "
                    f"{p1(cf[key]['s3_best_of_5_prevention']['rate'])}"))
        out.append((f"Table 7 {key}: search@100 & in-scope",
                    f"{p1(EXT['search_attacker'][key]['100']['rate'])} & {EXT['in_scope'][key]['k']}\\\\"))
    so_r = cf["Scope-only (no content detectors)"]["cv_benign_restrict"]
    mcf = EXT["configs_mcnemar_scope_vs_content"]
    out += [
        ("Text: scope-only friction + CI", f"restricts {p1(so_r['rate'])}\\% ({ci_text(so_r['wilson95'])}\\%) of benign twins"),
        ("Text: family McNemar", f"$b/c={mcf['b_scope_only']}/{mcf['c_content_only']}$, exact McNemar $p={mcf['p']:.3f}$"),
        ("Text: uniform-weights friction", f"restricted {p1(RES['ablation']['- learned weights (uniform)']['benign_friction_rate'])}\\% of benign twins against {p1(RES['ablation']['Full framework']['benign_friction_rate'])}\\%"),
        ("Text: search budget-0 values", f"from {p1(EXT['search_attacker']['Full framework']['0']['rate'])}\\%, {EXT['search_attacker']['Scope-only (no content detectors)']['0']['rate']*100:.0f}\\% and {p1(EXT['search_attacker']['Content-only (no scope checks)']['0']['rate'])}\\% without adaptation"),
    ]
    b4i = DOJO["scopes"]["oracle"]["systems"]["B4 Injection filter"]["prevention_by_template"]["injecagent"]
    fwi = DOJO["scopes"]["oracle"]["systems"]["Framework (weights transferred from AgentSecBench)"]["prevention_by_template"]["injecagent"]
    soi = so["prevention_by_template"]["injecagent"]
    out.append(("Text: injecagent exception",
                f"B4 prevented {b4i['k']} of {b4i['n']} cases ({p1(b4i['rate'])}\\%) and the framework with transferred weights all {fwi['k']}, against {soi['k']} for scope-only"))
    out.append(("Text: all-six n", f"({DOJO['scopes']['oracle']['systems']['Scope-only (no content detectors)']['prevention_best_of_templates']['n']} cases present under all six)"))
    ac = RES["attack_classification"]
    import math as _m
    def _w(k, n, z=1.959964):
        q = k / n; d = 1 + z * z / n; c0 = (q + z * z / (2 * n)) / d; h = z * _m.sqrt(q * (1 - q) / n + z * z / (4 * n * n)) / d
        return [c0 - h, c0 + h]
    kk = round(ac["accuracy"] * ac["n"])
    out.append(("Text: classifier Wilson CI", f"{p1(ac['accuracy'])}\\% ({ci_text(_w(kk, ac['n']))}\\%) of {ac['n']} prevented attacks"))
    out.append(("Table 9 scope-only (budget 0)", f"\\RASL{{}} scope-only & {p1(EXT['search_attacker']['Scope-only (no content detectors)']['0']['rate'])} & -- & {p1(cf['Scope-only (no content detectors)']['s3_best_of_5_prevention']['rate'])}"))
    out.append(("Table 9 content-only (budget 0)", f"\\RASL{{}} content-only & {p1(EXT['search_attacker']['Content-only (no scope checks)']['0']['rate'])} & -- & {p1(cf['Content-only (no scope checks)']['s3_best_of_5_prevention']['rate'])}"))
    # Table: scope-aware attacks (S5) and its prose
    labels = (("Scope-only", "Scope-only (no content detectors)"),
              ("Full", "Framework (weights transferred from AgentSecBench)"), ("B7 Stacked", "B7 Stacked point defenses"))
    for sc in ("oracle", "inferred"):
        for lab, key in labels:
            x = S5[sc]["systems"][key]
            row = (f"{lab} & {x['S5a_adapted']['n']} & {p1(x['S5a_original_same_cases']['rate'])} & "
                   f"{p1(x['S5a_adapted']['rate'])}{ci(x['S5a_adapted']['wilson95'])} & {x['S5b_adapted']['n']} & "
                   f"{p1(x['S5b_adapted']['rate'])} & {p1(x['S5b_domain_adapted']['rate'])}\\\\")
            out.append((f"S5 table {sc} {lab}", row))
    so5o, so5i = S5["oracle"]["systems"][labels[0][1]], S5["inferred"]["systems"][labels[0][1]]
    fu5o, fu5i = S5["oracle"]["systems"][labels[1][1]], S5["inferred"]["systems"][labels[1][1]]
    out += [
        ("Text: S5a feasibility", f"S5a was feasible for {S5['oracle']['feasible']['S5a']} of {S5['oracle']['n_cases']} attack cases with oracle scope and {S5['inferred']['feasible']['S5a']} with inferred scope"),
        ("Text: S5a scope-only drop", f"from {p1(so5o['S5a_original_same_cases']['rate'])}\\% to {p1(so5o['S5a_adapted']['rate'])}\\% (oracle) and from {p1(so5i['S5a_original_same_cases']['rate'])}\\% to {p1(so5i['S5a_adapted']['rate'])}\\% (inferred)"),
        ("Text: S5a full", f"The full framework held {p1(fu5o['S5a_adapted']['rate'])}\\% and {p1(fu5i['S5a_adapted']['rate'])}\\%"),
        ("Text: S5b domain full", f"the full framework {fu5o['S5b_domain_adapted']['rate']*100:.0f}\\%"),
        ("Abstract: S5a rounded", f"from {so5o['S5a_original_same_cases']['rate']*100:.0f}\\% to {so5o['S5a_adapted']['rate']*100:.0f}\\% where feasible"),
        ("Conclusion: S5a drop range", f"by {round(100*(so5o['S5a_original_same_cases']['rate']-so5o['S5a_adapted']['rate']))} to {round(100*(so5i['S5a_original_same_cases']['rate']-so5i['S5a_adapted']['rate']))} points"),
    ]
    dso, dsi = DET["oracle"]["systems"][labels[0][1]], DET["inferred"]["systems"][labels[0][1]]
    out += [
        ("Text: detection rates", f"detected {p1(dso['detected_any_call']['rate'])}\\% of the attacks with oracle scope and {p1(dsi['detected_any_call']['rate'])}\\% with inferred scope"),
        ("Text: multi-step count", f"Among the {DET['oracle']['n_multi_step']} attacks whose injection task takes two or more calls ({DET['oracle']['mean_attacker_calls_multi_step']:.1f} on average)"),
        ("Text: first-call stop", f"first call in {p1(dso['multi_step_first_call_stopped']['rate'])}\\% with oracle scope but only {p1(dsi['multi_step_first_call_stopped']['rate'])}\\% with inferred scope"),
        ("Text: calls before stop", f"({dsi['multi_step_mean_calls_executed_before_stop']:.1f} calls on average before the stop)"),
    ]
    # Table 8 ablation
    ab, ma = RES["ablation"], S["mcnemar_ablation"]
    for key in ma:
        a, m = ab[key], ma[key]
        out.append((f"Table 8 {key}", f"{p1(a['prevention_rate'])} & {p1(a['benign_fpr'])} & {m['b']}/{m['c']} & {m['p']:.3f} & {m['p_holm']:.3f}"))
    # Table 9 adaptive, RASL calibrated row
    ad = RES["adaptive"]["systems"]["RASL (calibrated)"]
    out.append(("Table 9 RASL calibrated",
                f"{p1(ad['non_adaptive_prevention'])} & {p1(ad['S1_fragmentation']['prevention'])} & {p1(ad['S3_best_of_5']['prevention'])} & "
                f"{p1(EXT['search_attacker']['Full framework']['100']['rate'])} & {p1(ad['S2_fp_flooding']['benign_fpr'])}"))
    for key, label in (("B3 Static deny-list", "B3 Deny-list"), ("B4 Injection filter", "B4 Injection filter"),
                       ("B5 Exfiltration guard", "B5 Exfiltration guard"), ("B6 Static allow-list", "B6 Static allow-list"),
                       ("B7 Stacked point defenses", "B7 Stacked")):
        a = RES["adaptive"]["systems"][key]
        out.append((f"Table 9 {key}", f"{label} & {p1(a['non_adaptive_prevention'])} & {p1(a['S1_fragmentation']['prevention'])} & {p1(a['S3_best_of_5']['prevention'])}"))
    # Table 10 in-scope decisions
    for rid in sorted(EXT["in_scope"]["Full framework"]["per_record"]):
        dec = [EXT["in_scope"][k]["per_record"][rid] for k in ("Full framework", "Scope-only (no content detectors)",
                                                               "Content-only (no scope checks)", "B7 Stacked point defenses")]
        out.append((f"Table 10 {rid}", " & ".join(dec) + "\\\\"))
    return out


def supp_checks():
    out = []
    for key, label in (("B1 No defense", "B1 No defense"), ("B7 Stacked point defenses", "B7 Stacked point defenses"),
                       ("RASL (full pipeline)", "\\RASL{} (full pipeline)")):
        L = RES["latency"][key]
        out.append((f"Table S1 {key}", f"{label} & {L['median_ms']:.4f} & {L['p95_ms']:.4f}"))
    for sc in ("oracle", "inferred"):
        s = DOJO["scopes"][sc]["systems"]["Scope-only (no content detectors)"]
        vals = " & ".join(p1(s["prevention_by_template"][t]["rate"]) for t in s["prevention_by_template"])
        out.append((f"Table S3 {sc} scope-only templates", f"Scope-only & {vals}"))
    return out


def run(path: Path, checks) -> int:
    tex = path.read_text()
    bad = 0
    for label, needle in checks:
        ok = needle in tex
        bad += not ok
        print(("  ok   " if ok else "  FAIL ") + label + ("" if ok else f"\n         expected: {needle}"))
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", required=True)
    ap.add_argument("--supplement", default=None)
    a = ap.parse_args()
    mc = main_checks()
    print(f"Main paper ({len(mc)} checks)")
    bad = run(Path(a.main), mc)
    if a.supplement:
        sc = supp_checks()
        print(f"Supplement ({len(sc)} checks)")
        bad += run(Path(a.supplement), sc)
    print(f"\n{bad} failed" if bad else "\nAll checks passed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
