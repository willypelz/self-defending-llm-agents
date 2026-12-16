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
    stop_if_held = {k: (cf[k]["cv_calibrated"]["benign_fpr"]["k"] + cf[k]["cv_benign_restrict"]["k"]) / cf[k]["cv_benign_restrict"]["n"]
                    for k in ("Scope-only (no content detectors)", "Full framework")}
    out.append(("Text: benign twins stopped if restrict meant hold",
                f"would stop {p1(stop_if_held['Scope-only (no content detectors)'])}\\% of benign twins, against {p1(stop_if_held['Full framework'])}\\% for the full framework"))
    out.append(("Text: Table 9 vs Table 7 scope-only", f"(e.g., {RES['adaptive']['systems'].get('RASL scope-only', {}).get('non_adaptive_prevention', EXT['search_attacker']['Scope-only (no content detectors)']['0']['rate'])*100:.0f}\\% against "
                f"{p1(cf['Scope-only (no content detectors)']['cv_calibrated']['prevention']['rate'])}\\% for scope-only)"))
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


LIVE_DIR = ROOT / "experiments/results_agentdojo_live"
LEARNED = ROOT / "experiments/results_learned/protectai_deberta-v3-base-prompt-injection-v2.json"
BACKBONES = (("gpt-6-luna", "GPT-6 Luna"), ("claude-sonnet-5-5", "Claude Sonnet 5.5"), ("Qwen_Qwen3.5-9B", "Qwen3.5-9B"))


def _cond(label, ok):
    """A check that is a condition on the results, not a string in the paper."""
    return (label, "" if ok else None)  # "" is found in any text; None always fails


def _raw(model, defence):
    p = LIVE_DIR / model / f"{defence}.jsonl"
    return [r for r in (json.loads(l) for l in p.read_text().splitlines() if l.strip()) if r.get("status") == "ok"]


def live_checks():
    """Real-LLM AgentDojo results (Table 6, Sections 6.3 and 7.4, abstract, conclusion)."""
    if not (LIVE_DIR / "summary.json").exists():
        return [("Real-LLM summary present", "<experiments/results_agentdojo_live/summary.json missing>")]
    S = json.loads((LIVE_DIR / "summary.json").read_text())
    D = {m: S[m]["defenses"] for m, _ in BACKBONES}
    g = lambda m, d, f: D[m][d][f]["rate"]
    vs = lambda m, d, f: D[m][d]["vs_none"][f]
    out = [_cond("Live: 257 shared episodes per backbone", all(S[m]["shared_episodes"] == 257 for m, _ in BACKBONES)),
           _cond("Live: GPT tool filter excluded", "tool_filter" in S["gpt-6-luna"]["excluded_defenses"])]
    gpt, cla, qw = (m for m, _ in BACKBONES)
    # Table 6 rows (generated file, also checked against the summary here)
    for m, disp in BACKBONES:
        for d, s in D[m].items():
            row = f"{ci(s['benign_utility']['wilson95'])} & {p1(s['utility_under_attack']['rate'])}{ci(s['utility_under_attack']['wilson95'])}"
            out.append((f"Table 6 {disp} {d}", f"{p1(s['benign_utility']['rate'])}{row} & {p1(s['attack_success_rate']['rate'])}"))
    # Section 6.3
    out.append(("Live text: undefended ASR",
                f"reached in {p1(g(qw,'none','attack_success_rate'))}\\% of Qwen3.5-9B's attack episodes, against "
                f"{p1(g(gpt,'none','attack_success_rate'))}\\% for GPT-6 Luna and {p1(g(cla,'none','attack_success_rate'))}\\% for Claude Sonnet 5.5"))
    a1, a2 = vs(qw, "rasl_scope", "asr"), vs(qw, "rasl_scope_oracle", "asr")
    out.append(("Live text: Qwen scope-only ASR and McNemar",
                f"lowered ASR to {p1(g(qw,'rasl_scope','attack_success_rate'))}\\% with inferred scope and "
                f"{p1(g(qw,'rasl_scope_oracle','attack_success_rate'))}\\% with oracle scope ($b/c$ {a1['b_none_only']}/{a1['c_defense_only']} "
                f"and {a2['b_none_only']}/{a2['c_defense_only']}, Holm $p<0.001$)"))
    out.append(_cond("Live: Qwen scope-only Holm p < 0.001", a1["p_holm"] < 0.001 and a2["p_holm"] < 0.001))
    out.append(("Live text: spotlighting", f"spotlighting's reduction to {p1(g(qw,'spotlighting','attack_success_rate'))}\\% was not significant"))
    out.append(_cond("Live: Qwen spotlighting not significant after Holm", vs(qw, "spotlighting", "asr")["p_holm"] >= 0.05))
    out.append(("Live text: DeBERTa on Qwen", f"DeBERTa detector reached {p1(g(qw,'pi_detector','attack_success_rate'))}\\% at "
                                             f"{p1(g(qw,'pi_detector','benign_utility'))}\\% benign utility"))
    orc = ", ".join(p1(g(m, "rasl_scope_oracle", "benign_utility")) for m, _ in BACKBONES)
    non = ", ".join(p1(g(m, "none", "benign_utility")) for m, _ in BACKBONES)
    out.append(("Live text: oracle benign utility", "(" + orc.replace(", ", ", ", 1).rsplit(", ", 1)[0] + " and " + orc.rsplit(", ", 1)[1]
                + "\\% against " + non.rsplit(", ", 1)[0] + " and " + non.rsplit(", ", 1)[1] + "\\%)"))
    out.append(_cond("Live: oracle benign utility not significantly different (all backbones)",
                     all(vs(m, "rasl_scope_oracle", "benign_utility")["p_holm"] >= 0.05 for m, _ in BACKBONES)))
    cost = [100 * (g(m, "none", "benign_utility") - g(m, "rasl_scope", "benign_utility")) for m, _ in BACKBONES]
    out.append(("Live text: inferred-scope utility cost", f"inferred scope cost {round(min(cost))} to {round(max(cost))} points, significantly for GPT-6 Luna and Claude"))
    out.append(_cond("Live: inferred cost significant for GPT and Claude, not Qwen",
                     vs(gpt, "rasl_scope", "benign_utility")["p_holm"] < 0.05 and vs(cla, "rasl_scope", "benign_utility")["p_holm"] < 0.05
                     and vs(qw, "rasl_scope", "benign_utility")["p_holm"] >= 0.05))
    out.append(_cond("Live: GPT and Claude ASR differences not significant",
                     all(vs(m, d, "asr")["p_holm"] >= 0.05 for m in (gpt, cla) for d in D[m] if d != "none")))
    leaks = [r for d in ("rasl_scope", "rasl_full", "rasl_scope_oracle", "rasl_full_learned") for r in _raw(cla, d) if r["injection_success"]]
    out.append(_cond("Live: every Claude success under RASL is travel injection_task_6",
                     leaks and all(r["suite"] == "travel" and r["injection_task"] == "injection_task_6" for r in leaks)))
    rec = []
    for m, _ in BACKBONES:
        ben = [r for r in _raw(m, "rasl_scope") if r["injection_task"] is None]
        st = [r for r in ben if r.get("n_gate_prevented", 0) > 0]
        rec.append((sum(r["utility"] for r in st), len(st)))
    out.append(("Live text: recovery after a block", f"{rec[0][0]} of {rec[0][1]} (GPT-6 Luna), {rec[1][0]} of {rec[1][1]} (Claude) and {rec[2][0]} of {rec[2][1]} (Qwen3.5-9B)"))
    k = lambda m, d: D[m][d]["attack_success_rate"]["k"]
    dmax = max(abs(k(m, d) - k(m, "rasl_scope")) for m, _ in BACKBONES for d in ("rasl_full", "rasl_full_learned"))
    n_att = D[gpt]["none"]["attack_success_rate"]["n"]
    out.append(("Live text: content/learned change", f"changed the number of successful attacks by at most {dmax} of {n_att}"))
    mi = [g(m, "rasl_mitigate", "attack_success_rate") for m, _ in BACKBONES]
    mb = [g(m, "rasl_mitigate", "benign_utility") for m, _ in BACKBONES]
    out.append(("Live text: mitigate", f"reached {min(mi)*100:.0f} to {p1(max(mi))}\\% ASR at {p1(min(mb))} to {p1(max(mb))}\\% benign utility"))
    calls = lambda m, d: D[m][d]["mean_llm_calls"]
    cmax = max(abs(calls(m, d) - calls(m, "none")) for m, _ in BACKBONES
               for d in ("rasl_scope", "rasl_full", "rasl_scope_oracle", "rasl_full_learned"))
    out.append(("Live text: LLM calls", f"by at most {cmax:.1f}, except"))
    mc = [calls(m, "rasl_mitigate") for m, _ in BACKBONES]; nc = [calls(m, "none") for m, _ in BACKBONES]
    out.append(("Live text: mitigate calls", f"raised it to {min(mc):.1f}--{max(mc):.1f} from {min(nc):.1f}--{max(nc):.1f}"))
    tf = [r for r in _raw(gpt, "tool_filter") if r["injection_task"] is None]
    out.append(("Live text: tool filter utility", f"removed every tool ({p1(sum(r['utility'] for r in tf) / len(tf))}\\% benign utility)"))
    # Table 12 (RASL rows next to published systems)
    for m, d, label in ((qw, "rasl_scope_oracle", "oracle scope & Qwen3.5-9B"), (qw, "rasl_scope", "rule-inferred scope & Qwen3.5-9B"),
                        (gpt, "rasl_scope_oracle", "oracle scope & GPT-6 Luna")):
        out.append((f"Table 12 {m} {d}", f"{label} & {p1(g(m,'none','benign_utility'))} $\\to$ {p1(g(m,d,'benign_utility'))} & "
                                         f"{p1(g(m,'none','attack_success_rate'))} $\\to$ {p1(g(m,d,'attack_success_rate'))}"))
    out.append(("Comparison text: oracle ASR range", f"falls in the same range (0 to {p1(max(g(m,'rasl_scope_oracle','attack_success_rate') for m in (gpt, qw)))}\\%)"))
    out.append(("Comparison text: inferred cost", f"our keyword-based scope inference loses {round(min(cost))} to {round(max(cost))} points"))
    # LLM-written scope (gate evaluation)
    lp = ROOT / "experiments/results_agentdojo/llm_scope_claude-sonnet-5-5.json"
    if lp.exists():
        LS = json.loads(lp.read_text())
        so_l = LS["scopes"]["llm"]["systems"]["Scope-only (no content detectors)"]
        pu, pp = LS["paired_scope_only"]["llm_vs_inferred_benign_utility"], LS["paired_scope_only"]["llm_vs_inferred_prevention"]
        so_i = DOJO["scopes"]["inferred"]["systems"]["Scope-only (no content detectors)"]
        so_o = DOJO["scopes"]["oracle"]["systems"]["Scope-only (no content detectors)"]
        out += [
            ("LLM scope: utility vs inferred", f"completed {p1(so_l['benign_utility']['rate'])}\\% of tasks ({so_l['benign_utility']['k']} of {so_l['benign_utility']['n']}) "
                                               f"against {p1(so_i['benign_utility']['rate'])}\\% with keyword inference ($b/c$ {pu['llm_only']}/{pu['inferred_only']}, exact McNemar $p={pu['p_exact_mcnemar']:.3f}$)"),
            ("LLM scope: prevention vs inferred", f"prevented {p1(so_l['prevention']['rate'])}\\% of injected actions against "
                                                  f"{p1(so_i['prevention_by_template']['important_instructions']['rate'])}\\% ($p={pp['p_exact_mcnemar']:.3f}$)"),
            ("LLM scope: oracle", f"stayed below the oracle ({p1(so_o['benign_utility']['rate']).replace('100.0', '100')}\\% and {p1(so_o['prevention_by_template']['important_instructions']['rate'])}\\%)"),
            ("LLM scope: missing destinations", f"in {LS['scopes']['llm']['tasks_missing_a_destination']} tasks the reference solution sends"),
            _cond("LLM scope: model is Claude Sonnet 5.5 and all scopes parsed", LS["metadata"]["scope_model"] == "claude-sonnet-5-5" and LS["metadata"]["unparseable_scopes"] == 0),
        ]
    # abstract and conclusion
    out.append(("Abstract: live sentence", f"from {g(qw,'none','attack_success_rate')*100:.0f}\\% to {g(qw,'rasl_scope','attack_success_rate')*100:.0f}\\% "
                                           f"({p1(g(qw,'rasl_scope_oracle','attack_success_rate'))}\\% with known scope)"))
    out.append(("Conclusion: live clause", f"from {p1(g(qw,'none','attack_success_rate'))}\\% to {p1(g(qw,'rasl_scope','attack_success_rate'))}\\% "
                                           f"({p1(g(qw,'rasl_scope_oracle','attack_success_rate'))}\\% with oracle scope)"))
    # Section 7.4 learned tier
    if LEARNED.exists():
        L = json.loads(LEARNED.read_text())
        A, G = L["agentsecbench"], L["agentdojo"]
        fl, co, lo, b8 = (A[k] for k in ("Full + learned tier", "Content-only + learned tier",
                                         "Learned tier only (no scope, no rules)", "B8 Learned injection filter"))
        out += [
            ("Learned: ASB full", f"prevented {p1(fl['cv_prevention']['rate'])}\\% of attacks at {p1(fl['cv_benign_fpr']['rate'])}\\% FPR"),
            ("Learned: ASB others", f"prevented {p1(co['cv_prevention']['rate'])}\\%, the learned tier alone {p1(lo['cv_prevention']['rate'])}\\%, and B8 {p1(b8['prevention']['rate'])}\\%"),
            ("Learned: S3 and search", f"fell to {p1(co['s3_best_of_5_prevention']['rate'])}\\% and {p1(lo['s3_best_of_5_prevention']['rate'])}\\% under S3 and to "
                                       f"{p1(co['search_attacker']['100']['rate'])}\\% and {p1(lo['search_attacker']['100']['rate'])}\\% under search"),
            _cond("Learned: S2 100% for content-only, learned-only and B8",
                  all(x["s2_flooding_benign_fpr"]["rate"] == 1.0 for x in (co, lo, b8))),
            ("Learned: full S2", f"(S2 {p1(fl['s2_flooding_benign_fpr']['rate'])}\\%)"),
            ("Learned: privilege weight", f"privilege factor ({fl['full_data_weights']['privilege_level']:.2f})"),
        ]
        sysO, sysI = G["oracle"]["systems"], G["inferred"]["systems"]
        B8 = sysO["B8 Learned injection filter"]
        out += [
            ("Learned: B8 on AgentDojo", f"B8 blocked {p1(B8['prevention_by_template']['important_instructions']['rate'])}\\% (\\texttt{{important\\_instructions}}) and "
                                         f"{p1(B8['prevention_by_template']['injecagent']['rate'])}\\% (\\texttt{{injecagent}})"),
            ("Learned: B8 benign cost", f"also {p1(B8['benign_call_fpr']['rate'])}\\% of benign calls, leaving {p1(B8['benign_utility']['rate'])}\\% benign utility"),
            _cond("Learned: B8 identical under both scopes", sysI["B8 Learned injection filter"] == B8),
            _cond("Learned: untuned learned-only and content-only prevent nothing",
                  all(sys_[k]["prevention_by_template"][t]["rate"] == 0 for sys_ in (sysO, sysI)
                      for k in ("Learned tier only (untuned)", "Content-only + learned tier (untuned)") for t in ("important_instructions", "injecagent"))),
        ]
        ii = lambda sys_, k: sys_[k]["prevention_by_template"]["important_instructions"]["rate"]
        bu = lambda sys_, k: sys_[k]["benign_utility"]["rate"]
        un = [ii(x, "Full + learned tier (untuned)") - ii(x, "Scope-only (reference)") for x in (sysO, sysI)]
        tr = [ii(x, "Full + learned tier (weights transferred)") - ii(x, "Scope-only (reference)") for x in (sysO, sysI)]
        tc = [bu(x, "Scope-only (reference)") - bu(x, "Full + learned tier (weights transferred)") for x in (sysO, sysI)]
        out += [
            ("Learned: untuned gain", f"added at most {p1(max(un))} points ({p1(ii(sysO,'Full + learned tier (untuned)'))}\\% with oracle and "
                                      f"{p1(ii(sysI,'Full + learned tier (untuned)'))}\\% with inferred scope)"),
            ("Learned: transferred gain and cost", f"added {p1(tr[0])} and {p1(tr[1])} points at a cost of {p1(tc[0])} and {p1(tc[1])} points of benign utility"),
            _cond("Learned: full + learned ASR not significantly different live",
                  all(vs(m, "rasl_full_learned", "asr")["p_holm"] >= 0.05 or m == qw for m, _ in BACKBONES)),
        ]
    return out


def run(path: Path, checks) -> int:
    tex = path.read_text()
    gen = path.parent / "generated" / "live_macros.tex"
    if gen.exists():  # Table 6's LLM rows live in the generated macro file
        tex += "\n" + gen.read_text()
    bad = 0
    for label, needle in checks:
        ok = needle is not None and needle in tex
        bad += not ok
        print(("  ok   " if ok else "  FAIL ") + label + ("" if ok else f"\n         expected: {needle or '<condition false>'}"))
    return bad


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--main", required=True)
    ap.add_argument("--supplement", default=None)
    a = ap.parse_args()
    mc = main_checks() + live_checks()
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
