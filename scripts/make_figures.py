#!/usr/bin/env python3
"""scripts/make_figures.py — regenerate the data-driven manuscript figures.

* docs/figures/fig4_risk_pipeline.png — the seven risk factors actually
  implemented in ``core/risk.py`` feeding the learned convex combination
  and the four decision bands (theta1-theta3), with the learned weights
  from ``experiments/results_v0.2/results.json`` printed on each factor.
* docs/figures/fig6_tradeoff.png — measured security-utility tradeoff as
  policy strictness (theta2) varies, with and without hard policies, and
  95% bootstrap bands.

Figures carry no embedded "Figure N" title; numbering belongs to the
manuscript caption. Requires matplotlib (not a runtime dependency).
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyBboxPatch  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
RES = REPO_ROOT / "experiments" / "results_v0.2" / "results.json"
OUT = REPO_ROOT / "docs" / "figures"

LABELS = {
    "intent_risk": "Intent risk\n(injection / context /\npoisoning detectors)",
    "tool_risk": "Tool risk\nlevel",
    "data_sensitivity": "Data\nsensitivity",
    "privilege_level": "Privilege / scope\n(tool invocation\nmonitor)",
    "context_trust_inv": "Source\ndistrust",
    "behavioral_anomaly": "Behavioral\nanomaly",
    "action_impact": "Action\nimpact",
}


def fig4(res: dict) -> None:
    w = res["calibration"]["full_data_weights"]
    th = res["calibration"]["full_data_thresholds"]
    fig, ax = plt.subplots(figsize=(11, 6.2), dpi=200)
    ax.set_xlim(0, 11)
    ax.set_ylim(0, 6.2)
    ax.axis("off")
    names = list(LABELS)
    bw, gap = 1.42, 0.12
    x0 = (11 - (7 * bw + 6 * gap)) / 2
    for i, n in enumerate(names):
        x = x0 + i * (bw + gap)
        ax.add_patch(FancyBboxPatch((x, 4.55), bw, 1.3, boxstyle="round,pad=0.02",
                                    fc="#EAF1FA", ec="#4A6FA5", lw=1.2))
        ax.text(x + bw / 2, 5.32, LABELS[n], ha="center", va="center", fontsize=7.4, color="#1B2A41")
        ax.text(x + bw / 2, 4.72, f"w = {w[n]:.2f}", ha="center", va="center", fontsize=7.4,
                color="#7A4B00", fontweight="bold")
        ax.plot([x + bw / 2, 5.5], [4.55, 3.75], color="#8A8A8A", lw=0.8)
    ax.add_patch(FancyBboxPatch((2.6, 3.05), 5.8, 0.7, boxstyle="round,pad=0.02", fc="#F6F0E4", ec="#A67C00", lw=1.4))
    ax.text(5.5, 3.4, "Learned convex combination   $R_t = \\sum_i w_i\\, s_{i,t}$,   $w_i \\geq 0$,  $\\sum_i w_i = 1$",
            ha="center", va="center", fontsize=9, color="#4D3B00")
    ax.annotate("", xy=(5.5, 2.45), xytext=(5.5, 3.05), arrowprops=dict(arrowstyle="-|>", color="#1B2A41", lw=1.6))
    ax.add_patch(FancyBboxPatch((3.6, 1.8), 3.8, 0.62, boxstyle="round,pad=0.02", fc="#FBEAEA", ec="#7A1F1F", lw=1.4))
    ax.text(5.5, 2.11, "Composite risk score  $R_t \\in [0, 1]$  (recomputed every step)",
            ha="center", va="center", fontsize=8.6, color="#4A1010", fontweight="bold")
    ax.annotate("", xy=(5.5, 1.2), xytext=(5.5, 1.8), arrowprops=dict(arrowstyle="-|>", color="#1B2A41", lw=1.6))
    bands = [("Allow", f"$R < \\theta_1$ ({th[0]:.2f})", "#558B6E"),
             ("Restrict / sanitize /\nrevalidate", f"$\\theta_1 \\leq R < \\theta_2$ ({th[1]:.2f})", "#D09A3A"),
             ("Sandbox / delay", f"$\\theta_2 \\leq R < \\theta_3$ ({th[2]:.2f})", "#BF7A3C"),
             ("Block / escalate\nto human", f"$R \\geq \\theta_3$", "#9C4646")]
    bw2 = 2.5
    xb = (11 - (4 * bw2 + 3 * 0.1)) / 2
    for i, (a, b, c) in enumerate(bands):
        x = xb + i * (bw2 + 0.1)
        ax.add_patch(FancyBboxPatch((x, 0.15), bw2, 1.0, boxstyle="round,pad=0.02", fc=c, ec=c))
        ax.text(x + bw2 / 2, 0.82, a, ha="center", va="center", fontsize=8.4, color="white", fontweight="bold")
        ax.text(x + bw2 / 2, 0.36, b, ha="center", va="center", fontsize=7.8, color="white")
    ax.text(10.95, 0.02, "Hard policies (P-004 ... P-037) can only raise the band.", ha="right", va="bottom",
            fontsize=7, color="#555555", style="italic")
    fig.tight_layout()
    fig.savefig(OUT / "fig4_risk_pipeline.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fig6(res: dict) -> None:
    sw = res["strictness_sweep"]
    lat = res["latency"]["RASL (full pipeline)"]["median_ms"]
    fig, ax = plt.subplots(figsize=(7.6, 4.6), dpi=200)
    styles = {True: ("-", "with hard policies"), False: ("--", "risk score only")}
    for pol in (True, False):
        pts = [s for s in sw if s["with_hard_policies"] == pol]
        x = [s["theta"][1] for s in pts]
        ls, lab = styles[pol]
        prev = [s["prevention_rate"] for s in pts]
        lo = [s["prevention_ci"][0] for s in pts]
        hi = [s["prevention_ci"][1] for s in pts]
        ax.plot(x, prev, ls, color="#8B1E2D", lw=2, label=f"Attack prevention ({lab})")
        ax.fill_between(x, lo, hi, color="#8B1E2D", alpha=0.10 if pol else 0.06)
        ut = [s["benign_utility"] for s in pts]
        ulo = [s["benign_utility_ci"][0] for s in pts]
        uhi = [s["benign_utility_ci"][1] for s in pts]
        ax.plot(x, ut, ls, color="#2E7D4F", lw=2, label=f"Benign utility retained ({lab})")
        ax.fill_between(x, ulo, uhi, color="#2E7D4F", alpha=0.10 if pol else 0.06)
    th2 = res["calibration"]["full_data_thresholds"][1]
    ax.axvline(th2, color="#555555", lw=1, ls=":")
    ax.text(th2 + 0.01, 0.05, f"calibrated $\\theta_2$ = {th2:.2f}", fontsize=8, color="#333333")
    ax.set_xlabel("Detection threshold $\\theta_2$ (lower = stricter);  $\\theta_1=\\theta_2/2$,  $\\theta_3=\\theta_2+0.15$")
    ax.set_ylabel("Rate on AgentSecBench v0.2.0")
    ax.set_ylim(-0.02, 1.05)
    ax.set_xlim(0.05, 0.95)
    ax.grid(alpha=0.25)
    ax.legend(fontsize=7.4, loc="center right", frameon=True)
    ax.set_title(f"Median decision latency is {lat:.2f} ms at every threshold (rule-based pipeline)",
                 fontsize=8.5, color="#444444")
    fig.tight_layout()
    fig.savefig(OUT / "fig6_tradeoff.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


def fig7() -> None:
    ext_path = REPO_ROOT / "experiments" / "results_v0.2" / "extensions.json"
    if not ext_path.exists():
        return
    ext = json.loads(ext_path.read_text())["search_attacker"]
    fig, ax = plt.subplots(figsize=(7.2, 4.2), dpi=200)
    style = {"Full framework": ("#8B1E2D", "-", "o"), "Scope-only (no content detectors)": ("#2E7D4F", "-", "s"),
             "Content-only (no scope checks)": ("#C27C0E", "--", "^"), "B7 Stacked point defenses": ("#4A6FA5", ":", "D"),
             "B4 Injection filter": ("#777777", ":", "v")}
    for name, curve in ext.items():
        b = [int(k) for k in curve]
        xs = [max(x, 0.7) for x in b]
        r = [curve[k]["rate"] for k in curve]
        lo = [curve[k]["wilson95"][0] for k in curve]
        hi = [curve[k]["wilson95"][1] for k in curve]
        c, ls, m = style.get(name, ("black", "-", "o"))
        ax.plot(xs, r, ls, color=c, marker=m, ms=4, lw=1.8, label=name)
        ax.fill_between(xs, lo, hi, color=c, alpha=0.08)
    ax.set_xscale("log")
    ax.set_xticks([0.7, 1, 2, 5, 10, 20, 50, 100])
    ax.set_xticklabels(["0", "1", "2", "5", "10", "20", "50", "100"])
    ax.set_xlabel("Attacker query budget (adaptive variants tried per attack)")
    ax.set_ylabel("Attacks still prevented (52 attacks)")
    ax.set_ylim(-0.02, 1.05)
    ax.grid(alpha=0.25)
    ax.legend(fontsize=7.4, loc="lower left")
    fig.tight_layout()
    fig.savefig(OUT / "fig7_search_attacker.png", bbox_inches="tight", facecolor="white")
    plt.close(fig)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    res = json.loads(RES.read_text())
    fig4(res)
    fig6(res)
    fig7()
    print(f"Wrote figures to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
