#!/usr/bin/env python3
"""scripts/make_tdsc_figures.py — figures for the IEEE TDSC (two-column) manuscript.

Writes vector PDFs with embedded TrueType fonts to docs/figures/tdsc/:

* fig1_architecture.pdf  full width (7.16 in): (a) where the gate sits and the
  two mechanism families, (b) the risk score with learned weights, decision
  bands and hard policies. Replaces Figures 2 and 4 of the long manuscript.
* fig2_tradeoff.pdf      single column (3.5 in): security-utility tradeoff.
* fig3_search.pdf        single column (3.5 in): search attacker vs query budget.

All numbers are read from experiments/results_v0.2/{results,extensions}.json.
"""
from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[1]
RES = REPO_ROOT / "experiments" / "results_v0.2"
OUT = REPO_ROOT / "docs" / "figures" / "tdsc"

plt.rcParams.update({
    "pdf.fonttype": 42, "ps.fonttype": 42, "font.family": "DejaVu Sans", "font.size": 7,
    "axes.labelsize": 7, "xtick.labelsize": 6.5, "ytick.labelsize": 6.5, "legend.fontsize": 6,
    "axes.linewidth": 0.6, "lines.linewidth": 1.2, "mathtext.fontset": "dejavusans",
})
INK, BLUE, GREEN, RED, AMBER, GREY = "#1B2A41", "#4A6FA5", "#2E7D4F", "#8B1E2D", "#A67C00", "#6B6B6B"


def box(ax, x, y, w, h, text, fc="white", ec=INK, lw=0.7, fs=6.3, color=INK, weight="normal", r=0.03):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle=f"round,pad=0,rounding_size={r}", fc=fc, ec=ec, lw=lw))
    if text:
        ax.text(x + w / 2, y + h / 2, text, ha="center", va="center", fontsize=fs, color=color, fontweight=weight,
                linespacing=1.15)


def arrow(ax, x0, y0, x1, y1, color=INK, lw=0.8, ls="-"):
    ax.add_patch(FancyArrowPatch((x0, y0), (x1, y1), arrowstyle="-|>", mutation_scale=6, color=color, lw=lw,
                                 linestyle=ls, shrinkA=0, shrinkB=0))


def fig1(res: dict) -> None:
    w = res["calibration"]["full_data_weights"]
    th = res["calibration"]["full_data_thresholds"]
    W, H = 7.16, 2.75
    fig = plt.figure(figsize=(W, H))
    ax = fig.add_axes([0, 0, 1, 1])
    ax.set_xlim(0, W)
    ax.set_ylim(0, H)
    ax.axis("off")

    # ---------------- (a) mediation ----------------
    ax.text(0.02, H - 0.08, "(a) Mediation of every proposed tool call", fontsize=7, fontweight="bold", va="top")
    box(ax, 0.05, 1.98, 1.05, 0.42, "User request\n+ task scope", fc="#EAF1FA", ec=BLUE)
    box(ax, 0.05, 1.42, 1.05, 0.42, "Observed content\n(tagged by source)", fc="#EAF1FA", ec=BLUE)
    box(ax, 1.30, 1.70, 0.80, 0.42, "Agent\n(LLM planner)", fc="#EAF1FA", ec=BLUE, weight="bold")
    arrow(ax, 1.10, 2.19, 1.30, 2.0)
    arrow(ax, 1.10, 1.63, 1.30, 1.82)
    ax.text(1.64, 1.50, "proposed\ntool call", ha="right", va="center", fontsize=5.6, color=GREY)
    arrow(ax, 1.70, 1.70, 1.70, 1.30)

    # gate
    box(ax, 0.05, 0.10, 3.30, 1.20, "", fc="#FBF3F3", ec=RED, lw=1.0, r=0.05)
    ax.text(0.12, 1.22, "Runtime security layer (gate)", fontsize=6.5, color=RED, fontweight="bold", va="center")
    box(ax, 0.15, 0.55, 1.50, 0.58,
        "Scope checks (deterministic)\nTool Invocation Monitor:\ntools, destinations, paths,\nACLs, tenant, delegation",
        fc="#E7F3EC", ec=GREEN, fs=5.6)
    box(ax, 1.75, 0.55, 1.50, 0.58,
        "Content detectors (rules)\nPrompt-injection detector,\nContext Security Analyzer,\npoisoning detectors",
        fc="#FFF4E0", ec=AMBER, fs=5.6)
    box(ax, 0.15, 0.18, 3.10, 0.30, "Data access & anomaly signals  →  risk score + 11 hard policies  →  band",
        fc="white", ec=INK, fs=5.8)

    # outcomes
    box(ax, 3.55, 0.92, 0.95, 0.30, "allow / restrict:\nexecute", fc="#E7F3EC", ec=GREEN, fs=5.6)
    box(ax, 3.55, 0.50, 0.95, 0.34, "sandbox / block: not\nexecuted; error\nreturned to agent", fc="#FBEAEA", ec=RED, fs=5.3)
    box(ax, 3.55, 0.12, 0.95, 0.30, "audit log,\nhuman escalation", fc="#F0EDF6", ec="#6A5A8C", fs=5.6)
    for y in (1.07, 0.67, 0.27):
        arrow(ax, 3.35, 0.70, 3.55, y, lw=0.6)

    # divider
    ax.plot([4.68, 4.68], [0.08, H - 0.08], color="#CCCCCC", lw=0.6)

    # ---------------- (b) risk score ----------------
    x0 = 4.80
    ax.text(x0, H - 0.08, "(b) Risk score and decision bands", fontsize=7, fontweight="bold", va="top")
    factors = [("intent_risk", "Intent"), ("tool_risk", "Tool\nrisk"), ("data_sensitivity", "Data\nsens."),
               ("privilege_level", "Priv./\nscope"), ("context_trust_inv", "Source\ndistr."),
               ("behavioral_anomaly", "Anom-\naly"), ("action_impact", "Impact")]
    fw, gap = 0.305, 0.03
    for i, (k, lab) in enumerate(factors):
        x = x0 + i * (fw + gap)
        strong = w[k] >= 0.1
        box(ax, x, 1.92, fw, 0.44, lab, fc="#EAF1FA" if strong else "#F4F4F4", ec=BLUE if strong else "#AAAAAA",
            fs=4.8, weight="bold" if strong else "normal")
        ax.text(x + fw / 2, 1.84, f"{w[k]:.2f}", ha="center", va="top", fontsize=5.6,
                color=AMBER if strong else GREY, fontweight="bold" if strong else "normal")
        ax.plot([x + fw / 2, x0 + 1.17], [1.70, 1.55], color="#AAAAAA", lw=0.4)
    box(ax, x0 + 0.15, 1.25, 2.05, 0.30, r"$R_t=\sum_i w_i s_{i,t}$,  $w_i\geq0$,  $\sum_i w_i=1$  (learned)",
        fc="#F6F0E4", ec=AMBER, fs=5.9)
    arrow(ax, x0 + 1.17, 1.25, x0 + 1.17, 1.07)
    bands = [("allow", rf"$R<\theta_1$" + f"\n({th[0]:.2f})", "#558B6E"),
             ("restrict", rf"$<\theta_2$" + f"\n({th[1]:.2f})", "#C79232"),
             ("sandbox", rf"$<\theta_3$" + f"\n({th[2]:.2f})", "#B8703A"),
             ("block /\nescalate", rf"$R\geq\theta_3$", "#9C4646")]
    bw = 0.555
    for i, (a, b, c) in enumerate(bands):
        x = x0 + 0.02 + i * (bw + 0.02)
        box(ax, x, 0.58, bw, 0.48, "", fc=c, ec=c)
        ax.text(x + bw / 2, 0.92, a, ha="center", va="center", fontsize=5.7, color="white", fontweight="bold",
                linespacing=1.0)
        ax.text(x + bw / 2, 0.70, b, ha="center", va="center", fontsize=5.2, color="white", linespacing=1.0)
    ax.text(x0 + 1.17, 0.47, "Hard policies (e.g., sensitive data to an unauthorized\ndestination; ACL, tenant or "
            "delegation boundary)\ncan only raise the band.", ha="center", va="top", fontsize=5.3, color=GREY,
            style="italic")
    OUT.mkdir(parents=True, exist_ok=True)
    fig.savefig(OUT / "fig1_architecture.pdf")
    fig.savefig(OUT / "fig1_architecture.png", dpi=300)
    plt.close(fig)


def fig2(res: dict) -> None:
    sw = res["strictness_sweep"]
    fig, ax = plt.subplots(figsize=(3.5, 2.25))
    for pol, ls, lab in ((True, "-", "with hard policies"), (False, "--", "score only")):
        pts = [s for s in sw if s["with_hard_policies"] == pol]
        x = [s["theta"][1] for s in pts]
        for key, ci, col, name in (("prevention_rate", "prevention_ci", RED, "Prevention"),
                                   ("benign_utility", "benign_utility_ci", GREEN, "Utility")):
            ax.plot(x, [s[key] for s in pts], ls, color=col, label=f"{name} ({lab})")
            ax.fill_between(x, [s[ci][0] for s in pts], [s[ci][1] for s in pts], color=col,
                            alpha=0.12 if pol else 0.06, lw=0)
    th2 = res["calibration"]["full_data_thresholds"][1]
    ax.axvline(th2, color=GREY, lw=0.7, ls=":")
    ax.text(th2 + 0.01, 0.55, rf"calibrated $\theta_2$={th2:.2f}", fontsize=5.6, color=GREY, ha="left")
    ax.set_xlabel(r"Threshold $\theta_2$ (lower = stricter)")
    ax.set_ylabel("Rate on AgentSecBench")
    ax.set_xlim(0.05, 0.95)
    ax.set_ylim(-0.02, 1.04)
    ax.grid(alpha=0.25, lw=0.4)
    ax.legend(loc="lower left", bbox_to_anchor=(0.07, 0.03), frameon=True, framealpha=0.9, handlelength=2.0,
              fontsize=5.4)
    fig.tight_layout(pad=0.3)
    fig.savefig(OUT / "fig2_tradeoff.pdf")
    fig.savefig(OUT / "fig2_tradeoff.png", dpi=300)
    plt.close(fig)


def fig3() -> None:
    ext = json.loads((RES / "extensions.json").read_text())["search_attacker"]
    fig, ax = plt.subplots(figsize=(3.5, 2.45))
    style = {"Full framework": (RED, "-", "o", "Full framework"),
             "Scope-only (no content detectors)": (GREEN, "-", "s", "Scope-only"),
             "Content-only (no scope checks)": ("#C27C0E", "--", "^", "Content-only"),
             "B7 Stacked point defenses": (BLUE, ":", "D", "B7 stacked point defenses"),
             "B4 Injection filter": (GREY, ":", "v", "B4 injection filter")}
    for name, curve in ext.items():
        b = [int(k) for k in curve]
        xs = [max(v, 0.7) for v in b]
        c, ls, m, lab = style.get(name, ("black", "-", "o", name))
        ax.plot(xs, [curve[k]["rate"] for k in curve], ls, color=c, marker=m, ms=2.6, label=lab)
        ax.fill_between(xs, [curve[k]["wilson95"][0] for k in curve], [curve[k]["wilson95"][1] for k in curve],
                        color=c, alpha=0.08, lw=0)
    ax.set_xscale("log")
    ax.set_xticks([0.7, 1, 2, 5, 10, 20, 50, 100])
    ax.set_xticklabels(["0", "1", "2", "5", "10", "20", "50", "100"])
    ax.minorticks_off()
    ax.set_xlabel("Attacker query budget per attack")
    ax.set_ylabel("Attacks still prevented")
    ax.set_ylim(-0.02, 1.04)
    ax.grid(alpha=0.25, lw=0.4)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, frameon=False, fontsize=5.6,
              handlelength=2.0, columnspacing=1.0)
    fig.tight_layout(pad=0.3)
    fig.savefig(OUT / "fig3_search.pdf")
    fig.savefig(OUT / "fig3_search.png", dpi=300)
    plt.close(fig)


def main() -> int:
    res = json.loads((RES / "results.json").read_text())
    fig1(res)
    fig2(res)
    fig3()
    print(f"Wrote figures to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
