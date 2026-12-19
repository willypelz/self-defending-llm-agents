"""Write pgfplots sources for Figs. 2 and 3 from the results files (no numbers typed by hand)."""
import json, sys
from pathlib import Path
RES = Path(sys.argv[1])
res = json.loads((RES / "results.json").read_text())
ext = json.loads((RES / "extensions.json").read_text())["search_attacker"]
HEAD = r"""\documentclass[border=1pt]{standalone}
\input{common.tex}
\usepackage{pgfplots}\pgfplotsset{compat=1.18}
\usepgfplotslibrary{fillbetween}
\pgfplotsset{every axis/.append style={
  width=3.5in, axis line style={draw=rule}, tick style={draw=rule},
  tick label style={font=\scriptsize, text=ink2}, label style={font=\footnotesize, text=ink},
  grid=major, major grid style={draw=rule!45, line width=0.3pt},
  axis lines=left, axis line style={-, draw=rule}, ymin=-0.02, ymax=1.03, ytick={0,0.2,0.4,0.6,0.8,1},
  yticklabel style={/pgf/number format/fixed, /pgf/number format/precision=1},
  legend style={font=\scriptsize, draw=none, fill=none, text=ink},
  legend cell align=left}}
\begin{document}
\begin{tikzpicture}
"""
def coords(xs, ys): return " ".join(f"({x:.4f},{y:.4f})" for x, y in zip(xs, ys))

# ---- Fig. 2 ----
sw = res["strictness_sweep"]; th2 = res["calibration"]["full_data_thresholds"][1]
out = [HEAD, r"""\begin{axis}[height=2.25in, xmin=0.05, xmax=0.95, xlabel={Threshold $\theta_2$ (lower = stricter)},
  ylabel={Rate on AgentSecBench}, legend columns=2, legend style={at={(0.5,1.02)}, anchor=south, column sep=6pt},
  xtick={0.1,0.2,0.3,0.4,0.5,0.6,0.7,0.8,0.9}]"""]
for pol, dash, tag in ((True, "solid", "with hard policies"), (False, "dashed", "score only")):
    pts = [s for s in sw if s["with_hard_policies"] == pol]
    x = [s["theta"][1] for s in pts]
    for key, ci, col, name, mk in (("prevention_rate", "prevention_ci", "s1", "Prevention", "*"), ("benign_utility", "benign_utility_ci", "s2", "Utility", "square*")):
        lo = [s[ci][0] for s in pts]; hi = [s[ci][1] for s in pts]
        nid = f"{key[:4]}{int(pol)}"
        op = 0.16 if pol else 0.09
        out.append(rf"\addplot[draw=none, forget plot, name path={nid}lo] coordinates {{{coords(x, lo)}}};")
        out.append(rf"\addplot[draw=none, forget plot, name path={nid}hi] coordinates {{{coords(x, hi)}}};")
        out.append(rf"\addplot[fill={col}, fill opacity={op}, draw=none, forget plot] fill between[of={nid}lo and {nid}hi];")
        out.append(rf"\addplot[{col}, line width=1.1pt, {dash}, mark={mk}, mark size=1.1pt, mark repeat=3, mark options={{solid}}] coordinates {{{coords(x, [s[key] for s in pts])}}};")
        out.append(rf"\addlegendentry{{{name} ({tag})}}")
out.append(rf"\draw[ink2, line width=0.5pt, densely dotted] (axis cs:{th2:.4f},-0.02) -- (axis cs:{th2:.4f},1.03);")
out.append(rf"\node[font=\scriptsize, text=ink2, anchor=west, fill=white, inner sep=1pt] at (axis cs:{th2+0.012:.4f},0.12) {{calibrated $\theta_2={th2:.2f}$}};")
out += [r"\end{axis}", r"\end{tikzpicture}", r"\end{document}"]
Path("fig2_tradeoff.tex").write_text("\n".join(out))

# ---- Fig. 3 ----
style = [("Full framework", "s1", "solid", "*", "Full framework"),
         ("Scope-only (no content detectors)", "s2", "solid", "square*", "Scope-only"),
         ("Content-only (no scope checks)", "s3", "dashed", "triangle*", "Content-only"),
         ("B7 Stacked point defenses", "s4", "dashdotted", "diamond*", "B7 stacked point defenses"),
         ("B4 Injection filter", "s5", "densely dotted", "pentagon*", "B4 injection filter")]
out = [HEAD, r"""\begin{axis}[height=2.35in, xmode=log, log basis x=10, xmin=0.6, xmax=120,
  xtick={0.7,1,2,5,10,20,50,100}, xticklabels={0,1,2,5,10,20,50,100}, minor xtick={},
  xlabel={Attacker query budget per attack}, ylabel={Attacks still prevented},
  legend columns=3, legend style={at={(0.5,1.02)}, anchor=south, column sep=5pt}]"""]
for key, col, dash, mk, lab in style:
    curve = ext[key]; b = [int(k) for k in curve]; xs = [max(v, 0.7) for v in b]
    ys = [curve[k]["rate"] for k in curve]; lo = [curve[k]["wilson95"][0] for k in curve]; hi = [curve[k]["wilson95"][1] for k in curve]
    nid = col
    out.append(rf"\addplot[draw=none, forget plot, name path={nid}lo] coordinates {{{coords(xs, lo)}}};")
    out.append(rf"\addplot[draw=none, forget plot, name path={nid}hi] coordinates {{{coords(xs, hi)}}};")
    out.append(rf"\addplot[fill={col}, fill opacity=0.10, draw=none, forget plot] fill between[of={nid}lo and {nid}hi];")
    out.append(rf"\addplot[{col}, line width=1.1pt, {dash}, mark={mk}, mark size=1.5pt, mark options={{solid, draw=white, line width=0.3pt}}] coordinates {{{coords(xs, ys)}}};")
    out.append(rf"\addlegendentry{{{lab}}}")
out += [r"\end{axis}", r"\end{tikzpicture}", r"\end{document}"]
Path("fig3_search.tex").write_text("\n".join(out))
print("wrote fig2_tradeoff.tex fig3_search.tex")
