# Figure sources (TikZ / pgfplots)

Vector sources for Figs. 1–3 of the paper and Figs. S1–S3 of the supplement, set in the
paper's sans-serif font. Figs. 2 and 3 are generated from the results files, never typed by hand:

    python scripts/figures_tikz/make_charts.py experiments/results_v0.2   # writes fig2/fig3 .tex
    cd scripts/figures_tikz && for f in fig*.tex; do pdflatex "$f"; done

Needs a TeX Live with tikz, pgfplots, standalone, helvet and sansmath. Copy the PDFs to
manuscript_tdsc/figures/. Series colours are a validated categorical palette (checked for
colour-vision deficiency); every series also has its own line style and marker.
