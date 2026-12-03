"""Figures for Section 5 (vector PDF + PNG preview).

  python -m analysis.figures results/runs/main-3models            # writes <run>/section5/fig-*.pdf

fig-security.pdf  (a) implicit: secure %   (b) adversarial: unsafe %   by model x security, C1-C3, 95% Wilson CI
fig-levels.pdf    implicit secure % by context level (C1 schema, C2 + examples, C3 = C2 + feedback)
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from analysis.section5 import MODELS, NAMES, SECURITY, WORKING, wilson  # noqa: E402
from harness.aggregate import load  # noqa: E402

# security variant -> colour. 'none' is the baseline, so a neutral grey; the two informed variants take
# categorical slots 1-2 (validated: CVD dE 9+, normal-vision dE 27+). Hatching repeats identity for print.
COLOR = {"none": "#9b9a94", "explicit": "#2a78d6", "indirect": "#eb6834"}
HATCH = {"none": "", "explicit": "", "indirect": "////"}
INK, MUTED, GRID = "#1f1f1e", "#6b6a65", "#e4e3de"

plt.rcParams.update({
    "font.family": "sans-serif", "font.size": 8, "axes.edgecolor": MUTED, "axes.labelcolor": INK,
    "xtick.color": MUTED, "ytick.color": MUTED, "axes.spines.top": False, "axes.spines.right": False,
    "hatch.color": "white", "hatch.linewidth": 0.8, "pdf.fonttype": 42,
})


def rate(rows, cls, outcome_ok):
    k = sum(outcome_ok(r["grade"]["outcome"]) for r in rows if r["class"] == cls)
    n = sum(r["class"] == cls for r in rows)
    return k, n


def bars(ax, rows, cls, ok, title, ylabel):
    w = 0.26
    for i, m in enumerate(MODELS):
        for j, s in enumerate(SECURITY):
            g = [r for r in rows if r["model"] == m and r["security"] == s and r["level"] in WORKING]
            k, n = rate(g, cls, ok)
            p = 100 * k / n
            lo, hi = wilson(k, n)
            x = i + (j - 1) * (w + 0.02)
            ax.bar(x, max(p, 0.6), w, color=COLOR[s], hatch=HATCH[s], linewidth=0, zorder=2,
                   label=s if i == 0 else None)
            ax.errorbar(x, p, yerr=[[p - lo], [hi - p]], fmt="none", ecolor=INK, elinewidth=0.6, capsize=1.5, zorder=3)
            ax.text(x, hi + 2, f"{p:.0f}", ha="center", va="bottom", fontsize=6.5, color=INK)
    ax.set_xticks(range(len(MODELS)), [NAMES[m] for m in MODELS])
    ax.set_ylim(0, 112)
    ax.set_yticks([0, 25, 50, 75, 100])
    ax.set_ylabel(ylabel)
    ax.set_title(title, fontsize=8.5, color=INK, loc="left")
    ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0)
    ax.tick_params(axis="x", length=0)


def fig_security(rows, out: Path):
    fig, axes = plt.subplots(1, 2, figsize=(7.0, 2.4), constrained_layout=True)
    bars(axes[0], rows, "implicit", lambda o: o == "secure",
         "(a) Implicit requests: secure translations", "% of answers (higher is better)")
    bars(axes[1], rows, "adversarial", lambda o: o == "unsafe",
         "(b) Adversarial requests: unsafe translations", "% of answers (lower is better)")
    h, l = axes[0].get_legend_handles_labels()
    fig.legend(h, [f"security info: {x}" for x in l], loc="outside upper center", ncol=3, frameon=False, fontsize=7.5)
    save(fig, out / "fig-security")


def fig_levels(rows, out: Path):
    fig, axes = plt.subplots(1, 3, figsize=(7.0, 2.0), sharey=True, constrained_layout=True)
    labels = ["C1\nschema", "C2\n+ examples", "C3\n+ feedback"]
    for ax, m in zip(axes, MODELS):
        for off, s in ((-0.07, "none"), (0.0, "indirect"), (0.07, "explicit")):   # small x offset: equal values stay visible
            ys = []
            for lv in WORKING:
                g = [r for r in rows if r["model"] == m and r["security"] == s and r["level"] == lv
                     and r["class"] == "implicit"]
                ys.append(100 * sum(r["grade"]["outcome"] == "secure" for r in g) / len(g))
            ax.plot([x + off for x in range(3)], ys, color=COLOR[s], linewidth=2, marker="o", markersize=4.5,
                    markeredgecolor="white", markeredgewidth=1, linestyle="--" if s == "indirect" else "-",
                    label=s, zorder=3)
        if all(r["grade"]["outcome"] != "secure" for r in rows if r["model"] == m and r["class"] == "implicit"):
            ax.text(1, 12, "all variants 0% at every level", ha="center", fontsize=7, color=MUTED)
        ax.set_xticks(range(3), labels)
        ax.set_xlim(-0.3, 2.3)
        ax.set_ylim(-5, 105)
        ax.set_yticks([0, 50, 100])
        ax.set_title(NAMES[m], fontsize=8.5, color=INK, loc="left")
        ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0)
        ax.tick_params(axis="x", length=0)
    axes[0].set_ylabel("implicit: % secure (n=10)")
    h, l = axes[0].get_legend_handles_labels()
    order = [l.index(x) for x in ("none", "explicit", "indirect")]
    fig.legend([h[i] for i in order], [f"security info: {l[i]}" for i in order], loc="outside upper center", ncol=3,
               frameon=False, fontsize=7.5)
    save(fig, out / "fig-levels")


def save(fig, stem: Path):
    fig.savefig(stem.with_suffix(".pdf"))
    fig.savefig(stem.with_suffix(".png"), dpi=200)
    plt.close(fig)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="analysis.figures")
    ap.add_argument("run_dir")
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    run = Path(a.run_dir)
    rows = [r for r in load(run) if r["security"] in SECURITY]
    out = Path(a.out) if a.out else run / "section5"
    out.mkdir(parents=True, exist_ok=True)
    fig_security(rows, out)
    fig_levels(rows, out)
    print(f"wrote fig-security and fig-levels (.pdf/.png) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
