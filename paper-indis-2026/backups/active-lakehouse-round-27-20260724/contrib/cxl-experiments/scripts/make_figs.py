#!/usr/bin/env python3
# Regenerates the paper's data figures from the raw experiment CSVs — no
# hardcoded numbers; every bar/point/interval is computed from
# target/experiments/raw/ (early_contain.csv from target/experiments-out/).
#
#   fig_folds.pdf    — matched-verification throughput, 3 transports x 2 folds
#                      (Exp B, throughput.csv): equal conditions, the arms
#                      differ only in boundary copies.
#   fig_scaling.pdf  — multi-stream aggregate vs N, unpinned (scaling.csv) and
#                      pinned (validate_v7_pinned_scaling.csv), ideal-linear
#                      reference from the N=1 mean.
#   fig_contain.pdf  — stale-index replay containment (early_contain.csv).
import csv
import math
import os
import sys

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.environ.get("EXP_REPO") or os.path.abspath(os.path.join(HERE, "..", "..", ".."))
RAW = os.path.join(REPO, "target", "experiments", "raw")
OUTDIR = os.environ.get("FIG_OUT") or os.path.join(REPO, "paper", "figures")

T_CRIT = {29: 2.045, 30: 2.042, 39: 2.023, 40: 2.021}


def tcrit(df):
    if df in T_CRIT:
        return T_CRIT[df]
    # Wilson-Hilferty style approximation is overkill; linear fallback for the
    # df range this suite produces (>=20 everywhere).
    return 2.0 + 2.6 / max(df, 1)


def mean_ci(vals):
    n = len(vals)
    m = sum(vals) / n
    if n < 2:
        return m, 0.0
    var = sum((v - m) ** 2 for v in vals) / (n - 1)
    return m, tcrit(n - 1) * math.sqrt(var / n)


def read(name, base=None):
    path = os.path.join(base or RAW, name)
    with open(path) as f:
        return list(csv.DictReader(f))


def mibps(rows_bytes, rows_secs):
    return rows_bytes / rows_secs / 2**20


def fig_folds():
    rows = [r for r in read("throughput.csv") if r["warmup"] == "0"]
    by = {}
    for r in rows:
        by.setdefault(r["condition"], []).append(
            mibps(float(r["bytes"]), float(r["seconds"]))
        )
    folds = ["fnv", "crc32c"]
    arms = [("zerocopy", "zero-copy (in place)"),
            ("foldwindow", "staged window (2 copies)"),
            ("foldpipe", "verifying pipe (2 copies)"),
            ("foldsock", "verifying TCP (2 copies)")]
    width = 0.2
    fig, ax = plt.subplots(figsize=(4.4, 2.6))
    colors = ["#2b6cb0", "#68a06c", "#a0aec0", "#cbd5e0"]
    for ai, (arm, label) in enumerate(arms):
        xs, ms, es = [], [], []
        for fi, fold in enumerate(folds):
            vals = by.get(f"{arm}_{fold}")
            if not vals:
                continue
            m, ci = mean_ci(vals)
            xs.append(fi + (ai - 1.5) * width)
            ms.append(m)
            es.append(ci)
        bars = ax.bar(xs, ms, width=width * 0.92, yerr=es, capsize=2.5,
                      label=label, color=colors[ai], edgecolor="black",
                      linewidth=0.4, error_kw={"linewidth": 0.8})
        for x, m in zip(xs, ms):
            ax.annotate(f"{m:.0f}", (x, m), textcoords="offset points",
                        xytext=(0, 6), ha="center", fontsize=6.5)
    ax.set_xticks(range(len(folds)))
    ax.set_xticklabels(["byte-wise FNV fold", "hardware CRC32C fold"], fontsize=8)
    ax.set_ylabel("MiB/s (mean, 95% CI)", fontsize=8)
    ax.tick_params(axis="y", labelsize=7)
    ax.legend(fontsize=6.7, frameon=False, loc="upper left")
    ax.spines[["top", "right"]].set_visible(False)
    ax.margins(y=0.18)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTDIR, "fig_folds.pdf"))
    plt.close(fig)
    print("fig_folds.pdf written")


def fig_scaling():
    def agg(name, ncol="N"):
        per = {}
        for r in read(name):
            if r.get("warmup", "0") == "1":
                continue
            n = int(r[ncol])
            per.setdefault(n, []).append(
                mibps(float(r["total_bytes"]), float(r["seconds"]))
            )
        return {n: mean_ci(v) for n, v in sorted(per.items())}

    unp = agg("scaling.csv")
    pin = agg("validate_v7_pinned_scaling.csv")
    unp_crc = agg("scaling_crc32c.csv")
    pin_crc = agg("pinned_scaling_crc32c.csv")
    fig, ax = plt.subplots(figsize=(4.4, 2.7))
    for series, label, marker, color in (
        (unp, "unpinned, byte-wise fold", "o", "#2b6cb0"),
        (pin, "pinned, byte-wise fold", "s", "#c05621"),
        (unp_crc, "unpinned, CRC32C fold", "^", "#2c7a7b"),
        (pin_crc, "pinned, CRC32C fold", "D", "#6b46c1"),
    ):
        ns = list(series)
        ax.errorbar(ns, [series[n][0] for n in ns],
                    yerr=[series[n][1] for n in ns], marker=marker, ms=3.5,
                    lw=1.1, capsize=2.5, label=label, color=color)
    base = unp[min(unp)][0]
    ideal_ns = sorted(set(unp) | set(pin))
    ax.plot(ideal_ns, [base * n for n in ideal_ns], ls="--", lw=0.9,
            color="gray", label="ideal linear (from N=1)")
    ax.set_xscale("log", base=2)
    ax.set_xticks(ideal_ns)
    ax.set_xticklabels([str(n) for n in ideal_ns], fontsize=8)
    ax.set_xlabel("concurrent streams N (2N worker processes)", fontsize=8)
    ax.set_ylabel("aggregate MiB/s (mean, 95% CI)", fontsize=8)
    ax.tick_params(axis="y", labelsize=7)
    ax.legend(fontsize=6.7, frameon=False, loc="upper left")
    ax.spines[["top", "right"]].set_visible(False)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTDIR, "fig_scaling.pdf"))
    plt.close(fig)
    print("fig_scaling.pdf written")


def fig_contain():
    rows = read("early_contain.csv")
    m = {r["metric"]: (int(r["events"]), int(r["trials"])) for r in rows}
    bars = [
        ("bare (index, length)", m["poison_emitted_before_detection_bare"]),
        ("epoch gate", m["poison_emitted_before_detection_epoch"]),
        ("epoch gate,\nclean input", m["epoch_false_positive_clean"]),
    ]
    fig, ax = plt.subplots(figsize=(4.2, 2.4))
    xs = range(len(bars))
    vals = [b[1][0] for b in bars]
    trials = [b[1][1] for b in bars]
    ax.bar(xs, vals, width=0.55, color=["#c53030", "#2f855a", "#2f855a"],
           edgecolor="black", linewidth=0.4)
    for x, v, tr in zip(xs, vals, trials):
        ax.annotate(f"{v}/{tr}", (x, v), textcoords="offset points",
                    xytext=(0, 4), ha="center", fontsize=7.5)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([b[0] for b in bars], fontsize=7)
    ax.set_ylabel("trials (out of per-arm total)", fontsize=8)
    ax.tick_params(axis="y", labelsize=7)
    ax.spines[["top", "right"]].set_visible(False)
    ax.margins(y=0.15)
    fig.tight_layout()
    fig.savefig(os.path.join(OUTDIR, "fig_contain.pdf"))
    plt.close(fig)
    print("fig_contain.pdf written")


if __name__ == "__main__":
    which = sys.argv[1:] or ["folds", "scaling", "contain"]
    os.makedirs(OUTDIR, exist_ok=True)
    if "folds" in which:
        fig_folds()
    if "scaling" in which:
        fig_scaling()
    if "contain" in which:
        fig_contain()
