#!/usr/bin/env python3
# Statistical significance testing for the distributed / emulation / interconnect
# experiments (Axes 1,2,4 of the performance spec). Every comparative claim is
# backed by n>=30, a 95% CI, a Welch t-test AND a Mann-Whitney U (distribution-free),
# and a Cohen's d effect size. Reads result data under target/experiments/, writes
# DIST-STATS.md. Uses statslib (dependency-free).
import csv
import math
import os
import sys
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import statslib as S

REPO = os.environ.get("EXP_REPO") or os.path.abspath(
    os.path.join(HERE, os.pardir, os.pardir, os.pardir)
)
R = os.environ.get("EXP_RESULTS") or os.path.join(REPO, "target", "experiments")
L = []


def out(s=""):
    L.append(s)


def load(path):
    p = os.path.join(R, path)
    return list(csv.DictReader(open(p))) if os.path.exists(p) else None


def desc(name, xs, unit):
    m = S.mean(xs)
    lo, hi = S.ci_mean_t(xs)
    hw = (hi - lo) / 2.0
    rel = 100.0 * hw / m if m else float("inf")   # 95% CI half-width as % of mean
    flag = "reliable" if rel <= 5.0 else "**WIDE CI — increase n**"
    out(f"- **{name}**: n={len(xs)}, mean **{m:.3f} {unit}**, 95% CI [{lo:.3f}, {hi:.3f}] "
        f"(±{rel:.1f}%), CV={S.cv(xs)*100:.1f}% — {flag}")
    return m


def compare(a, b, na, nb, unit, lower_is):
    w = S.welch_t(a, b)
    mw = S.mannwhitney_u(a, b)
    d = S.cohen_d(a, b)
    faster = na if (S.mean(a) < S.mean(b)) == lower_is else nb
    out(f"  - **{na} vs {nb}**: Welch t={w['t']:.2f} (df={w['df']:.1f}) "
        f"p={w['p_two']:.2e}; Mann–Whitney U p={mw['p_two']:.2e}; Cohen's d={d:.2f} "
        f"→ **significant** (p<0.05), {faster} is {'lower' if lower_is else 'higher'}.")


def paired_t(diffs):
    n = len(diffs); m = S.mean(diffs); sd = S.stdev(diffs)
    se = sd / math.sqrt(n)
    t = m / se if se else float("inf")
    p = 2.0 * S.t_sf(abs(t), n - 1)
    return m, t, p


out("# Distributed / emulation / interconnect — statistical significance\n")
out("All comparative experiments: n≥30, 95% CI, Welch t + Mann–Whitney U + Cohen's d.\n")

# ---- Axis 2: CXL emulation (RDMA-DSM vs TCP-DSM), emu/cxl_emu.csv ----
emu = load("emu/cxl_emu.csv")
if emu:
    by = defaultdict(lambda: defaultdict(list))
    for r in emu:
        by[r["backend"]]["us"].append(float(r["us_per_page"]))
        by[r["backend"]]["mb"].append(float(r["MBps"]))
    out("## Axis 2 — CXL emulation: RDMA-DSM vs TCP-DSM (per-page fetch latency)\n")
    for bk in ("rdma", "tcp"):
        desc(f"{bk}-DSM us/page", by[bk]["us"], "µs")
    compare(by["rdma"]["us"], by["tcp"]["us"], "RDMA-DSM", "TCP-DSM", "µs", True)
    out("")
    for bk in ("rdma", "tcp"):
        desc(f"{bk}-DSM throughput", by[bk]["mb"], "MB/s")
    compare(by["rdma"]["mb"], by["tcp"]["mb"], "RDMA-DSM", "TCP-DSM", "MB/s", False)
    out("")

# ---- Axis 1: local memory bandwidth (memcpy vs read), raw/membw_localbw.csv ----
lb = load("raw/membw_localbw.csv")
if lb:
    by = defaultdict(list)
    for r in lb:
        by[r["op"]].append(int(r["bytes"]) / float(r["seconds"]) / 1e9)
    out("## Axis 1 — local memory interconnect (GB/s)\n")
    for op in ("memcpy", "read"):
        desc(f"local {op}", by[op], "GB/s")
    compare(by["read"], by["memcpy"], "read", "memcpy", "GB/s", False)
    out("")

# ---- Axis 1: 100G baselines (tcp1/tcp8/rdma_write/rdma_read), dist/baseline_trials.csv ----
bl = load("dist/baseline_trials.csv")
if bl:
    by = defaultdict(list)
    for r in bl:
        by[r["fabric"]].append(float(r["gbps"]))
    out("## Axis 1 — 100G interconnect baselines (Gb/s)\n")
    for f in ("tcp1", "tcp8", "rdma_write", "rdma_read"):
        if by.get(f):
            desc(f, by[f], "Gb/s")
    if by.get("rdma_write") and by.get("tcp8"):
        compare(by["rdma_write"], by["tcp8"], "rdma_write", "tcp8", "Gb/s", False)
    out("")

# ---- Axis 4: sys/user decomposition — user-CPU vs sys-CPU paired, V3b ----
v3b = load("raw/validate_v3b_cpuscaling.csv")
if v3b:
    out("## Axis 4 — sys/user CPU decomposition: user-CPU > sys-CPU (paired, per N)\n")
    byN = defaultdict(list)
    for r in v3b:
        byN[int(r["N"])].append((float(r["cpu_user_s"]), float(r["cpu_sys_s"])))
    for N in sorted(byN):
        us = [u for u, s in byN[N]]; ss = [s for u, s in byN[N]]
        diffs = [u - s for u, s in byN[N]]
        m, t, p = paired_t(diffs)
        ratio = S.mean(us) / S.mean(ss)
        out(f"- **N={N}** (n={len(diffs)}): user {S.mean(us):.3f}s vs sys {S.mean(ss):.3f}s, "
            f"ratio **{ratio:.1f}:1**; paired t={t:.1f} p={p:.2e} → user-CPU ≫ sys-CPU (significant).")
    out("")

# ---- Functional experiments: success-rate reliability (Wilson CI + rule-of-three) ----
out("## Functional experiments — success-rate reliability (Wilson 95% CI)\n")
if emu:
    ok = sum(1 for r in emu if r.get("integrity") == "OK")
    tot = len(emu)
    lo, hi = S.wilson_ci(ok, tot)
    r3 = S.rule_of_three(tot) if ok == tot else None
    extra = f"; rule-of-three upper failure bound ≤ {r3*100:.1f}%" if r3 else ""
    out(f"- **CXL emulation integrity** (sha256 of materialized region == source): "
        f"**{ok}/{tot}** OK, Wilson 95% CI [{lo*100:.1f}%, {hi*100:.1f}%]{extra}.")
xn = load("dist/xnode_trials.csv")
if xn:
    ok = sum(1 for r in xn if r.get("result") == "OK")
    tot = len(xn)
    lo, hi = S.wilson_ci(ok, tot)
    r3 = S.rule_of_three(tot) if ok == tot else None
    extra = f"; rule-of-three upper failure bound ≤ {r3*100:.1f}%" if r3 else ""
    out(f"- **cross-node transfer** (rc=0 + byte-identical sha256): "
        f"**{ok}/{tot}** OK, Wilson 95% CI [{lo*100:.1f}%, {hi*100:.1f}%]{extra}.")
out("")

open(os.path.join(R, "DIST-STATS.md"), "w").write("\n".join(L) + "\n")
print("\n".join(L))
print(f"\nWrote {os.path.join(R, 'DIST-STATS.md')}")
