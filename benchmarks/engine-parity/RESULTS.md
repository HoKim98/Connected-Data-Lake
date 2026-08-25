# Engine parity — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:** `data/raw/measured-records.tsv`, produced on
2026-08-25 by the script in [`README.md`](README.md) on the host described in
`data/raw/ENVIRONMENT.txt`.

**Run identity:** 3 engines × 15 runs = **45 `polytime run` processes**. No
warmup, no CPU pinning, fixed engine order within each run.

**Cargo profile: `production`.** The `polytime` binary that produced every
figure below was built with `--profile production`, which inherits `release`
and adds `lto = "fat"`, `strip = true` and `debug = false`. No number in this
directory comes from a binary built with any other profile.

## Parity outcome

| Engine | Executions | All produced `Hello, PolyASM!` | Non-zero exits |
| --- | ---: | --- | ---: |
| `ebpf` | 15 | yes | 0 |
| `interpreter` | 15 | yes | 0 |
| `wasm` | 15 | yes | 0 |

The script aborts on the first oracle mismatch or non-zero exit; it completed,
so all 45 matched.

## Per-run process wall clock (ns)

| Run | ebpf | interpreter | wasm |
| ---: | ---: | ---: | ---: |
| 1 | 4 455 112 | 1 912 923 | 2 281 276 |
| 2 | 2 419 730 | 1 918 988 | 2 364 798 |
| 3 | 2 451 996 | 1 981 358 | 2 352 587 |
| 4 | 2 392 113 | 1 900 700 | 2 327 883 |
| 5 | 2 399 053 | 1 900 439 | 2 358 497 |
| 6 | 2 328 224 | 1 879 820 | 2 319 047 |
| 7 | 2 301 435 | 1 999 763 | 2 281 349 |
| 8 | 2 500 911 | 1 947 046 | 2 387 165 |
| 9 | 2 282 503 | 2 349 455 | 2 588 088 |
| 10 | 2 600 639 | 1 910 103 | 2 939 298 |
| 11 | 2 793 059 | 2 037 911 | 3 084 266 |
| 12 | 2 727 410 | 2 307 226 | 2 913 042 |
| 13 | 3 033 778 | 2 330 119 | 2 851 088 |
| 14 | 2 886 472 | 2 412 285 | 2 943 015 |
| 15 | 2 953 554 | 2 181 895 | 2 659 467 |

## Summary per engine

Re-derived from the 45 records. No new measurement.

| Engine | Samples | Min (ns) | Median (ns) | Max (ns) | Mean (ns) | Stdev (ns) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `ebpf` | 15 | 2 282 503 | 2 500 911 | 4 455 112 | 2 701 732.6 | 544 226.7 |
| `interpreter` | 15 | 1 879 820 | 1 981 358 | 2 412 285 | 2 064 668.7 | 193 990.3 |
| `wasm` | 15 | 2 281 276 | 2 387 165 | 3 084 266 | 2 576 724.4 | 292 788.3 |

## Ratios of medians

| Comparison | Ratio |
| --- | ---: |
| `ebpf` ÷ `interpreter` | 1.262 |
| `wasm` ÷ `interpreter` | 1.205 |
| `ebpf` ÷ `wasm` | 1.048 |

## Fixed run parameters

| Parameter | Value |
| --- | --- |
| artifact | `hello.poly`, 718 bytes |
| oracle | `Hello, PolyASM!` |
| samples per engine | 15 |
| warmups | 0 |
| CPU affinity | none |
| engine order within a run | `ebpf`, then `interpreter`, then `wasm` |
| timing source | `date +%s%N` around the whole process |
| Cargo profile | `production` (`release` + `lto = "fat"`, `strip = true`, `debug = false`) |
