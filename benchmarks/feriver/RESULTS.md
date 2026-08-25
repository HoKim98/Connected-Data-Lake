# FERIVer comparison — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:** `data/raw/feriver-campaign.stdout.txt`, the
stdout of one `cargo bench --locked -p polyasm-compiler --bench feriver` run
performed on 2026-08-25 on the host described in `data/raw/ENVIRONMENT.txt`.
Nothing here is quoted from another document.

**Run identity:** 12 cells × 21 timed samples = **252 raw samples**, 3 untimed
warmups per cell, whole process pinned to CPU 0, `[profile.bench]`
(`opt-level = 3`, `lto = "fat"`).

**Unit:** verified RV32I instructions per second. One instruction counts only
when both the ISS and the RTL model retired it and the arbiter compared all
33 architectural state words.

## Per-cell throughput

`min`, `median` are the harness's own `feriver-cell:` values; `max`, `mean`,
`stdev` are re-derived from the 21 raw samples of the same cell.

| Workload | Error rate | Samples | Min (instr/s) | Median (instr/s) | Max (instr/s) | Mean (instr/s) | Stdev (instr/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| ssort | 0 % | 21 | 15 999 088 | 16 322 850 | 16 336 704 | 16 291 246 | 94 253 |
| ssort | 10 % | 21 | 13 196 381 | 15 249 705 | 15 292 077 | 15 136 068 | 446 799 |
| ssort | 20 % | 21 | 14 314 541 | 14 435 168 | 14 465 642 | 14 422 910 | 41 004 |
| ssort | 50 % | 21 | 13 578 200 | 13 748 452 | 13 780 625 | 13 730 174 | 53 799 |
| qsort | 0 % | 21 | 15 944 275 | 16 111 220 | 16 129 405 | 16 101 673 | 39 468 |
| qsort | 10 % | 21 | 14 793 685 | 14 897 234 | 14 964 165 | 14 890 618 | 50 501 |
| qsort | 20 % | 21 | 14 063 350 | 14 287 512 | 14 322 863 | 14 273 871 | 54 891 |
| qsort | 50 % | 21 | 13 651 200 | 13 774 025 | 13 816 677 | 13 767 395 | 33 587 |
| md5 | 0 % | 21 | 16 143 145 | 16 408 344 | 16 428 847 | 16 371 291 | 84 481 |
| md5 | 10 % | 21 | 15 258 696 | 15 440 089 | 15 497 079 | 15 419 338 | 63 860 |
| md5 | 20 % | 21 | 10 464 058 | 15 134 994 | 15 172 255 | 14 725 579 | 1 167 642 |
| md5 | 50 % | 21 | 12 004 389 | 14 807 107 | 14 827 840 | 14 654 321 | 610 452 |

## Campaign totals

From the single closing `feriver-campaign:` line and, where marked, from the
252 samples in `data/processed/feriver-samples.csv`.

| Quantity | Value | Origin |
| --- | ---: | --- |
| Cells | 12 | `feriver-campaign:` `cells=` |
| Samples per cell | 21 | `feriver-campaign:` `samples-per-cell=` |
| Raw samples | 252 | `feriver-campaign:` `raw-samples=` |
| Campaign minimum throughput | 10 464 058 instr/s | `feriver-campaign:` `minimum-throughput=` |
| Campaign median throughput | 14 935 403.5 instr/s | re-derived over all 252 samples |
| Campaign maximum throughput | 16 428 847 instr/s | re-derived over all 252 samples |
| Reference constant printed by the harness | 5 310 000 instr/s | `feriver-campaign:` `published-peak=` |

## Ratio to the reference constant

The reference constant is `FERIVER_PEAK_INSTRUCTIONS_PER_SECOND = 5_310_000`,
carried in `contrib/polyasm-compiler/src/performance/`. Ratios are arithmetic
on the two columns; no new measurement.

| Statistic | Value (instr/s) | ÷ 5 310 000 |
| --- | ---: | ---: |
| Campaign minimum (worst of 252) | 10 464 058 | 1.971 |
| Campaign median (of 252) | 14 935 403.5 | 2.813 |
| Campaign maximum (best of 252) | 16 428 847 | 3.094 |

Per-cell minimum ÷ 5 310 000, from
`data/processed/feriver-cells.csv`:

| Workload | 0 % | 10 % | 20 % | 50 % |
| --- | ---: | ---: | ---: | ---: |
| ssort | 3.013 | 2.485 | 2.696 | 2.557 |
| qsort | 3.003 | 2.786 | 2.648 | 2.571 |
| md5 | 3.040 | 2.874 | 1.971 | 2.261 |

## Invariants the run asserted

These are pass/fail facts of the recorded run, not measurements. The process
exited 0, so each held for every sample.

| Assertion (bench source) | Held |
| --- | --- |
| every one of the 252 samples satisfies `exceeds_feriver()` | yes |
| `compared_state_words == verified_instructions × 33` per sample | yes |
| ISS and RTL retired-instruction counts equal per run | yes |
| observed mismatches equal the error rate's expected count per run | yes |
| CPU affinity still CPU 0 after every cell | yes |
| `cells == 12` | yes |

## Work volume per sample

Read off the raw records; constant within a cell because the harness fixes
`repetitions = ceil(250 000 / per_run)`.

| Workload | Error rate | Verified instructions per sample | Compared state words per sample | Mismatches per sample |
| --- | ---: | ---: | ---: | ---: |
| ssort | 0 % | 250 264 | 8 258 712 | 0 |
| ssort | 10 % | 250 264 | 8 258 712 | 24 416 |
| ssort | 20 % | 250 264 | 8 258 712 | 49 704 |
| ssort | 50 % | 250 264 | 8 258 712 | 124 696 |
| qsort | 0 % | 250 240 | 8 257 920 | 0 |
| qsort | 10 % | 250 240 | 8 257 920 | 24 480 |
| qsort | 20 % | 250 240 | 8 257 920 | 49 640 |
| qsort | 50 % | 250 240 | 8 257 920 | 125 120 |
| md5 | 0 % | 250 344 | 8 261 352 | 0 |
| md5 | 10 % | 250 344 | 8 261 352 | 24 948 |
| md5 | 20 % | 250 344 | 8 261 352 | 50 004 |
| md5 | 50 % | 250 344 | 8 261 352 | 125 172 |

Each of these three columns takes exactly one distinct value across the 21
samples of its cell — checked over `data/processed/feriver-samples.csv`, which
carries them per row.
