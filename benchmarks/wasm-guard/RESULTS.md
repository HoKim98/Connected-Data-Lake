# Wasm guard elision — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:**
`data/raw/wasm-guard-campaign.stdout.txt`, the stdout of one
`cargo bench --locked -p polyasm-runtime --bench wasm_guard --features compiler`
run performed on 2026-08-25 on the host described in
`data/raw/ENVIRONMENT.txt`. Nothing here is quoted from another document.

**Run identity:** 21 timed pairs, 4 untimed warmup pairs, 20 000 entry
invocations per timed leg, whole process pinned to CPU 0, `[profile.bench]`.
Arm order alternates per sample.

**Artifacts compared:** one module, two compilations of the identical byte
stream. `Automatic` elides 256 guards and retains 1; `Guarded` elides 0 and
retains 257. Both figures are printed by the run
(`elided-accesses=256 retained-accesses=1`) and asserted before timing.

## Paired samples

`automatic_ns` and `guarded_ns` are the wall clocks of 20 000 invocations of
the same entry point. `saving_ppm` and `ratio_ppm` are printed by the harness;
`delta_ns` is `guarded_ns - automatic_ns`, added here.

| Sample | First arm | automatic (ns) | guarded (ns) | delta (ns) | saving (ppm) | ratio (ppm) |
| ---: | --- | ---: | ---: | ---: | ---: | ---: |
| 0 | automatic | 251 255 398 | 259 471 317 | 8 215 919 | 31 664 | 1 032 699 |
| 1 | guarded | 251 928 435 | 259 416 984 | 7 488 549 | 28 866 | 1 029 724 |
| 2 | automatic | 251 460 571 | 259 209 726 | 7 749 155 | 29 895 | 1 030 816 |
| 3 | guarded | 250 022 846 | 259 362 044 | 9 339 198 | 36 008 | 1 037 353 |
| 4 | automatic | 250 072 534 | 257 553 266 | 7 480 732 | 29 045 | 1 029 914 |
| 5 | guarded | 250 160 238 | 257 664 394 | 7 504 156 | 29 123 | 1 029 997 |
| 6 | automatic | 249 894 782 | 257 221 246 | 7 326 464 | 28 483 | 1 029 318 |
| 7 | guarded | 250 068 455 | 257 676 588 | 7 608 133 | 29 525 | 1 030 424 |
| 8 | automatic | 250 220 481 | 257 539 867 | 7 319 386 | 28 420 | 1 029 251 |
| 9 | guarded | 250 840 033 | 257 688 767 | 6 848 734 | 26 577 | 1 027 303 |
| 10 | automatic | 250 151 562 | 257 648 703 | 7 497 141 | 29 098 | 1 029 970 |
| 11 | guarded | 250 520 174 | 268 231 477 | 17 711 303 | 66 029 | 1 070 698 |
| 12 | automatic | 250 977 485 | 258 008 067 | 7 030 582 | 27 249 | 1 028 012 |
| 13 | guarded | 256 945 742 | 258 336 736 | 1 390 994 | 5 384 | 1 005 413 |
| 14 | automatic | 255 149 674 | 258 653 630 | 3 503 956 | 13 546 | 1 013 732 |
| 15 | guarded | 250 108 357 | 257 960 425 | 7 852 068 | 30 439 | 1 031 394 |
| 16 | automatic | 250 276 436 | 258 321 435 | 8 044 999 | 31 143 | 1 032 144 |
| 17 | guarded | 249 934 805 | 257 726 979 | 7 792 174 | 30 234 | 1 031 176 |
| 18 | automatic | 249 849 633 | 257 320 658 | 7 471 025 | 29 033 | 1 029 902 |
| 19 | guarded | 250 081 437 | 257 529 160 | 7 447 723 | 28 919 | 1 029 781 |
| 20 | automatic | 250 242 311 | 257 831 264 | 7 588 953 | 29 433 | 1 030 326 |

The "First arm" column is not printed by the harness; it is
`measure_pair(..., !sample.is_multiple_of(2))` read off the sample index —
even samples time `automatic` first, odd samples time `guarded` first.

## Campaign line

Printed once by the harness.

| Field | Value |
| --- | ---: |
| `samples` | 21 |
| `warmups` | 4 |
| `invocations` | 20 000 |
| `elided-accesses` | 256 |
| `retained-accesses` | 1 |
| `automatic-median-ns` | 250 220 481 |
| `guarded-median-ns` | 257 831 264 |
| `saving-q1-ppm` | 28 483 |
| `saving-median-ppm` | 29 098 |
| `saving-q3-ppm` | 30 234 |
| `median-ratio-ppm` | 1 030 416 |
| `winning-pairs` | 21 |

`median-ratio-ppm` is the ratio *of the two medians*. The median *of the 21
per-sample ratios* is 1 029 970, a separate statistic; both appear below.

## Derived summary

Re-derived from the 21 samples in `data/processed/wasm-guard-samples.csv`.
No new measurement.

| Series | Min | Median | Max | Mean | Stdev |
| --- | ---: | ---: | ---: | ---: | ---: |
| automatic (ns) | 249 849 633 | 250 220 481 | 256 945 742 | 250 960 066.1 | 1 803 680.1 |
| guarded (ns) | 257 221 246 | 257 831 264 | 268 231 477 | 258 589 177.8 | 2 321 331.9 |
| delta = guarded − automatic (ns) | 1 390 994 | 7 497 141 | 17 711 303 | 7 629 111.6 | 2 849 592.2 |
| saving (ppm) | 5 384 | 29 098 | 66 029 | 29 434.0 | 10 580.6 |
| ratio (ppm) | 1 005 413 | 1 029 970 | 1 070 698 | 1 030 445.1 | 11 410.4 |

## Per-invocation figures

Medians divided by `INVOCATIONS = 20 000`. Arithmetic on the table above.

| Quantity | Value |
| --- | ---: |
| median automatic, per entry invocation | 12 511.024 ns |
| median guarded, per entry invocation | 12 891.563 ns |
| difference of the two medians, per entry invocation | 380.539 ns |
| difference of the two medians, per elided access (÷ 256) | 1.486 ns |
| median of the 21 paired differences, per entry invocation | 374.857 ns |
| median of the 21 paired differences, per elided access (÷ 256) | 1.464 ns |

## Pair outcomes

| Statement | Count | of |
| --- | ---: | ---: |
| `guarded_ns > automatic_ns` | 21 | 21 |
| `saving_ppm > 0` | 21 | 21 |
| `ratio_ppm > 1 000 000` | 21 | 21 |
| pairs where `automatic` was timed first | 11 | 21 |
| pairs where `guarded` was timed first | 10 | 21 |
