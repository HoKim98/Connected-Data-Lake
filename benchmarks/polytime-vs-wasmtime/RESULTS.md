# PolyASM's engine against Wasmtime, warm-started — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md); the
method, the timer boundaries and the reproduction script are in
[`README.md`](README.md).

**Source of every number below:** the raw files in [`data/raw/`](data/raw),
produced on 2026-08-25 by the script in [`README.md`](README.md) on the host
described in [`data/raw/ENVIRONMENT.txt`](data/raw/ENVIRONMENT.txt). Every host
binary and every guest binary in this campaign was built `--profile production`;
no dev-profile artifact took part in any measurement here. Nothing in this file
is quoted from anywhere else.

**Run identity.** Twelve scenarios produced paired timings. Four could not be
paired; each is listed with the exact output that refused it. Units are
nanoseconds on `CLOCK_MONOTONIC_RAW` throughout, and every timed round begins
with the guest already compiled, loaded and instantiated on **both** arms —
except the lakehouse scenario, which produced no timing on either arm and whose
window is described in [`README.md`](README.md).

| Family | Scenarios | Warm-up rounds discarded | Timed rounds | Pairs kept |
| --- | ---: | ---: | ---: | ---: |
| HTTP gateway, shared block | 12 | 3 | 20 | 220 |
| HTTP gateway, run alone | 1 | 3 | 20 | 0 |
| ePipe consumer | 1 | 3 | 8 | 8 |
| lakehouse | 1 | — | — | 0 |
| no WebAssembly counterpart | 1 | — | — | 0 |

## 1. Scenario inventory

Sixteen scenarios were enumerated. This table is the complete list; no row was
removed for its outcome.

| # | Scenario | Guest | Paired timing? |
| ---: | --- | --- | --- |
| 1 | `polyasm_cargo_example` | `contrib/polyasm-cargo-example` | no — §5.1 |
| 2 | `get-http` | `scenarios/get-http-server` | no — §5.2 |
| 3 | `log-filter-http` | `scenarios/log-filter-http-server` | no — §5.3 |
| 4 | `s3-root-get` | `services/s3/root-get` | yes |
| 5 | `s3-root-post` | `services/s3/root-post` | yes |
| 6 | `s3-bucket-put` | `services/s3/bucket-put` | yes |
| 7 | `s3-bucket-head` | `services/s3/bucket-head` | yes |
| 8 | `s3-bucket-get` | `services/s3/bucket-get` | yes |
| 9 | `s3-bucket-delete` | `services/s3/bucket-delete` | yes |
| 10 | `s3-object-put` | `services/s3/object-put` | yes |
| 11 | `s3-object-head` | `services/s3/object-head` | yes |
| 12 | `s3-object-get` | `services/s3/object-get` | yes |
| 13 | `s3-object-post` | `services/s3/object-post` | yes |
| 14 | `s3-object-delete` | `services/s3/object-delete` | yes |
| 15 | `epipe-consume` | `contrib/demo-epipe-guest` | yes |
| 16 | `lakehouse-q6` | `contrib/indis26-lakehouse-q6/guest` | no — §5.4 |

### 1.1 Guest-module admission, re-verified for this campaign

Every guest in this campaign was rebuilt for both targets on the production
profile, with that profile's own `strip = true`, and every PolyASM module was
then offered to a freshly built PolyASM gateway before any timing was taken.
This campaign does not inherit any earlier admission result; the table below is
what its own gateways did.

| Module, production profile | Offered how | Admitted by the PolyASM gateway | Evidence |
| --- | --- | --- | --- |
| `wasm_direct_service_s3_root_get` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_root_post` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_bucket_put` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_bucket_head` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_bucket_get` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_bucket_delete` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_object_put` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_object_head` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_object_get` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_object_post` | with eleven others | yes | published a verified execution record |
| `wasm_direct_service_s3_object_delete` | with eleven others | yes | published a verified execution record |
| `wasm_direct_scenario_log_filter_http_server` | with eleven others | yes | loaded; its route answers, and answers wrongly — §5.3 |
| `wasm_direct_scenario_get_http_server` | alone | yes | loaded, route registered, socket open, first request `200` — §5.2 |
| `demo_epipe_guest` | alone, in the ePipe runner | yes | eight verified paired timings |
| `indis26_lakehouse_q6_guest` | alone, in the lakehouse runner | yes | module and work table admitted; execution fails later — §5.4 |

All fifteen production-profile PolyASM modules were admitted. The eleven
verified execution records are in
[`data/raw/gateway-polyasm-stderr.txt`](data/raw/gateway-polyasm-stderr.txt)
and are tabulated in §6; not one of them is a load failure. No module in this
campaign was refused at load by either engine, so nothing here rests on
building guests at a lower optimization level.

## 2. Per-scenario distributions

Re-derived from [`data/processed/samples.csv`](data/processed/samples.csv).
Every value is a wall clock in nanoseconds. "Not slower" counts the pairs in
which the PolyASM arm's time was less than or equal to the Wasmtime arm's time
in the same round. Rows are ordered by paired-ratio median, closest first.

| Scenario | Pairs | PolyASM min | PolyASM median | PolyASM max | PolyASM stdev | Wasmtime min | Wasmtime median | Wasmtime max | Wasmtime stdev | Not slower | Profile |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `s3-object-get` | 20 | 644 436 133 | 649 661 328 | 675 514 033 | 6 856 532 | 201 219 171 | 203 925 732 | 209 101 273 | 2 709 101 | 0 | production |
| `s3-object-post` | 20 | 374 189 155 | 375 648 018 | 401 045 215 | 6 484 694 | 1 782 335 | 2 314 482 | 8 281 818 | 1 746 570 | 0 | production |
| `s3-bucket-put` | 20 | 444 117 410 | 447 915 552 | 469 659 261 | 5 769 153 | 1 074 479 | 1 147 999 | 5 041 904 | 1 538 071 | 0 | production |
| `s3-object-put` | 20 | 529 260 206 | 532 832 821 | 562 809 755 | 7 631 622 | 978 551 | 1 111 038 | 5 206 641 | 1 364 314 | 0 | production |
| `epipe-consume` | 8 | 1 621 088 250 | 1 623 882 088 | 1 627 387 462 | 2 059 529 | 982 772 | 1 029 284 | 1 076 848 | 37 652 | 0 | production |
| `s3-root-get` | 20 | 326 461 439 | 327 176 614 | 344 148 498 | 4 782 048 | 142 604 | 147 761 | 158 297 | 4 651 | 0 | production |
| `s3-bucket-delete` | 20 | 460 201 802 | 462 262 848 | 493 322 922 | 7 408 350 | 186 586 | 192 511 | 222 598 | 8 771 | 0 | production |
| `s3-root-post` | 20 | 450 494 383 | 452 671 793 | 475 813 731 | 7 368 796 | 179 951 | 187 638 | 209 569 | 6 696 | 0 | production |
| `s3-object-delete` | 20 | 471 707 523 | 473 249 382 | 506 657 388 | 8 110 159 | 165 099 | 174 670 | 199 441 | 8 735 | 0 | production |
| `s3-bucket-get` | 20 | 456 220 851 | 458 906 423 | 489 906 295 | 7 555 294 | 162 901 | 168 580 | 186 514 | 5 852 | 0 | production |
| `s3-bucket-head` | 20 | 447 392 657 | 449 837 588 | 468 737 464 | 4 914 511 | 135 031 | 138 646 | 149 884 | 3 595 | 0 | production |
| `s3-object-head` | 20 | 482 710 688 | 485 273 340 | 496 128 582 | 4 090 946 | 141 890 | 148 644 | 169 363 | 6 552 | 0 | production |

## 3. Paired ratios

`ratio` is `polyasm_ns ÷ wasmtime_ns` **within one round**, not a quotient of
two column means. "Median ÷ median" divides the two medians from §2; the next
three columns are statistics over the per-round ratios themselves, which is the
quantity the bar is about. The bar is: the PolyASM engine must be at least as
fast as Wasmtime in every scenario, so a scenario meets it only when its paired
ratio is at most 1.

| Scenario | Median ÷ median | Paired ratio, median | Paired ratio, min | Paired ratio, max | Pairs PolyASM not slower | Bar met? | Profile |
| --- | ---: | ---: | ---: | ---: | ---: | --- | --- |
| `s3-object-get` | 3.19 | 3.18 | 3.11 | 3.26 | 0/20 | no | production |
| `s3-object-post` | 162.30 | 162.27 | 45.33 | 211.53 | 0/20 | no | production |
| `s3-bucket-put` | 390.17 | 390.54 | 89.03 | 420.11 | 0/20 | no | production |
| `s3-object-put` | 479.58 | 478.72 | 102.49 | 544.09 | 0/20 | no | production |
| `epipe-consume` | 1577.68 | 1578.22 | 1505.40 | 1655.92 | 0/8 | no | production |
| `s3-root-get` | 2214.23 | 2214.25 | 2064.50 | 2356.66 | 0/20 | no | production |
| `s3-bucket-delete` | 2401.23 | 2416.85 | 2072.78 | 2547.48 | 0/20 | no | production |
| `s3-root-post` | 2412.47 | 2423.89 | 2151.46 | 2517.72 | 0/20 | no | production |
| `s3-object-delete` | 2709.40 | 2711.11 | 2372.44 | 2861.06 | 0/20 | no | production |
| `s3-bucket-get` | 2722.18 | 2726.40 | 2446.04 | 2935.26 | 0/20 | no | production |
| `s3-bucket-head` | 3244.50 | 3257.90 | 2998.87 | 3406.50 | 0/20 | no | production |
| `s3-object-head` | 3264.66 | 3294.60 | 2853.78 | 3412.90 | 0/20 | no | production |

## 4. Outcome against the bar

| Statement | Count | of |
| --- | ---: | ---: |
| measured scenarios in which PolyASM's median is ≤ Wasmtime's | 0 | 12 |
| measured scenarios in which PolyASM's **fastest** sample is still slower than Wasmtime's **slowest** sample | 12 | 12 |
| individual paired rounds in which PolyASM was not slower | 0 | 228 |
| smallest paired ratio observed anywhere in the campaign | 3.11 | — |
| largest paired ratio observed anywhere in the campaign | 3 412.90 | — |

The smallest single paired ratio in the entire campaign — the one round, in one
scenario, where PolyASM came closest — is 3.11, in `s3-object-get` at round 15
([`data/processed/paired-deltas.csv`](data/processed/paired-deltas.csv)). No
scenario, and no round of any scenario, met the bar.

### Is any of this inside the noise?

For each scenario, compare the separation between the arms against the spread
of each arm. The two ranges are disjoint in every scenario, so the answer is no
for all twelve.

| Scenario | PolyASM min | Wasmtime max | Ranges overlap? | PolyASM stdev ÷ median | Wasmtime stdev ÷ median |
| --- | ---: | ---: | --- | ---: | ---: |
| `s3-object-get` | 644 436 133 | 209 101 273 | no | 0.011 | 0.013 |
| `s3-object-post` | 374 189 155 | 8 281 818 | no | 0.017 | 0.755 |
| `s3-bucket-put` | 444 117 410 | 5 041 904 | no | 0.013 | 1.340 |
| `s3-object-put` | 529 260 206 | 5 206 641 | no | 0.014 | 1.228 |
| `epipe-consume` | 1 621 088 250 | 1 076 848 | no | 0.001 | 0.037 |
| `s3-root-get` | 326 461 439 | 158 297 | no | 0.015 | 0.031 |
| `s3-bucket-delete` | 460 201 802 | 222 598 | no | 0.016 | 0.046 |
| `s3-root-post` | 450 494 383 | 209 569 | no | 0.016 | 0.036 |
| `s3-object-delete` | 471 707 523 | 199 441 | no | 0.017 | 0.050 |
| `s3-bucket-get` | 456 220 851 | 186 514 | no | 0.016 | 0.035 |
| `s3-bucket-head` | 447 392 657 | 149 884 | no | 0.011 | 0.026 |
| `s3-object-head` | 482 710 688 | 169 363 | no | 0.008 | 0.044 |

Warm-starting tightened the PolyASM arm to a coefficient of variation of at
most 0.017 in every scenario. The Wasmtime arm is the noisier of the two in all
twelve, and in the three scenarios whose Wasmtime median is in the millisecond
range its coefficient of variation reaches 0.76, 1.23 and 1.34, because those
medians are small enough that one scheduling delay in twenty rounds doubles a
sample. That noise is irrelevant to the outcome — the entire observed
Wasmtime range sits below the entire observed PolyASM range in every scenario,
so no plausible re-draw of the noise changes the ordering.

## 5. Scenarios that produced no paired timing

### 5.1 `polyasm_cargo_example` — no second arm can exist

Building this package for `wasm32-unknown-unknown` on the production profile
fails; building the identical source for `polyasm-unknown-unknown` on the
production profile succeeds. The verbatim output of both is in
[`data/raw/example-refusal.txt`](data/raw/example-refusal.txt); the first error
is:

```text
error[E0277]: PolyASM cannot bind the requested static schedule to `fn() -> u32 {static_fast}`
   --> contrib/polyasm-cargo-example/src/lib.rs:360:9
    |
360 |         _,
    |         ^ this callable has no compiler-issued exact schedule evidence
    |
    = help: the trait `polyasm::property::CompilerStaticClockEvidence<IntelAgilexAt300Mhz, 2>` is not implemented for fn item `fn() -> u32 {static_fast}`
    = note: the requested cycle count must exactly match the normalized compiler schedule for this concrete board architecture
```

The guest's source requires PolyASM-target-only static-schedule proofs, so no
WebAssembly counterpart of it exists to compare against. This is a one-armed
scenario by construction, not a suppressed measurement.

### 5.2 `get-http` — admitted, then answers 400 on every request but the first

Offered alone in a watcher directory, the production-profile
`wasm_direct_scenario_get_http_server.poly` is **admitted**: the PolyASM
gateway loads it, registers the route `/scenario/get/wasm` that the guest's own
manifest declares — the same route the Wasmtime arm registers from the same
source — reaches its listening socket, and answers the first request with the
expected `200`.

Every request after that one fails. The client's stderr, in
[`data/raw/gethttp-client-errors.txt`](data/raw/gethttp-client-errors.txt),
records the same pair of lines 23 times:

```text
bench-http: expected status 200 but got 400
invalid data
```

Three warm-up requests and all twenty timed requests were refused
([`data/raw/gethttp-refusals.tsv`](data/raw/gethttp-refusals.tsv)). The one
request that succeeded is the request the PolyASM gateway serves on its
disposable lane-measurement plan; every request that failed is one it serves on
the committed optimal plan built from that measurement.

The Wasmtime arm answered all 23 requests with `200` and a 12-byte body and
produced 20 timings, whose distribution is:

| Arm | Timings | min | median | max | stdev |
| --- | ---: | ---: | ---: | ---: | ---: |
| `wasmtime` | 20 | 203 731 987 | 204 647 613 | 206 041 234 | 471 930 |
| `polyasm` | 0 | — | — | — | — |

With no PolyASM timing there is no pair, so the scenario contributes nothing to
§2–§4. Its records are in
[`data/raw/gethttp-records.tsv`](data/raw/gethttp-records.tsv).

### 5.3 `log-filter-http` — refused by **both** engines

Twenty-three requests were issued against each gateway — three warm-up and
twenty timed. All forty-six failed, so the scenario yields no comparison. The
two arms fail in equal numbers:

| Arm | Warm-up refusals | Timed refusals |
| --- | ---: | ---: |
| `polyasm` | 3 | 20 |
| `wasmtime` | 3 | 20 |

The client's stderr for those forty-six requests, in
[`data/raw/client-errors.txt`](data/raw/client-errors.txt), holds 46
`invalid data` lines — one per failed request — and 22
`bench-http: expected status 200 but got 400` lines. The client writes both
arms' diagnostics to one file without a per-arm tag, so the file establishes
that 22 of the 46 requests were answered with a `400` and that the remaining 24
produced a response the client could not complete, but it does not attribute
either count to one arm.

Because the request fails on both engines, it is a property of the request this
campaign constructed, not a difference between the engines. The per-round
refusals are in
[`data/raw/gateway-refusals.tsv`](data/raw/gateway-refusals.tsv).

### 5.4 `lakehouse-q6` — refused by **both** engines

Run over the 50 Parquet files of the lineitem dataset at depth 8, with the path
list newline separated as both the runner and the guest require. The verbatim
output of both arms is in
[`data/raw/q6-refusal.txt`](data/raw/q6-refusal.txt):

Wasmtime arm:

```text
POLYASM_WORK_REJECT workload=q6 stage=invoke
Error: Error { kind: Other }
```

PolyASM arm:

```text
POLYASM_WORK_BOOTSTRAP workload=q6 queries=1 input_bytes_per_query=22987810715 output_bytes_per_query=8 epoch=1 fingerprint=15129310314973341739 optimal=0
POLYASM_WORK_REJECT workload=q6 stage=bootstrap-execute
POLYASM_WORK_REJECT workload=q6 stage=bootstrap
Error: Error { kind: InvalidData }
```

The two arms fail at different points. The Wasmtime arm fails inside its single
guest invocation. The PolyASM arm gets one stage further in its own sequence:
it decodes the module, admits its work table, reads a complete workload
geometry of 22 987 810 715 input bytes, plans a non-optimal bootstrap at plan
epoch 1, and then fails executing that bootstrap. Neither arm printed a guest
trap location, so in both cases the guest returned an error rather than
trapping. Neither arm terminated on a declared execution budget.

## 6. Which engine actually executed each guest

Every PolyASM gateway record carries the lane its plan selected and the engine
that actually completed each guest region. These are the eleven records the
PolyASM gateway published in this campaign, one per admitted module, read from
[`data/raw/gateway-polyasm-stderr.txt`](data/raw/gateway-polyasm-stderr.txt):

| Module | Regions selected on the Wasm lane | Regions selected on the native lane | Regions completed by the PolyASM machine | Regions completed by the internal Wasm engine | Regions completed by Cranelift-compiled native code | Plan optimal |
| --- | ---: | ---: | ---: | ---: | ---: | --- |
| `s3_root_get` | 10 | 0 | 10 | 0 | 0 | yes |
| `s3_root_post` | 11 | 0 | 11 | 0 | 0 | yes |
| `s3_bucket_put` | 14 | 0 | 14 | 0 | 0 | yes |
| `s3_bucket_head` | 10 | 0 | 10 | 0 | 0 | yes |
| `s3_bucket_get` | 14 | 0 | 14 | 0 | 0 | yes |
| `s3_bucket_delete` | 12 | 0 | 12 | 0 | 0 | yes |
| `s3_object_put` | 15 | 0 | 15 | 0 | 0 | yes |
| `s3_object_head` | 11 | 0 | 11 | 0 | 0 | yes |
| `s3_object_get` | 13 | 0 | 13 | 0 | 0 | yes |
| `s3_object_post` | 15 | 0 | 15 | 0 | 0 | yes |
| `s3_object_delete` | 11 | 0 | 11 | 0 | 0 | yes |

The ePipe consumer prints the same information per region and per candidate.
Counted over all eleven of its runs
([`data/raw/epipe-candidate-census.txt`](data/raw/epipe-candidate-census.txt)):

| Quantity | Count |
| --- | ---: |
| placement candidates offered, in total | 450 978 |
| of those, offered on the local native target `Native(X86_64)` | 29 436 |
| placement candidates offered on the internal Wasm target | 266 838 |
| candidates that are not reference-only and have region telemetry available | 0 |
| candidates that are reference-only and have region telemetry available | 210 771 |
| guest regions actually reached | 33 |
| guest regions that took the internal Wasm lane and fell back to the PolyASM machine | 33 |
| guest regions completed by Cranelift-compiled native code | 0 |

Every measured scenario in this campaign, on both embedders, executed every one
of its guest regions on the PolyASM bytecode machine. What that means is in
[`ANALYSIS.md`](ANALYSIS.md).

## 7. Machine conditions during the measurement

The machine was not quiesced: it has 48 cores and other work was compiling on
cores this campaign did not use. An independent sampler recorded the system
load every five seconds for the whole measurement window; its trace is in
[`data/raw/LOAD-DURING-CAMPAIGN.tsv`](data/raw/LOAD-DURING-CAMPAIGN.tsv).

| Window | Phase | One-minute load average, min | max |
| --- | --- | ---: | ---: |
| 11:03:30–11:07:00 | twelve gateway scenarios, both blocks | 1.35 | 2.11 |
| 11:02:00–11:15:00 | the whole measurement window | 1.12 | 4.04 |

On 48 cores that is between 2% and 8% occupancy. Both arms were pinned, and
each arm's gateway and client had a core to themselves.

### Drift inside a block

Because the two gateway arms run in separate blocks rather than interleaved, a
slow drift within a block would be indistinguishable from an engine effect.
Splitting each arm's twenty timed rounds into a first and a second half and
comparing the two medians measures that directly:

| Arm | Largest drift across the block | Where |
| --- | ---: | --- |
| `polyasm` | +0.3% | `s3-object-post` |
| `wasmtime` | −70.5% | `s3-bucket-put` |

The PolyASM arm is flat: its half-to-half drift is at most 0.3% in absolute
value in every one of its twelve scenarios. The Wasmtime arm drifts by more
than 10% in exactly the three object-store *write* scenarios — `s3-bucket-put`
(−70.5%), `s3-object-put` (−58.0%) and `s3-object-post` (−17.8%) — and by at
most 3.2% in the other nine. In all three the second half is the **faster**
one, so three warm-up rounds did not fully warm those write paths and the
Wasmtime arm's first half is charged with the remainder. That drift therefore
makes the Wasmtime arm look slower than it steadily is, which moves the
reported ratios *down*: the true separation in those three scenarios is at
least as large as the table in §3 states, not smaller.
