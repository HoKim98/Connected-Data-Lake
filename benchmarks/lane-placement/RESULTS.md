# Automatic lane placement — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:** `data/raw/portable-records.tsv` and
`data/raw/placement-run-01.txt`, produced on 2026-08-25 by the script in
[`README.md`](README.md) on the host described in `data/raw/ENVIRONMENT.txt`.

**Run identity:** 15 runs. Each run is one pinned execution plus one
automatically placed execution of the same `w3.poly` bytes, 30 `polytime run`
processes in total. No warmup, no CPU pinning.

**Cargo profile: `production`.** The `polytime` binary that produced every
figure below was built with `--profile production`, which inherits `release`
and adds `lto = "fat"`, `strip = true` and `debug = false`. No number in this
directory comes from a binary built with any other profile.

## Emission outcome

Ten targets, ten non-empty artifacts, from one module. Sizes as recorded.

| Emission target | File | Bytes |
| --- | --- | ---: |
| `ebpf` | `emit.ebpf` | 728 |
| `xdp` | `emit.xdp` | 728 |
| `wasm` | `emit.wasm` | 81 |
| `rust` | `emit.rust` | 3 539 |
| `native:x86_64` | `emit.native-x86_64` | 520 |
| `native:aarch64` | `emit.native-aarch64` | 520 |
| `native:riscv64` | `emit.native-riscv64` | 536 |
| `verilog:xilinx-zynq-7000-100mhz` | `emit.verilog-xilinx-zynq-7000-100mhz` | 4 280 |
| `verilog:xilinx-alveo-u250-250mhz` | `emit.verilog-xilinx-alveo-u250-250mhz` | 4 308 |
| `verilog:intel-agilex-300mhz` | `emit.verilog-intel-agilex-300mhz` | 4 296 |

## Placement outcome, per run

Identical across all 15 runs:

| Property | Value | Runs holding it |
| --- | --- | ---: |
| answer of the pinned portable run | `2` | 15 / 15 |
| answer of the automatically placed run | `2` | 15 / 15 |
| `proof=ExhaustiveFixedCharge optimal=true` | present | 15 / 15 |
| kept lanes (`available=true` candidates) | 4 | 15 / 15 |
| kept lane set | `EbpfUser`, `Wasm`, `EbpfKernel`, `VerilogEmulator` | 15 / 15 |
| cheapest kept lane | `EbpfUser` | 15 / 15 |
| routed lane | `EbpfUser` | 15 / 15 |
| route outcome | `offload` | 15 / 15 |
| `fallback_regions=` | 0 | 15 / 15 |
| portable `Wasm` lane kept and strictly costlier than the routed lane | holds | 15 / 15 |

The cost *order* of the four kept lanes is not identical across runs. In 9 of
the 15 runs it is `EbpfUser < Wasm < EbpfKernel < VerilogEmulator`; in the
other 6 the middle pair swaps to `EbpfUser < EbpfKernel < Wasm <
VerilogEmulator`. The `Wasm` and `EbpfKernel` medians are 21 489 ns and
21 999 ns, so those two lanes are not separated by this measurement. The
cheapest and the costliest lane never change.

All 15 placement transcripts have the identical row structure: one
`placement:`, one `host-identity:`, one `paper-reference:`, nine `candidate:`,
one `prepared:`, one `executed:`, one `routed:`, one `stats:`, and the answer.

Of the nine candidates, five are unavailable for stated reasons that do not
change between runs:

| Candidate | `available` | `reason` |
| --- | --- | --- |
| `target=Native(X86_64) lane=OtherDevice` generation 2 | false | `PrepareRejected` |
| `target=Ebpf lane=EbpfUser` generation 2 | **true** | `Ready` |
| `target=Wasm lane=Wasm` generation 2 | **true** | `InternalWasm` |
| `target=Ebpf lane=EbpfKernel` generation 2 | **true** | `Ready` |
| `target=Verilog("xilinx-zynq-7000-100mhz") lane=VerilogEmulator` generation 2 | **true** | `Ready` |
| four generation-1 candidates (`Ebpf`/`EbpfKernel`, `Ebpf`/`EbpfUser`, `Verilog`/`VerilogEmulator`, `Wasm`/`Wasm`) | false | `BootstrapDeferred` |

The `EbpfKernel` generation-2 candidate is `Ready` here and carries
`runtime-fingerprint=polyasm-raw-bpf-syscall-v1`; the kernel BPF path was
therefore reachable on this host at the time of this run.

## Per-run measurements

`pinned` and `placed` are whole-process wall clocks. The four lane columns
are the `configured-total-ns` values the placer measured for each kept lane
during the placed run.

| Run | pinned (ns) | placed (ns) | EbpfUser (ns) | Wasm (ns) | EbpfKernel (ns) | VerilogEmulator (ns) | Wasm ÷ EbpfUser |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 2 489 514 | 4 168 207 | 7 521 | 21 964 | 22 049 | 262 291 | 2.920 |
| 2 | 2 684 168 | 4 045 997 | 8 146 | 22 041 | 27 221 | 268 057 | 2.706 |
| 3 | 2 554 588 | 4 243 056 | 7 263 | 21 250 | 20 450 | 259 988 | 2.926 |
| 4 | 2 599 956 | 4 009 571 | 8 562 | 24 668 | 24 689 | 249 176 | 2.881 |
| 5 | 2 677 611 | 4 073 654 | 8 745 | 25 874 | 22 084 | 263 966 | 2.959 |
| 6 | 2 694 540 | 4 348 577 | 8 022 | 21 489 | 21 836 | 256 514 | 2.679 |
| 7 | 2 679 543 | 4 275 387 | 7 609 | 22 296 | 21 537 | 253 540 | 2.930 |
| 8 | 2 598 806 | 4 399 330 | 7 562 | 21 003 | 23 549 | 274 644 | 2.777 |
| 9 | 2 739 424 | 4 287 737 | 7 604 | 21 336 | 22 088 | 262 144 | 2.806 |
| 10 | 2 449 798 | 4 532 903 | 7 975 | 29 159 | 23 847 | 255 192 | 3.656 |
| 11 | 2 323 867 | 4 099 729 | 8 118 | 20 538 | 21 999 | 251 148 | 2.530 |
| 12 | 2 420 076 | 3 986 052 | 7 654 | 20 721 | 21 803 | 257 034 | 2.707 |
| 13 | 2 411 515 | 4 081 843 | 7 842 | 23 993 | 20 030 | 260 733 | 3.060 |
| 14 | 2 385 464 | 3 885 675 | 7 076 | 20 156 | 19 882 | 250 799 | 2.849 |
| 15 | 2 440 355 | 3 960 800 | 7 685 | 20 994 | 21 571 | 258 213 | 2.732 |

## Summary statistics

Re-derived over the 15 runs. No new measurement.

| Series | Samples | Min | Median | Max | Mean | Stdev |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| pinned process (ns) | 15 | 2 323 867 | 2 554 588 | 2 739 424 | 2 543 281.7 | 134 177.3 |
| placed process (ns) | 15 | 3 885 675 | 4 099 729 | 4 532 903 | 4 159 901.2 | 182 543.2 |
| lane `EbpfUser` (ns) | 15 | 7 076 | 7 685 | 8 745 | 7 825.6 | 449.0 |
| lane `Wasm` (ns) | 15 | 20 156 | 21 489 | 29 159 | 22 498.8 | 2 451.7 |
| lane `EbpfKernel` (ns) | 15 | 19 882 | 21 999 | 27 221 | 22 309.0 | 1 892.1 |
| lane `VerilogEmulator` (ns) | 15 | 249 176 | 258 213 | 274 644 | 258 895.9 | 6 847.1 |

## Ratios

| Ratio | Min | Median | Max |
| --- | ---: | ---: | ---: |
| `Wasm` lane ÷ `EbpfUser` lane | 2.530 | 2.849 | 3.656 |
| `EbpfKernel` lane ÷ `EbpfUser` lane | 2.53 | 2.83 | 3.34 |
| `VerilogEmulator` lane ÷ `EbpfUser` lane | 29.10 | 33.32 | 36.32 |
| placed process ÷ pinned process | 1.507 | 1.629 | 1.850 |

## Solver cost, run 1

From the `placement:` row of `data/raw/placement-run-01.txt`.

| Field | Value |
| --- | ---: |
| `equation` | `paper-indis-2026` version 1 |
| `proof` | `ExhaustiveFixedCharge`, `optimal=true` |
| `objective-scope` | `supplied-bound-metric-snapshot` |
| `initial-states` | 16 |
| `available-states` | 16 |
| `initial-evaluations` | 64 |
| `available-evaluations` | 64 |
| `activation-setup-ns` | 3 915 |
| `activation-variable-ns` | 0 |
| `activation-ns` | 3 915 |
| `region-ns` | 21 603 |
| `objective-ns` | 25 518 |
| `queries` | 1 |
| `input-bytes-per-query` | 0 |
| `output-bytes-per-query` | 0 |

`initial-states` and `initial-evaluations` are the size of the space the
exhaustive proof covered on this host: 16 states and 64 evaluations over the
four kept lanes.

## Lane cost decomposition, run 1

Each `candidate:` row carries its cost components. From
`data/raw/placement-run-01.txt`. The four kept lanes:

| Lane | transport | `activation-setup-ns` | `region-setup-ns` | `variable-ns-per-visit` | `configured-total-ns` |
| --- | --- | ---: | ---: | ---: | ---: |
| `EbpfUser` | `internal-user-ebpf-region-v1` | 3 915 | 17 997 | 3 606 | 7 521 |
| `Wasm` | `internal-wasm-region-v1` | 17 805 | 19 135 | 4 159 | 21 964 |
| `EbpfKernel` | `linux-kernel-region-v1` | 2 273 | 77 464 | 19 776 | 22 049 |
| `VerilogEmulator` | `internal-verilog-region-v1` | 1 503 | 21 283 | 260 788 | 262 291 |

The `configured-total-ns` column matches run 1's `portable` record exactly
(7 521 / 21 964 / 22 049 / 262 291), which is how the record and the
transcript are joined.

All four kept lanes are `generation=2` with
`regional-accounting=ExactPerVisitInclusive` and
`region-telemetry-available=true`. `configured-total-ns` is not the sum of the
other three columns; the setup components are amortized by the accounting rule
rather than added.

The four deferred lanes carry configured, non-telemetric estimates rather than
measured costs, and are recorded here because they are what the transcript
contains:

| Lane | generation | transport | `reason` | `configured-total-ns` |
| --- | ---: | --- | --- | ---: |
| `EbpfKernel` | 1 | `linux-kernel-raw-bpf-v1` | `BootstrapDeferred` | 18 935 000 000 |
| `EbpfUser` | 1 | `internal-user-ebpf` | `BootstrapDeferred` | 18 935 000 000 |
| `VerilogEmulator` | 1 | `internal-verilog-emulator` | `BootstrapDeferred` | 18 935 000 000 |
| `Wasm` | 1 | `local-fixed-memory` | `BootstrapDeferred` | 87 718 000 000 |

Those four are `available=false`, so they are not kept lanes and take no part
in the four-lane count or in the routing decision. The remaining candidate,
`Native(X86_64)` generation 2 on the `internal-cranelift-native` transport,
carries `configured-total-ns=0` with `reason=PrepareRejected`.
