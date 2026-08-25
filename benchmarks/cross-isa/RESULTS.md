# Cross-ISA execution matrix — results

Measurements only. Interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

**Source of every number below:** the three JSON reports in `data/raw/`,
produced on 2026-08-25 by `hack/polyasm/cross_isa_matrix.py run` on the host
described in `data/raw/ENVIRONMENT.txt`, and aggregated in
`data/processed/cross-isa-medians.csv`.

**Run identity:** 3 ISAs × 2 orders × 5 pairs × 2 engines = **60 timed process
executions**. Each measurement is `time.monotonic_ns()` around the whole
`polytime run` process.

**Cargo profile: `production`.** All three `polytime` runners were built with
`--profile production`, which inherits `release` and adds `lto = "fat"`,
`strip = true` and `debug = false`. No number in this directory comes from a
binary built with any other profile. Runner sizes: 8 520 032 B native x86-64,
7 996 896 B AArch64, 9 270 952 B RISC-V 64.

## Portability outcome

| ISA | Environment | Executions | All produced `Hello, PolyASM!\n` | Module digest bound |
| --- | --- | ---: | --- | --- |
| x86_64 | native | 20 | yes | `6dad2a59…d5fb41c2` |
| aarch64 | qemu-user | 20 | yes | `6dad2a59…d5fb41c2` |
| riscv64 | qemu-user | 20 | yes | `6dad2a59…d5fb41c2` |

All three reports bind the same 64-hex module digest
`6dad2a598432197cbf4a1cc074f922cd69c106e8159017dbb9142165d5fb41c2` and the
same artifact identity (device, inode, mtime, path, size = 718 bytes). A
mismatch on any of these is a rejection, not a warning. `verify
--negative-controls` exited 0, so every forgery control was rejected as
required.

`elapsed_ns` was strictly positive and intervals were strictly non-overlapping
across all 60 executions; the harness rejects the report otherwise.

## Timings — native x86-64

Claim label the harness stamped: `native-host-observation-only`.
Five pairs per order, one median per (order, engine) cell.

| Order | Engine | Role | Samples | Min (ns) | Median (ns) | Max (ns) | Mean (ns) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| high-portable | ebpf | high-performance | 5 | 1 023 680 | 1 065 668 | 1 439 441 | 1 141 925.8 |
| high-portable | interpreter | portable-baseline | 5 | 636 228 | 665 930 | 755 664 | 690 778.6 |
| portable-high | ebpf | high-performance | 5 | 961 721 | 990 144 | 1 304 868 | 1 087 479.8 |
| portable-high | interpreter | portable-baseline | 5 | 608 710 | 658 103 | 821 905 | 679 439.8 |

## Timings — AArch64 under `qemu-user`

Claim label the harness stamped: `emulated-comparative-only`.

| Order | Engine | Role | Samples | Min (ns) | Median (ns) | Max (ns) | Mean (ns) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| high-portable | ebpf | high-performance | 5 | 116 706 119 | 117 962 987 | 119 633 679 | 117 939 055.4 |
| high-portable | interpreter | portable-baseline | 5 | 23 469 530 | 23 595 636 | 23 840 762 | 23 623 630.2 |
| portable-high | ebpf | high-performance | 5 | 117 058 779 | 118 644 273 | 130 467 260 | 121 436 357.0 |
| portable-high | interpreter | portable-baseline | 5 | 23 480 415 | 23 810 064 | 24 185 585 | 23 823 953.2 |

## Timings — RISC-V 64 under `qemu-user`

Claim label the harness stamped: `emulated-comparative-only`.

| Order | Engine | Role | Samples | Min (ns) | Median (ns) | Max (ns) | Mean (ns) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| high-portable | ebpf | high-performance | 5 | 95 957 645 | 98 732 627 | 117 749 976 | 101 800 459.0 |
| high-portable | interpreter | portable-baseline | 5 | 19 563 304 | 19 963 127 | 21 884 428 | 20 258 134.2 |
| portable-high | ebpf | high-performance | 5 | 95 827 393 | 96 066 525 | 97 162 325 | 96 319 768.2 |
| portable-high | interpreter | portable-baseline | 5 | 19 399 392 | 19 487 695 | 19 909 736 | 19 581 872.8 |

## Engine ratio per ISA

`ebpf median ÷ interpreter median`, computed from the medians above. Above 1
means the `ebpf` engine took longer for this artifact.

| ISA | high-portable order | portable-high order |
| --- | ---: | ---: |
| x86_64 (native) | 1.600 | 1.505 |
| aarch64 (qemu-user) | 4.999 | 4.983 |
| riscv64 (qemu-user) | 4.946 | 4.930 |

## Order sensitivity

`portable-high median ÷ high-portable median` for the same engine. Above 1
means that engine was slower when it ran second in the pair.

| ISA | ebpf | interpreter |
| --- | ---: | ---: |
| x86_64 (native) | 0.929 | 0.988 |
| aarch64 (qemu-user) | 1.006 | 1.009 |
| riscv64 (qemu-user) | 0.973 | 0.976 |

## Emulation cost

Median under `qemu-user` divided by the native x86-64 median for the same
(order, engine) cell. This is the cost of the emulator, not a property of any
ISA.

| ISA | ebpf, high-portable | interpreter, high-portable | ebpf, portable-high | interpreter, portable-high |
| --- | ---: | ---: | ---: | ---: |
| aarch64 | 110.7× | 35.4× | 119.8× | 36.2× |
| riscv64 | 92.6× | 30.0× | 97.0× | 29.6× |

## Fixed run parameters

| Parameter | Value | Where it is fixed |
| --- | --- | --- |
| `SAMPLES_PER_ORDER` | 5 | harness constant |
| orders | `high-portable`, `portable-high` | harness constant |
| oracle | `Hello, PolyASM!\n` | harness constant |
| schema | `polyasm-cross-isa-matrix-v2` | harness constant |
| engines | `ebpf` (`polyasm-user-ebpf`), `interpreter` (`polyasm-interpreter`) | harness constant |
| warmups | none | the harness performs no warmup |
| Cargo profile | `production` (`release` + `lto = "fat"`, `strip = true`, `debug = false`) | all three runners |
