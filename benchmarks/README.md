# benchmarks

One directory per benchmark kind. Each kind is self-contained and carries the
same four things:

| File | Contents |
| --- | --- |
| `README.md` | what the benchmark measures, its preconditions, and a copy-and-run reproduction script |
| `RESULTS.md` | the measurements as measured — tables with units and sample counts, no interpretation |
| `ANALYSIS.md` | what the numbers mean, what they fail to prove, and the confounds |
| `data/raw/` + `data/processed/` | the data, with raw and processed kept apart and labelled |

`data/raw/` holds bytes exactly as the harness produced them. `data/processed/`
holds tables derived from those bytes; every processed file states which raw
file it came from, and where a derived statistic duplicates one the harness
also printed, the derivation asserts equality rather than trusting either.

## Rules these directories follow

1. **No number appears in a `RESULTS.md` that was not measured.** Every figure
   traces to a file in `data/raw/` produced by a run recorded in that kind's
   `ENVIRONMENT.txt`.
2. **A kind with a harness but no completed run says so.** Its `RESULTS.md`
   contains no table. That is a correct deliverable, not an unfinished one.
   Five of the kinds below are in that state, and each names the specific
   obstacle.
3. **Reproduction scripts are embedded, not linked.** Each `README.md` carries
   the script inline so the directory stands alone.
4. **Failures are recorded.** Where a run was attempted and did not complete,
   the transcript is kept in `data/raw/` and the reason is analysed rather
   than omitted.
5. **Every host and guest binary is built with the `production` Cargo
   profile.** `production` inherits `release` and adds `lto = "fat"`,
   `strip = true` and `debug = false`. Each kind's `README.md` names the
   profile in its build commands, and each `RESULTS.md` states it beside the
   numbers. Where a kind's binaries were *not* built that way and cannot be —
   because they came out of a pre-built artifact, or because the crate's
   workspace declares no such profile — that kind says so in its own
   `README.md` and `RESULTS.md`, with the profile the numbers actually came
   from. Two kinds carry timing that is measured with `cargo bench`, which
   selects the workspace `[profile.bench]`; those two say so, and their
   harnesses refuse to run under any profile with `debug_assertions` on.

## Kinds with recorded measurements

| Kind | What it measures | Recorded run |
| --- | --- | --- |
| [`feriver`](feriver/) | RV32I dual-model co-verification throughput, twelve workload × error-rate cells, against the published 5.31 MIPS peak of <https://arxiv.org/pdf/2504.05284> | 252 samples, 2026-08-25 |
| [`wasm-guard`](wasm-guard/) | paired A/B timing of one byte-identical artifact with proven-safe memory guards elided versus retained | 21 pairs, 2026-08-25 |
| [`lane-placement`](lane-placement/) | one module emitted to ten targets, then run pinned to the portable lane versus automatically placed under an exhaustive optimality proof | 15 runs, 2026-08-25 |
| [`engine-parity`](engine-parity/) | one module executed on three engines, output oracle checked every time | 45 executions, 2026-08-25 |
| [`cross-isa`](cross-isa/) | the same bytecode executed on x86-64 natively and on AArch64 and RISC-V 64 under emulation, two engines each, with forgery-controlled reports | 60 executions, 2026-08-25 |
| [`epipe-containment`](epipe-containment/) | whether a recycled shared-region slot reaches downstream code, with and without a point-of-use epoch gate | 200 trials per arm, 2026-08-25 |

## Kinds with a harness but no completed run

Each names its own obstacle; none has a filled results table.

| Kind | What it would measure | Why nothing is recorded |
| --- | --- | --- |
| [`epipe-exact`](epipe-exact/) | five-arm shared-region transport comparison — guest, host, window, pipe, TCP — over 2 880 primary rows at 1 GiB per stream | needs `systemd-run` with memory accounting, cgroup v2 with `pids.peak`, Landlock, `strace`, distinct CPU placements, six prebuilt artifacts, and days of wall time; it aborts rather than degrading |
| [`epipe-cxl-campaigns`](epipe-cxl-campaigns/) | the same transport through three standalone campaign drivers with failure-inclusive statistics | the primary and capability drivers stamp provenance by invoking `git`, which was not available to be invoked here |
| [`module-replacement`](module-replacement/) | three unchanged Wasm guests served by two different engines in both engine orders, 72 pairs | needs passwordless `sudo`, a specific controller UID, the bootstrapped toolchain with a canonical sysroot, and six build target directories |
| [`lakehouse-q6`](lakehouse-q6/) | TPC-H query 6 over 50 SF100 Parquet files under two engines, with an independently known result oracle | **attempted 2026-08-25 and failed**: the guest trapped during bootstrap execution. The transcript is kept in `data/raw/` and analysed |
| [`cxl-transport`](cxl-transport/) | intra-node transport statistics plus two-node TCP/RDMA baselines, cross-node region portability, and per-page emulation cost | the comparative arms need a second physical host over RoCE with version-matched `perftest`; the harness refuses placeholder configuration |
| [`s3-object-store`](s3-object-store/) | GET/PUT throughput against two S3 implementations across a seven-point size sweep | 100 epochs × 28 cells × 60 s is days of wall time, and the harness requires exclusive use of the host |

## Other directories

Directories not listed in the two tables above belong to separate,
independently maintained efforts and do not necessarily follow the four-file
layout. Consult each such directory directly for its own state; nothing in
this index describes them.

## Reading a results table honestly

Three cautions apply across the measured kinds and are repeated in each
`ANALYSIS.md` where they bite:

- **Every recorded run shared its host with an unrelated build-and-test
  workload.** Where a benchmark pins itself to one CPU this bounds the effect;
  where it does not, the spread in the raw samples shows it directly. Each
  kind's `ANALYSIS.md` identifies the specific samples affected.
- **Process-level wall clocks are not engine measurements.** Several kinds time
  a whole process for a workload that runs in microseconds. Those numbers are
  reported because they are what the harness produced, and their `ANALYSIS.md`
  files say plainly that they support no ranking.
- **Microbenchmark magnitudes do not transfer.** A guard-elision saving
  measured on 256 provably-safe accesses in a near-empty function, or a lane
  ratio measured on a five-instruction C unit, describes that shape and no
  other.
