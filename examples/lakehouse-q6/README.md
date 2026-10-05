# Lakehouse Q6

Builds a WebAssembly guest, generates a small Parquet input and executes Q6. Use --module and --path to supply your own artifacts.

```sh
just example lakehouse-q6
just example lakehouse-q6 --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).

## Pod works

The guest's `works` feature publishes the deployment pods' steps as wasm-direct works, each in the process working directory the polylogy node agent maps from the container's `workingDir`:

| Work | Pod step | Working directory |
|---|---|---|
| `lakehouse/prepare-volume` | `prepare-new-volume` | volume root |
| `lakehouse/generate` | `generate-sf100-lineitem`: 50 Parquet files with the four Q6 columns of `lineitem` (scale factor 1 value domains) | volume root |
| `lakehouse/materialize` | `materializer`: `control/materialization.json` and `control/MATERIALIZATION_COMPLETE` | volume root |
| `lakehouse/result-return` | `wasm-result-return`: Q6 over the completed materialization, again on every change | `lakehouse/` |

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p lakehouse-q6-guest --features works \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

The Q6 runner's artifact builds with the default feature set and publishes its one work.

## Q6 over wasm-direct-fs

The `fs` feature (`works` plus `wasm-direct-fs`) adds two works that run Q6
over a wasm-direct-fs table. Each reads one JSON request from standard
input and prints one JSON answer. `#[export]` kebab-cases its names, so the
runner selects `q6-fs` as `q-6-fs`.

| Work | Request | Answer |
|---|---|---|
| `lakehouse/generate-fs` | `files`, `rows` (50 and 120000 when left out) | `files`, `rows`, `bytes`, `millis`: `generate` at that size in the working directory; file `n` draws seed `n + 1` |
| `lakehouse/import-fs` | `volume`, `root` | `files`, `bytes`, `skipped`, `micros`: `<volume>/lakehouse` copied into the table at `root` under `lakehouse` |
| `lakehouse/q6-fs` | `root`, `directory`, `arrow` (host directory), `width` (reads in flight, default 4) | `revenue`, `files`, `rows`, `bytes`, `micros`, `footer_micros`, `read_micros`, `scan_micros`, and `arrow: {revenue, micros}` when `arrow` is set |

- `q6-fs` lists the directory with `Filesystem::names`, finds each file's
  column extents with `Filesystem::columns`, reads the four Q6 column chunks
  side by side with `Filesystem::read_column` into four reused buffers, and
  runs `scan::q6` over their PLAIN values.
- `scan::Bounds` builds the Q6 constants from each column's decimal scale by
  the rules of `q6_batch`. The scan tests the ship date first and loads the
  other three columns only for the rows it lets through. A product scale at
  or below the output scale rescales the file total once; a larger one
  rescales each row.
- The file total runs through
  `marker::<Accelerator, arch::Host, _>(scan::q6_scan)(dates, discounts,
  quantities, prices, &bounds, &mut total)`: four column slices, the C-layout
  `Bounds` and the C-layout `Total` (`i128` revenue, overflow flag at offset
  16). A host whose admission thread finds the native `Q6Scan` kernel of
  `crates/wasm-direct-dylib-polytime/src/offload/native.rs` equal to the
  callee on the PolyASM interpreter's probes runs that kernel over guest
  memory; every other host runs the guest body. Both answer the same
  revenue.
- The `arrow` arm runs `q6_files` over the host files of the same names under
  the same clock, so one answer carries both revenues and both times.

- Over 50 files (6.0M rows, 168 MB of column chunks in the page cache) on
  the io-uring eDMA, `q6-fs` answers in 86.8–86.9 ms on the LLVM lane
  (footers 3.3 ms, reads 31.6 ms, scan 51.5 ms) and in 200.5–200.6 ms on the
  Cranelift lane (footers 5.5 ms, reads 149 ms, scan 44 ms), with the same
  revenue as the `arrow` arm (166–168 ms LLVM, 1.24 s Cranelift).
  `import-fs` of the same files takes 8.8 s (Cranelift) and 9.6 s (LLVM),
  most of it SHA-256 content keys on the guest lane.
- The `fs` works build on the LLVM lane: rustc's LLVM backend lowers the
  crate and `polyasm-llvm-emit` (`contrib/polytime-frontend-llvm`) writes
  the `.poly`.

```sh
cargo build --release -p polytime-frontend-llvm --features std,tracing --bin polyasm-llvm-emit
POLYASM_LLVM_EMITTER=$PWD/target/release/polyasm-llvm-emit \
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
cargo +polyasm-stage1-current build --release --lib -p lakehouse-q6-guest --features fs \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cd /mnt/build/q6/volume && wasm-direct run --namespace lakehouse --name generate lakehouse_q6_guest.poly
echo '{"volume":"/mnt/build/q6/volume","root":"/mnt/build/q6/root"}' |
    wasm-direct run --edma-kind io-uring --namespace lakehouse --name import-fs lakehouse_q6_guest.poly
echo '{"root":"/mnt/build/q6/root","directory":"lakehouse","arrow":"/mnt/build/q6/volume/lakehouse"}' |
    wasm-direct run --edma-kind io-uring --namespace lakehouse --name q-6-fs lakehouse_q6_guest.poly
```

## Resident Q6 route (`gateway-fs`)

The `gateway-fs` feature (`fs` plus `spin`) publishes `GET /q6-fs` in place
of `/q6` as the artifact's one gateway route (`src/route.rs`). The guest
instance of a `wasm-direct gateway` serving thread lives across requests,
so the four Q6 column buffers of every file stay in guest memory between
queries (`src/content.rs`), keyed by the object key `Filesystem::stat`
answers: a key that stands answers from the resident buffers, a new key (a
new or rewritten file) reads its columns from the table once, and the keys
a query leaves out drop their buffers.

| Query | Answer |
|---|---|
| `root`, `directory`, `width` (reads in flight, default 4), `evict` (drop the resident buffers first) | `revenue`, `files`, `resident`, `rows`, `bytes`, `micros`, `stat_micros`, `read_micros`, `scan_micros` |

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p lakehouse-q6-guest --features gateway-fs \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cp lakehouse_q6_guest.poly serve/ && wasm-direct gateway --edma-kind io-uring --watcher-dir serve \
    --addr 127.0.0.1:9000 --max-local-threads 1
curl 'http://127.0.0.1:9000/q6-fs?root=/mnt/build/q6/root&directory=lakehouse'
```

Per query over the 50 imported files (6.0M rows, 168 MB of Q6 columns),
io-uring eDMA, machine-host AOT emitter, mean [95% interval] in ms; A1 is a
runtime whose `Kernel::ALL` offers `Sha256` alone (the guest body scans),
A2 the runtime with `Q6Scan` (`benchmarks/q6-host-arm-*`):

| Guest lane | Query | A1 pass | A2 pass | A2/A1 pass | A1 scan | A2 scan | A2/A1 scan |
|---|---|---|---|---|---|---|---|
| Cranelift | warm (resident) | 40.7 [40.6, 40.9] | 17.5 [16.9, 18.2] | 0.423 [0.410, 0.438] | 37.9 | 14.9 | 0.385 [0.371, 0.400] |
| Cranelift | cold (`evict=true`) | 85.8 [85.4, 86.2] | 63.4 [62.3, 64.6] | 0.737 [0.724, 0.751] | 35.0 | 16.3 | 0.463 [0.450, 0.476] |
| LLVM | warm (resident) | 113.1 [113.0, 113.2] | 20.9 [20.5, 21.3] | 0.184 [0.181, 0.188] | 111.1 | 19.1 | 0.171 [0.167, 0.174] |
| LLVM | cold (`evict=true`) | 155.0 [154.7, 155.3] | 65.5 [65.0, 65.9] | 0.422 [0.419, 0.425] | 107.8 | 18.8 | 0.174 [0.173, 0.175] |

- Every answer of both arms and both lanes carries revenue 1227401407018,
  the revenue of the `arrow` arm of `q6-fs`.
- The admission of `q6_scan` against the PolyASM interpreter takes 3.5 s
  (LLVM) and 5.1 s (Cranelift) from the image's open on its own thread; a
  call ahead of its end runs the guest body.
- The cold read of 50 files takes 45–48 ms on both lanes once released column
  buffers return to use (`3rd/contrib/dlmalloc`, a request of a heap page or
  more through the bins; `benchmarks/dlmalloc-page-reuse-*`).
- The LLVM-lane guest body of `q6_scan` runs as `optnone` code: the PolyASM
  rustc marks every marked callee `noinline` and `optnone`
  (`compiler/rustc_codegen_llvm/src/attributes.rs::preserve_polyasm_callable`
  of `3rd/contrib/rust`), so its loop keeps every value in frame slots and
  copies each column value through `MemoryCopy`; the Cranelift-lane body is
  the optimized lane scan.

## NPU hint (`npu`)

The `npu` feature changes the call site of `scan::q6_scan` to
`marker::<Accelerator, arch::Npu, _>`; the model code stays the same. The
callee takes its ten argument words in registers, so a gateway on the LLVM
AOT emitter (`--polytime-emitter llvm`) serves it through the linear class
(`contrib/polytime-machine-npu/docs/furiosa/rngd/LINEAR_OFFLOAD.md`):

- `contrib/polytime-fxb-compiler/src/native_scan.rs` replaces the record with
  a PE core body once it agrees with the filtered product sum on eight
  PolyASM interpreter probes; the total keeps exact `i128` products.
- A polylogy claim leases a free RNGD card. Each call moves only the pages of
  its four columns and bounds the card lacks or holds stale, so the column
  buffers `src/content.rs` keeps for an object key stay on the card while
  that key stands, and an `evict=true` query moves them again.
- `POLYTIME_PLACEMENT` places each call on the lane body, the host `Q6Scan`
  kernel or the card; the default `efficiency` scores `E = host / (device +
  transfer + launch)` with `polylogy_graph::offload_efficiency` and offloads
  above 1.1.

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p lakehouse-q6-guest --features gateway-fs,npu \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cargo build --release -p wasm-direct --no-default-features --features npu,runtime-jit,wasm-direct-dylib-polytime/llvm
cp lakehouse_q6_guest.poly serve/ && wasm-direct gateway --edma-kind io-uring --polytime-emitter llvm \
    --watcher-dir serve --addr 127.0.0.1:9000 --max-local-threads 1
```

The measurements of every placement live in `benchmarks/q6-npu-arm-*`.

## Placement A/B (`benchmarks/q6-placement-*`)

Arms A1–A5 serve `/q6-fs` from one gateway build on the NPU node VM (one
RNGD card from a polylogy claim, `--polytime-emitter llvm`,
`--max-local-threads 1`, Cranelift-lane guest with `gateway-fs,npu`) over
the 50-file set (6.0M rows, 168 MB of Q6 columns) and the same 50 files at
ten times the rows (60M rows, 1.68 GB). Four alternating blocks × 8 rounds of
(cold, warm, warm) per size; pass mean [95% interval] in ms, guest-pass
throughput in M rows/s, ratio to A2 with its Welch interval:

| Arm | Query | 6.0M pass | 6.0M M rows/s | 6.0M ×A2 | 60M pass | 60M M rows/s | 60M ×A2 |
|---|---|---|---|---|---|---|---|
| A1 lane body | cold | 49.6 [46.1, 53.2] | 125 [117, 132] | 1.58 [1.44, 1.73] | 348 [335, 361] | 174 [168, 181] | 1.96 [1.88, 2.04] |
| A1 lane body | warm | 22.5 [21.2, 23.7] | 279 [266, 292] | 3.30 [3.09, 3.52] | 223 [215, 230] | 274 [266, 283] | 4.96 [4.80, 5.13] |
| A2 host kernel | cold | 31.5 [29.2, 33.9] | 197 [185, 208] | 1 | 177 [174, 180] | 339 [334, 345] | 1 |
| A2 host kernel | warm | 6.74 [6.46, 7.02] | 912 [878, 947] | 1 | 44.5 [44.2, 44.7] | 1350 [1342, 1357] | 1 |
| A3 card, every call | cold | 203 [194, 211] | 30.0 [28.8, 31.2] | 6.49 [6.01, 7.02] | 1538 [1496, 1580] | 39.2 [38.2, 40.2] | 8.66 [8.40, 8.93] |
| A4 card, every call | warm | 116 [116, 116] | 51.8 [51.6, 51.9] | 17.4 [16.7, 18.1] | 1041 [1039, 1043] | 57.6 [57.6, 57.7] | 23.4 [23.3, 23.5] |
| A5 placed by E | cold | 28.8 [28.3, 29.3] | 209 [205, 212] | 0.93 [0.87, 0.99] | 180 [174, 186] | 336 [325, 348] | 1.01 [0.98, 1.05] |
| A5 placed by E | warm | 6.60 [6.48, 6.72] | 914 [898, 931] | 0.99 [0.95, 1.03] | 44.8 [44.5, 45.0] | 1341 [1334, 1349] | 1.01 [1.00, 1.01] |

- Every answer of every arm carries one revenue per size:
  1227401407018 (6.0M rows) and 12333248125362 (60M rows).
- Bytes per query: a cold query reads 168 MB / 1.68 GB from the table in
  every arm. A3 moves 168.4 MB / 1680.4 MB up to the card at 8.9–9.3 GB/s
  (A3 scan minus A4 scan); A4 moves 0.21 MB up (the rewritten bounds page of
  each call) and 850 B down (50 totals of 17 B); A1, A2 and A5 move 0 B.
- The A3 read part (67 ms / 316 ms against 21 ms / 87 ms for A2) carries a
  write fault on every card-held page the refill reaches.
- A5 scores E on every call past the two first runs on the card: 5192 of
  5200 calls per size go to the host kernel, with E in 0.025–0.061 (6.0M
  rows) and 0.032–0.076 (60M rows); cold queries score higher (0.051,
  0.066) than warm ones (0.033, 0.035) because the host kernel runs slower
  on freshly read columns. A5 equals A2 within its interval at both sizes.
- Per call (operand bytes 3.36 MB / 33.6 MB): host kernel 0.084 / 0.81 ms,
  card body 2.2 / 20.6 ms (1.5–1.6 GB/s), launch 0.025 ms, upload of the
  columns 0.37 / 3.6 ms. An upload alone exceeds the host kernel, so columns
  the card lacks keep E at or below 0.23 for any card body. Card-resident
  columns cross E = 1.1 at a card call of 0.051 ms (66 GB/s, 6.0M rows) or
  0.71 ms (47 GB/s, 60M rows): 29–43 times the PE core body.
- `POLYTIME_PLACEMENT_REPORT=<calls>` prints one placement tally per that
  many calls (calls per side, bytes up and down, E min/mean/max, pending
  bytes); the benchmark sets it to the file count, one tally per query.
