# Lakehouse Q6

The runner builds the WebAssembly guest, writes a five-row `lineitem` sample
into a fresh wasm-direct-fs table and runs TPC-H Q6 on the engine its build
names (`wasmtime` by default, `polyasm` on the PolyASM lane). `--module` names
your own guest, `--root` and `--files` name your own table and its Parquet
files, `--depth` sets the ranged reads in flight per file, `--warmup` and
`--samples` set the invocations, and the result and the timing summary arrive
as one `info` event.

```sh
just example lakehouse-q6
just example lakehouse-q6 --help
```

Local settings belong in the ignored `.env` file. See
[the configuration template](../../.env.example).

## Plain guest, runtime placement

The guest is plain Rust: it reads and writes its files through wasm-direct-fs,
filters and sums in `scan::q6_scan`, and names zero devices. wasm-direct runs
it, the polytime placement chooses the machine for each callee, and the
machine crates lower, load and launch it there.

## Pod works

The guest's `works` feature publishes the deployment pods' steps as
wasm-direct works, each in the process working directory the polylogy node
agent maps from the container's `workingDir`:

| Work                       | Pod step                                                                                                          | Working directory |
| -------------------------- | ----------------------------------------------------------------------------------------------------------------- | ----------------- |
| `lakehouse/prepare-volume` | `prepare-new-volume`                                                                                              | volume root       |
| `lakehouse/generate`       | `generate-sf100-lineitem`: 50 Parquet files with the four Q6 columns of `lineitem` (scale factor 1 value domains) | volume root       |
| `lakehouse/materialize`    | `materializer`: `control/materialization.json` and `control/MATERIALIZATION_COMPLETE`                             | volume root       |
| `lakehouse/result-return`  | `wasm-result-return`: Q6 over the completed materialization, again on every change                                | `lakehouse/`      |

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p wasm-direct-example-lakehouse-q6-guest --features works \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

The Q6 runner's artifact builds with the default feature set and publishes
its one work.

## Q6 over wasm-direct-fs

The `fs` feature (on top of `works`) adds the works that run Q6
over a wasm-direct-fs table. Each reads one JSON request from standard input
and writes one JSON answer line to standard output. `#[export]` kebab-cases
its names, so the runner selects `q6-fs` as `q-6-fs`.

| Work                    | Request                                                                                        | Answer                                                                                                                                           |
| ----------------------- | ---------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| `lakehouse/generate-fs` | `root`, `files`, `rows` (the working directory, 50 and 120000 when left out)                   | `files`, `rows`, `bytes`, `millis`: `generate` at that size in the working directory; file `n` draws seed `n + 1`                                |
| `lakehouse/import-fs`   | `volume`, `root`                                                                               | `files`, `bytes`, `skipped`, `micros`: `<volume>/lakehouse` copied into the table at `root` under `lakehouse`                                    |
| `lakehouse/q6-fs`       | `root`, `directory`, `arrow` (`true` adds the Arrow arm), `width` (reads in flight, default 4) | `revenue`, `files`, `rows`, `bytes`, `micros`, `footer_micros`, `read_micros`, `scan_micros`, and `arrow: {revenue, micros}` when `arrow` is set |

- `q6-fs` lists the directory with `Filesystem::names`, finds each file's
  column extents with `Filesystem::columns`, reads the four Q6 column chunks
  side by side with `Filesystem::read_column` into four reused buffers, and
  runs `scan::q6` over their PLAIN values.
- `scan::Bounds` builds the Q6 constants from each column's decimal scale by
  the rules of `q6_batch`. The scan checks the ship date first and loads the
  other three columns for the rows it lets through. A product scale at or
  below the output scale rescales the file total once; a larger one rescales
  each row.
- The file total runs through `scan::q6_scan(dates, discounts, quantities,
  prices, &bounds, &mut total)`: four column slices, the C-layout `Bounds`
  and the C-layout `Total` (`i128` revenue, overflow flag at offset 16).
- The `arrow` arm runs `q6_files` over the same table files through the Arrow
  decoder under the same clock, so one answer carries both revenues and both
  times.
- On both lanes `q6-fs` answers the revenue of the `arrow` arm.
- `import-fs` spends most of its time on the SHA-256 content keys of the
  guest lane.
- The `fs` works build on the LLVM lane (`polyasm-stage1-llvm`), whose rustc
  lowers the crate through its LLVM backend and writes the `.poly`.

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
cargo +polyasm-stage1-llvm build --release --lib -p wasm-direct-example-lakehouse-q6-guest --features fs \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
echo '{"root":"/mnt/build/q6/root"}' |
    wasm-direct run --edma-kind io-uring --namespace lakehouse --name generate-fs wasm_direct_example_lakehouse_q6_guest.poly
echo '{"root":"/mnt/build/q6/root","directory":"lakehouse","arrow":true}' |
    wasm-direct run --edma-kind io-uring --namespace lakehouse --name q-6-fs wasm_direct_example_lakehouse_q6_guest.poly
```

## Resident Q6 route (`gateway-fs`)

The `gateway-fs` feature (on top of `fs`) publishes `GET /q6-fs` in place
of `/q6` as the artifact's one gateway route (`src/route.rs`). The guest
instance of a `wasm-direct gateway` serving thread lives across requests,
so the four Q6 column buffers of every file stay in guest memory between
queries (`src/content.rs`), keyed by the object key `Filesystem::stat`
answers: a key that stands answers from the resident buffers, a new key (a
new or rewritten file) reads its columns from the table once, and the keys
a query leaves out drop their buffers.

| Query                                                                                                | Answer                                                                                                 |
| ---------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| `root`, `directory`, `width` (reads in flight, default 4), `evict` (drop the resident buffers first) | `revenue`, `files`, `resident`, `rows`, `bytes`, `micros`, `stat_micros`, `read_micros`, `scan_micros` |

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p wasm-direct-example-lakehouse-q6-guest --features gateway-fs \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cp wasm_direct_example_lakehouse_q6_guest.poly serve/ && wasm-direct gateway --edma-kind io-uring --watcher-dir serve \
    --addr 127.0.0.1:9000 --max-local-threads 1
curl 'http://127.0.0.1:9000/q6-fs?root=/mnt/build/q6/root&directory=lakehouse'
```

The host arms run each query over the 50 imported files on the io-uring eDMA
and the machine-host AOT emitter: A1 is a runtime whose `Kernel::ALL` offers
`Sha256` alone (the guest body scans), A2 the runtime with `Q6Scan`. Their
script and results live in `benchmarks/q6-host-arm-*`.

- Every answer of both arms and both lanes carries revenue 1227401407018,
  the revenue of the `arrow` arm of `q6-fs`.
- The runtime admits the native `Q6Scan` kernel of
  `crates/wasm-direct-dylib-polytime/src/offload/native.rs` for
  `scan::q6_scan` once the kernel equals the callee on the PolyASM
  interpreter's probes, and then runs it over guest memory; the admission
  runs from the image's open on its own thread, and a call ahead of its end
  runs the guest body. Both answer the same revenue.
- Released column buffers return to use through the bins of
  `3rd/dlmalloc-rs` for a request of a heap page or more, so a cold read
  reuses the pages of the evicted buffers (`benchmarks/dlmalloc-page-reuse-*`).

## NPU placement

The runtime places `scan::q6_scan` on an RNGD card the same way it places it
on the host kernel; the guest stays the same. The callee takes its ten
argument words in registers, so a lane with the linear call protocol serves
it through the linear class
(`contrib/polytime-machine-npu/docs/furiosa/rngd/LINEAR_OFFLOAD.md`):

- `contrib/polytime-machine-npu/src/compiler/native_scan.rs` replaces the
  record with a PE core body once it agrees with the filtered product sum on
  eight PolyASM interpreter probes; the total keeps exact `i128` products.
- A polylogy plan group holds a free RNGD card. Each call moves the pages of
  its four columns and bounds that the card lacks or holds stale, so the
  column buffers `src/content.rs` keeps for an object key stay on the card
  while that key stands, and an `evict=true` query moves them again.
- Each call runs on the lane body, the host `Q6Scan` kernel or the card: the
  placement scores `E = host / (device + transfer + launch)` with
  `polylogy_graph::offload_efficiency` and offloads where polylogy admits it
  (`E > 1`).

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p wasm-direct-example-lakehouse-q6-guest --features gateway-fs \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
cargo build --release -p wasm-direct --no-default-features --features npu,runtime-jit
cp wasm_direct_example_lakehouse_q6_guest.poly serve/ && wasm-direct gateway --edma-kind io-uring \
    --watcher-dir serve --addr 127.0.0.1:9000 --max-local-threads 1
```

The measurements of every placement live in `benchmarks/q6-npu-arm-*`.

## Placement A/B (`benchmarks/q6-placement-*`)

Arms A1–A5 serve `/q6-fs` from one gateway build on the NPU node VM (one
RNGD card from a polylogy claim, `--max-local-threads 1`, Cranelift-lane
guest) over the 50-file set (6.0M rows, 168 MB of Q6 columns) and the same 50
files at ten times the rows (60M rows, 1.68 GB), in alternating blocks of
(cold, warm, warm) passes per size. Their script and results live in
`benchmarks/q6-placement-*`.

| Arm | Placement                 |
| --- | ------------------------- |
| A1  | lane body                 |
| A2  | host kernel               |
| A3  | card on every cold call   |
| A4  | card on every warm call   |
| A5  | placed by E on every call |

- Every answer of every arm carries one revenue per size:
  1227401407018 (6.0M rows) and 12333248125362 (60M rows).
- A cold query reads every Q6 column chunk from the table in every arm. A3
  moves every column page up to the card, A4 moves the rewritten bounds page
  of each call up and one 17-byte total per file down, and A1, A2 and A5
  keep the columns on the host.
- A3 takes a write fault on every card-held page the refill reaches.
- An upload of the columns alone exceeds the host kernel, so columns the
  card lacks keep E below 1 for any card body, and A5 sends every call past
  its two first card runs to the host kernel and matches A2.
- The placement reports the calls per side and the latest E at every power
  of two calls and every 256 calls.
