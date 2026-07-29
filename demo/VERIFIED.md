# Verification record

Date: 2026-07-29 · Host: Linux 6.17 x86_64 · Toolchain: rustup `nightly`
Base: Connected-Data-Lake, branch `journal/epipe-over-cxl`, commit `74465da0`
(working tree), distilled into this branch.

**Environment prerequisite:** the eDMA slab pools allocate locked, populated
HugeTLB mappings; reserve 2 MiB hugepages once with
`sudo sysctl vm.nr_hugepages=128` (without this, pipelines fail with
`Cannot allocate memory (os error 12)`).

## Native ePipe pipeline + gateway boot (`demo/run-pipe.sh`)

```text
PIPE OK: output identical to grep ERROR         # 207/207 ERROR lines, byte-identical
GATEWAY OK: HTTP listener up (404 with empty watcher dir)
```

- `wasm-direct pipe "filesrc path=… ! grep pattern=ERROR ! interpolate !
  filesink path=…"` — the deck's log-filter operation as a native ePipe
  pipeline over eDMA (io-uring); output byte-identical to `grep ERROR`.
- `wasm-direct gateway --addr 127.0.0.1:19000 --backlog 128 --edma-kind
  io-uring --max-local-threads 4 --watcher-dir <dir>` — the measured
  gateway shape from `experiment.sh`; serves HTTP with the io-uring eDMA
  thread pool.

## HTTP scenario end to end (`demo/run-gateway.sh`)

The scenario crates are ported to the current epipe/http API (`scenarios/`
in this branch). With the log-filter module built as a native cdylib and as
a wasm32-unknown-unknown module (executed by the gateway's embedded
wasmtime) and dropped into the watcher directory, the deck's client call
passes on every path — each response byte-identical to `grep ERROR`
(10,025 bytes, 207 lines):

```text
POST /scenario/log-filter/native?path=…&pattern=ERROR  -> 200, NATIVE ROUTE OK
POST /scenario/log-filter/wasm?path=…&pattern=ERROR    -> 200, WASM ROUTE OK
dd … | curl -T - …/scenario/log-filter/wasm?pattern=ERROR -> 200, BODY-STREAM ROUTE OK
```

The client-side baseline also runs: `log-filter-local ERROR < sample.log`
matches `grep ERROR`, so all three measured conditions of slide 37
(client-side, gateway-native, gateway-wasm) are executable.

## Changes this verification depends on

Applied to the source carried in this branch (also left as uncommitted
working-tree changes on `journal/epipe-over-cxl` for the author to commit):

| File | Change |
|---|---|
| `crates/wasm-direct-core/src/sys/bus/pci/device.rs:192` | nightly rename: `usize::from_ascii` → `from_ascii_bytes` |
| `crates/wasm-direct-http/src/lib.rs` (2 sites) | nightly rename: `u64::from_ascii` → `from_ascii_bytes` |
| `crates/wasm-direct-core/src/epipe/builtins/nvmesrc.rs` | `buf` field mode annotated `{ AccessMode::AtomicAcqRel }` to match `EPipeBufQueue::to_dma_buf()` |
| `crates/wasm-direct-core/src/epipe/builtins/filesink.rs` | **bug fix:** advance `*offset` after each write — previously every chunk was written at offset 0 |
| `scenarios/log-filter-*` | ported from the pre-refactor epipe API to the current one (LineFilter + `build_pipeline`; offload routes unchanged; stdin→stdout client baseline) |

## WAMR exclusion (branch-only)

WAMR is not used in this talk. Relative to the parent working tree, this
branch removes the WAMR-specific pieces: `contrib/epipe-wamr-runner`, the
`3rd/wamr-rust-sdk` submodule, the `wamr`/`wasmer-runtime-wamr`/
`dylib-wasm-wamr` feature wiring in `wasm-direct-core` and `wasm-direct`
(the `WasmRuntimeType::WasmerWamr` bench arm now returns `Unsupported`),
and the corresponding `Cargo.lock` entries. The lock diff against the
parent is removal-only (no version changes).

## Source completeness

The branch carries the full first-party workspace (root manifests,
`Cargo.lock`, `crates/`, `contrib/`, `scenarios/`, `services/`, `ebpf/`,
`models/`, `hack/`) in the state that all runs above used. Vendored
dependencies are git submodules pinned by gitlink (`3rd/wasmtime`,
`3rd/aws-sign-v4`).

Build-from-this-branch verification (2026-07-29, submodules present):
`epipe-wasm-guest` (wasm32-unknown-unknown),
`wasm-direct-scenario-log-filter-http-server` (native and
wasm32-unknown-unknown), `wasm-direct-scenario-log-filter-local`, and
`wasm-direct` all compile with `--locked` from this tree.
