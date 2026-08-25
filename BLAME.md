# BLAME.md

Ledger, ≤100 lines / 8 KiB. PolyASM code and its closed syscall table lives in `contrib/`, `3rd/contrib/`; a
provider crosses crate roots only via its owner API.

## Why `3rd/contrib` is used

In-workspace, so the sparse-offline gate resolves it here: 25 `[patch.crates-io]` entries
(`Cargo.toml:250`-`:281`) and two path deps (`:131`-`:132`), named below.

- **`3rd/contrib/rust`** — target, auto trait, MIR rules, codegen live in `rustc`: `polyasm-unknown-unknown`, 4 `polyasm`
  lang items (`rustc_hir/src/lang_items.rs:368`-`:379`), trait selection, byte-order checks, ordered scalar/four-byte
  lowering, `core::polyasm`, the Cranelift driver alone translating private records. A guest declaring
  `__polyasm_heap_bytes` gets that heap, not `FIXED_HEAP_BYTES`'s 16 MiB (`object/{model.rs:19,link.rs:260,:537}`);
  `driver/polyasm/link.rs:115` writes it, and `memory.grow` never succeeds, so nothing else can.
- **`3rd/contrib/<endian-crate>`** — guest-graph crates naming a native order, the minimum still compiling an unchanged guest.
  - _a `cfg`-selected little-endian form under `target_abi = "polyasm"`_: `aho-corasick`'s `u32_from_bytes`/`u32_to_bytes`
    (`util/primitives.rs:242`); `memchr`'s `get_for_offset` (`vector.rs:127`); `regex-syntax`'s `LookSet` (`hir/mod.rs:2940`);
    `regex-automata`'s decoders (`util/primitives.rs:244`, `src/util/wire.rs:827`, `src/util/look.rs:469`,
    `src/dfa/accel.rs:495`); `arrow-buffer`'s two `BooleanBuffer` ops (`src/buffer/boolean.rs:251`, `:379`).
  - _a native word access replaced by explicit byte work_: `memchr`'s `read_usize_le` (`arch/all/memchr.rs:45`), `is_equal_raw`
    (`arch/all/mod.rs:113`); `aho-corasick`'s `is_equal_raw` (`src/packed/pattern.rs:373`); `zmij`'s `digits2` and digit store
    (`src/lib.rs:805`, `:1648`); `snap`'s word loads and xor (`bytes.rs:112`, `:130`, `compress.rs:404`); `arrow-buffer`'s
    bit-mask words, `U64UnalignedSlice`, `BitChunkIterator`
    (`src/util/{bit_mask.rs:149,bit_util.rs:500,bit_chunk_iterator.rs:385}`).
  - _reinterpretation via a `core::polyasm` view_: `regex-automata`'s `value_bytes`/`bytes_value_slice` (`src/util/wire.rs:350`,
    `:379`); `zerocopy`'s `raw_from_ptr_len` (`util/macros.rs:467`); `portable-atomic`'s `same_layout{,_pointer}`
    (`src/utils.rs:981`, `:993`); `jiff`'s tagged `Repr` to `posix::TimeZone` (`src/tz/timezone.rs:2035`, `:2052`);
    `arrow-buffer`'s `ToByteSlice`, `from_byte_slice{,_mut}`, `MutableBuffer::from`, `ScalarBuffer::deref`,
    `BufferBuilder::as_slice{,_mut}`, `UnalignedBitChunk::new` (`src/native.rs:279`, `buffer/mutable.rs:881`,
    `util/bit_chunk_iterator.rs:96`); `arrow-data`'s `get_last_offset`, `arrow-array`'s `inline_value` (`transform/utils.rs:59`,
    `array/byte_view_array.rs:368`); `parquet`'s `gen_as_bytes!` pair and `BitReader::get_batch` word pointers
    (`src/data_type.rs:557`, `src/util/bit_util.rs:483`).
  - _what cannot exist without a native order is gone_: `zerocopy`'s `native_endian` module (`src/byteorder.rs:148`);
    `num-traits`' `ops::bytes` (`src/ops/mod.rs:1`); `portable-atomic`'s `ZeroExtended` pads under `not(target_endian="big")`
    (`src/utils.rs:451`).
  - _an unconditional explicit-endian call, no `cfg`_: `httparse`'s eight calls (`src/simd/swar.rs:127`,
    `src/lib.rs:761`-`:767`); `getrandom`'s `from_le_bytes` (`util.rs:44`-`:56`); `ring`'s `xor_16` as
    `u128::from_le_bytes` (`src/bb/bytes.rs:72`-`:79`) (build script returns on `CARGO_CFG_TARGET_ABI=polyasm`,
    `build/cargo.rs:140`); `parquet`'s RLE value, read back little-endian (`src/encodings/rle.rs:391`).
- **`3rd/contrib/{arrow-array,arrow-buffer,arrow-data,arrow-schema,num-bigint,snap,parquet}`** — Cargo unions graph-wide, so one
  manifest omitting `default-features = false` re-enables `std` everywhere. `parquet` declared all six so; the fork adds it to
  each (`Cargo.toml:327`-`:356`), moves `arrow-ipc`/`arrow-select`/`twox-hash` into a new `std` feature, and is `no_std` +
  `alloc`. `push_decoder` is ported, not gated: `alloc::sync::Arc` and a spin `RwLock` (`src/lib.rs:231`) hold the predicate
  cache; decimal widths use an exact digit count, `f64::powi`/`log` being absent (`src/util/mod.rs:45`). A `.poly` links only
  the `core` bodies `core` emitted, so both build the wide `{from,to}_{le,be}_bytes` bytewise and read set bits from the top
  (`parquet/src/arrow/buffer/bit_util.rs:53`, `arrow-buffer/src/bigint/mod.rs:632`).
- **`3rd/contrib/{wamr-rust-sdk,pprof,zerocopy-derive,openark,string-combiner}`** — unedited: the `epipe-wamr-runner` baseline,
  `wasm-direct`'s profiler, three the graph needs.
- **`3rd/contrib/wasmtime`** — `cranelift/{codegen,frontend}` is the compiler and JIT backend LANG mandates, `wasmtime`
  `Justfile:187` baseline polyasm and polytime must not compile. The one edit splits them: four cranelift crates dropped
  `wasmtime-internal-core`, an alloc polyfill, for `bitset/src/oom.rs`.

## `crates/` edits (per DESIGN-POLY-OTHERS.md §6)

- `hello-world{,-runner}`, `wasm-direct/src/gateway{,/evidence,/polyasm}.rs` — exact-one engines run unchanged hello/HTTP work:
  loaded bytes, method-aware framing, oracle join, per-invocation fuel and call depth. The S3 oracle root is
  `--polyasm-object-root`; bodies over the 32-byte cap join on length.
- `wasm-direct/src/{bench_http,bench,main,watcher,gateway}.rs` — engine-free S3/generic measurement: exact responses,
  deadline-bound socket I/O, untimed setup, a gated criterion driver. `.poly` joins `.so`/`.wasm`; the watcher arms
  before its snapshot.
- `wasm-direct-{s3v4/src/lib,http/src/{lib,server},bindgen/src/interface}.rs` — `s3v4` gained a `Signer`; HTTP owns method
  parsing, framing, body prefetch, routes, accepts, error termination; the interface, the ABI.
- `wasm-direct/Cargo.toml`, `Cargo.toml`, `Cargo.lock`, `Justfile:187` — granular engine, client, host/runtime, parser, timer,
  signing deps, so one-engine builds share none; the benchmark gateway is `--features dylib-wasm-wasmtime`.
- `cdl/src/lib.rs`, `contrib/polytime-host`, `wasm-direct-core`'s `src/builtins/fs.rs` and
  `src/edma/{blocking,io_uring,tokio}/fs.rs` — empty-bucket deletion calls the reserved `filesystem::rmdir-raw` ABI; core
  `Filesystem` owns `rmdir_raw` on every backend, bounding the path before POSIX `rmdir`, so the provider drops `libc`.
- `wasm-direct-core/src/dylib/handle.rs:77` — a defaulted `trap_reason`; `Trap` resolves to the kept failure (`:230`);
  `panic/imp_abort.rs:35` keeps the dropped `PanicInfo` as an allocation-free guest-memory record.
- `wasm-direct-core/src/edma/blocking/socket.rs:374` — `connect_tcp_raw` pointed at an `async fn` local across its `.await`, so the
  moved future re-read `AF_UNSPEC` and reset the connection it made; the retried closure owns it. `:327` need not.
- `wasm-direct-bindgen/src/interface.rs:304` — the emitted `__LINK` static was `#[thread_local]` only under `std`, so a
  `runtime` build asked `Sync` of an unsynchronised `UnsafeCell`, skipping both `polytime-host` test roots; now
  unconditional under `feature(thread_local)`.

## What is _not_ untouched

Named agent edits: the four rule-18 files; `epipe/anonymous.rs` (user-ordered `Stream`, one static element per node);
`epipe/builtins/mod.rs` (`link_builtins!` re-exports `StaticElement`); `epipe/handle.rs:24`; `dylib/wasmer/mod.rs`
(`LLVM` under `cranelift`); `scenarios/log-filter-{pipe,http-server}` on it. Unattributable: `Cargo.toml:120` reaching
`work_queue/{mod,local}.rs`, `lib.rs`, `epipe/{mod,buf,graph}.rs`, `runtime/work_tree.rs`.

## Failure boundary

- `tests/ui/polyasm`: `always-endian-inline-boundary.rs` is `//@ build-pass` yet fails, its `require_not_always` bound
  over `u32::from_le_bytes(0x0102_0304_u32.to_le_bytes())` unmet. `cargo_recovery` 35 / 3, release-only.
- `arrow-*` and `parquet` compile and the `no_std` Q6 guest links; that `parquet` evaluates no row filter and returns
  no dictionary, neither asked by Q6.
- `foo`'s fixed `127.0.0.1:8080` plus `SO_REUSEPORT` (`edma/blocking/socket.rs:21`) lets a concurrent second run of
  that step take its connect and reset it; alone, the same bytes pass.
