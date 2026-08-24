# BLAME.md

Ledger; at most 100 lines / 8 KiB. PolyASM code and its closed syscall table belong in `contrib/` and `3rd/contrib/`, this project's
own; shared providers cross crate roots only through their owner API. `crates/` is edited only when necessary, each edit named below.
`scenarios/` and `services/` hold guest sources; only a manifest feature list changes there.

## Why `3rd/contrib` is used at all

All PolyASM code belongs in `contrib/`; compiler-owned code cannot. `3rd/contrib` is in-repository so the sparse-offline gate resolves
every input in-workspace: nineteen `[patch.crates-io]` entries (`Cargo.toml:234`-`:259`) plus two first-party path deps
(`:114`-`:115`), all named below bar the unused `aws-sign-v4`.

- **`3rd/contrib/rust`** — target, auto trait, MIR rules and codegen must live in `rustc`. The fork holds `polyasm-unknown-unknown`,
  four `polyasm` lang items (`rustc_hir/src/lang_items.rs:368`-`:379`), trait selection, byte-order checks, ordered
  scalar/four-byte-helper lowering, `core::polyasm`, and the Cranelift driver that alone translates private records/ABI. Only
  `polyasm-format` enters fork manifests (`rustc_trait_selection/Cargo.toml:9`, `rustc_codegen_cranelift/Cargo.toml:20`);
  `polyasm-compiler` stays external. See DESIGN-POLY-COMPILER.md.
- **`3rd/contrib/<crate>`** — guest-graph crates that named or relied on a native byte order, each made explicit by the minimum edit that
  compiles an unchanged guest. `regex-syntax` and `num-traits` differ elsewhere only by `rustfmt` reflow.
  - _a `cfg`-selected little-endian form under `target_abi = "polyasm"`, native otherwise_: `aho-corasick`'s
    `u32_from_bytes`/`u32_to_bytes` (`src/util/primitives.rs:242`); `memchr`'s `get_for_offset` (`src/vector.rs:127`);
    `regex-syntax`'s `LookSet` (`src/hir/mod.rs:2940`); `regex-automata`'s decoders (`src/util/primitives.rs:244`,
    `src/util/wire.rs:823`, `src/util/look.rs:469`, `src/dfa/accel.rs:495`).
  - _a native-order word access over a byte buffer replaced by explicit byte work_: `memchr`'s `read_usize_le`
    (`src/arch/all/memchr.rs:45`) and `is_equal_raw` (`src/arch/all/mod.rs:113`); `aho-corasick`'s packed `is_equal_raw`
    (`src/packed/pattern.rs:370`); `zmij`'s `digits2` and its unaligned digit store (`src/lib.rs:816`, `:1645`).
  - _reinterpretation routed through a `core::polyasm` designated view_: `regex-automata`'s `value_bytes`/`bytes_value_slice`
    (`src/util/wire.rs:347`, `:373`); `zerocopy`'s `raw_from_ptr_len` (`src/util/macros.rs:467`); `portable-atomic`'s
    `same_layout`/`same_layout_pointer` (`src/utils.rs:981`, `:993`); `jiff`'s tagged `Repr` pointer to
    `posix::TimeZone`, its only half the rule rejects (`src/tz/timezone.rs:2035`, `:2048`).
  - _what cannot exist without a native order is gone_: `zerocopy` compiles no `native_endian` module or `NativeEndian` alias, each
    gated on a set `target_endian` (`src/byteorder.rs:148`, `:155`, `:1009`); `num-traits` drops `ops::bytes` and its re-export
    (`src/ops/mod.rs:1`, `src/lib.rs:39`); `portable-atomic`'s `ZeroExtended` keeps its trailing `pad` under
    `not(target_endian = "big")` (`src/utils.rs:451`).
  - _an unconditional explicit-endian call, with no `cfg` at all_: `httparse` turned all eight native-order calls little-endian
    (`src/simd/swar.rs:127`, `:151`, `:170`, `:232`, `src/simd/neon.rs:174`, `src/lib.rs:761`-`:767`); `getrandom` uses
    `from_le_bytes` (`src/util.rs:44`-`:56`); `ring`'s `xor_16` xors both inputs as `u128::from_le_bytes` (`src/bb/bytes.rs:72`-`:79`)
    and its build script returns as soon as `CARGO_CFG_TARGET_ABI` is `polyasm` (`build/cargo.rs:140`), compiling no C and never
    reaching the endian read at `:150`.
- **`3rd/contrib/{wamr-rust-sdk,pprof,zerocopy-derive,openark,string-combiner}`** — unedited: `wamr-rust-sdk` is the
  engine baseline of `contrib/epipe-wamr-runner`, `pprof` the profiler of `crates/wasm-direct`. The last three the graph requires but
  no PolyASM crate names: `zerocopy-derive` is the derive half the patched `zerocopy` pulls in
  (`crates/wasm-direct-core/Cargo.toml:375`), `openark-core` core's telemetry/clap one (`:354`), `string-combiner` that of
  `contrib/transcriber-rt`.
- **`3rd/contrib/wasmtime`** — `cranelift/{codegen,frontend}` is the compiler and JIT backend LANG mandates; `wasmtime` is the
  `Justfile:187` engine baseline polyasm and polytime must not compile. Cutting the two apart is the only edit: the four cranelift
  crates dropped `wasmtime-internal-core`, a `no_std` allocation polyfill holding no engine code, for `bitset/src/oom.rs` and `core`.

## `crates/` edits (applied, per DESIGN-POLY-OTHERS.md section 6)

Most share one reason: unchanged `services/s3` guests must run on PolyASM inside the real gateway `crates/wasm-direct`, which no
`contrib/` crate can give an engine or a signing half.

- `crates/hello-world{,-runner}`, `crates/wasm-direct/src/gateway{,/evidence,/polyasm}.rs` — exact-one engines run unchanged
  hello/HTTP work: loaded bytes, method-aware framing, request cell, per-invocation fuel, oracle join.
- `crates/wasm-direct/src/{bench_http,bench}.rs`, `src/main.rs` — engine-free S3/generic measurement for both gateways: exact
  responses, deadline-bound socket I/O, no timed setup. The criterion driver became a feature (`main.rs:3`) and refuses `.poly`
  (`bench.rs:559`), having no PolyASM engine; command errors exit without panic, pinned at `:5183`.
- `crates/wasm-direct/src/watcher.rs`, `src/gateway.rs` — `.poly` joins `.so` and `.wasm`; the watcher arms before its initial
  snapshot, queues completed live events behind an fd wake without notify-thread eDMA, and fails closed on overflow.
- `crates/wasm-direct-s3v4/src/lib.rs`, `crates/wasm-direct-http/src/{lib,server}.rs`, `crates/wasm-direct-bindgen/src/interface.rs` —
  the `s3v4` verifier gained its `Signer`; HTTP owns method parsing, framing reset, body prefetch, route registration, repeated
  accepts and error-response termination; the generated interface preserves the cross-target ABI boundary.
- `crates/wasm-direct/Cargo.toml`, `Cargo.toml`, `Cargo.lock`, `Justfile:187` — granular engine, client, PolyASM host/runtime, parser,
  timer and signing deps, so one-engine builds share no engine; the benchmark gateway is built `--no-default-features --features
  gateway-wasmtime`, one engine and no Wasm target triple.
- `crates/cdl/src/lib.rs`, `contrib/polyasm-host`, and four `wasm-direct-core` files — `src/builtins/fs.rs` and
  `src/edma/{blocking,io_uring,tokio}/fs.rs` — empty-bucket deletion calls the reserved `filesystem::rmdir-raw` ABI; core
  `Filesystem` owns `rmdir_raw` on every eDMA backend, which bounds and validates the path before POSIX `rmdir`, and the PolyASM
  provider calls it instead of `libc` (`cdl` is the caller, `src/lib.rs:319`). LANG.md rule 18 sanctions this: core may be extended
  when needed and is the one place `libc` may live.

## What is *not* untouched

`scenarios/`, `services/` and every other `wasm-direct-core` file are the user's restored copies, with two exceptions. (1) The four
core files above are agent-modified under rule 18. (2) `scenarios/log-filter-pipe/Cargo.toml:43` gained `epipe-runtime` in its
`wasm-direct-core` feature list; rule 2 sanctions per-function feature enablement, and no `scenarios/` or `services/` Rust source
changed. Beyond these, the entries above are the only production changes.

## Failure boundary

- `tests/ui/polyasm` fails the gate: `always-endian-inline-boundary.rs` reports "test compilation failed although it shouldn't"
  where it expects a `NotAlways<StaticClockProperty, IntelAgilexAt300Mhz>` diagnostic on
  `u32::from_le_bytes(0x0102_0304_u32.to_le_bytes())`.
- Release `polyasm-cargo-example` fails on 13 endian errors in `core`'s `int_impl!`/`core::fmt`, debug succeeds;
  `cargo_recovery` last measured 25 passed / 13 failed.
- Eleven current-`cdl` S3 `.poly` guests pass all request/storage checks; graceful gateway exit stalls in the restored core's
  empty-ring poll.
- `validate.sh` reports its first failing command rather than hiding it; no PASS is recorded without a fresh build and an
  execution receipt.
