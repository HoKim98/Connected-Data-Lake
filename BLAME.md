# BLAME.md

Ledger; at most 100 lines / 8 KiB. PolyASM code and its closed syscall table belong in `contrib/` and `3rd/contrib/`, this
project's own; shared providers cross crate roots only through their owner API. `crates/` is edited only when necessary, each edit named below with its reason.
`scenarios/` and `services/` hold guest sources and are never edited.

## Why `3rd/contrib` is used at all

All PolyASM code belongs in `contrib/`; three kinds cannot. `3rd/contrib` is in-repository
because `hack/polyasm/validate.sh:486` rejects a protected path resolving outside the root.

- **`3rd/contrib/rust`** — target, auto trait, MIR rules and codegen must live in
  `rustc`. The fork holds `polyasm-unknown-unknown`, four `polyasm` lang items
  (`rustc_hir/src/lang_items.rs:368`-`:379`), trait selection, byte-order checks
  and ordered scalar/four-byte-helper lowering (opaque ABI needs exclusive byte/wide values; typed metadata writes stay address-only), `core::polyasm`, plus the Cranelift driver that
  preserves callable `DefKind`, rejects other kinds, binds semantic source/debug/closure records to the retained Pulley body, synthesizes heap boundaries at final link, retains Wasm-only reinterpret scopes, pair-lowers wide popcount, and alone translates private records/ABI; `build_helper` owns compiletest arg files and `cg_clif_build_system` owns `cargo-clif` flags; no runtime backend model survives. Only
  `polyasm-format` enters fork manifests (`rustc_trait_selection/Cargo.toml:9`,
  `rustc_codegen_cranelift/Cargo.toml:20`); `polyasm-compiler` remains external.
  See DESIGN-POLY-COMPILER.md.
- **`3rd/contrib/<crate>`** — guest-graph crates that named or relied on a native byte order, each
  materialized by a path override (`Cargo.toml:231`-`:255`) and made explicit, the minimum edit that
  compiles an unchanged guest. `zerocopy-derive` is overridden only to hold `zerocopy`'s version and
  is byte-identical to upstream 0.8.55. Where `regex-syntax` and `num-traits` differ from upstream
  outside the files named below, the difference is `rustfmt` reflow, not content.
  - _a `cfg`-selected little-endian form under `target_abi = "polyasm"`, native otherwise_:
    `aho-corasick`'s `u32_from_bytes`/`u32_to_bytes` (`src/util/primitives.rs:242`), called from
    `src/nfa/contiguous.rs:226`, `:763`, `:781`, `:835`, `:1133`; `memchr`'s `get_for_offset`
    (`src/vector.rs:127`); `regex-syntax`'s `LookSet` (`src/hir/mod.rs:2940`); `regex-automata`'s
    decoders in `src/util/primitives.rs:244`, `src/util/wire.rs:823`, `src/util/look.rs:469` and
    `src/dfa/accel.rs:495`, and its `src/dfa/sparse.rs:2693` test.
  - _a native-order word access over a byte buffer replaced by explicit byte work_: `memchr`'s
    `read_usize_le` (`src/arch/all/memchr.rs:45`) and `is_equal_raw` (`src/arch/all/mod.rs:113`);
    `aho-corasick`'s packed `is_equal_raw` (`src/packed/pattern.rs:370`); `zmij`'s `digits2` and its
    unaligned digit store (`src/lib.rs:816`, `:1645`).
  - _reinterpretation routed through a `core::polyasm` designated view_: `regex-automata`'s
    `value_bytes`/`bytes_value_slice` (`src/util/wire.rs:347`, `:373`), called from
    `src/dfa/accel.rs:215`, `:238` and `src/dfa/dense.rs:3442`, `:4072`, `:4406`, `:4434`;
    `zerocopy`'s `raw_from_ptr_len` (`src/util/macros.rs:467`); `portable-atomic`'s
    `same_layout`/`same_layout_pointer` (`src/utils.rs:981`, `:993`), used in lib/core/fallback;
    its version/detect/outline/table/lock/macro/intrinsics/interrupt sources each have one natural owner.
  - _what cannot exist without a native order is gone_: `zerocopy` compiles no `native_endian`
    module and no `NativeEndian` alias, each gated on a set `target_endian` (`src/byteorder.rs:148`,
    `:155`, `:1009`); `num-traits` drops `ops::bytes` and its re-export (`src/ops/mod.rs:1`,
    `src/lib.rs:39`); `portable-atomic`'s `ZeroExtended` keeps its trailing `pad` under
    `not(target_endian = "big")` (`src/utils.rs:451`).
  - _an unconditional explicit-endian call, with no `cfg` at all_: `httparse` turned all eight of
    its native-order calls little-endian (`src/simd/swar.rs:127`, `:151`, `:170`, `:232`,
    `src/simd/neon.rs:174`, `src/lib.rs:761`-`:767`) and spells `polyasm`, `target_abi` and
    `target_endian` nowhere; `getrandom` uses `from_le_bytes` (`src/util.rs:44`-`:56`) and owns `utils/{get_errno,lazy_bool,lazy_ptr,sanitizer,sys_fill_exact}.rs`;
    `ring`'s `xor_16` xors both inputs as `u128::from_le_bytes` values (`src/bb/bytes.rs:72`-`:79`);
    `zerocopy`'s `hash_name` returns `i128::from_le_bytes` (`src/util/macro_util.rs:497`, `:512`).
  - _build script only_: `ring`'s `ring_build_rs_main` returns as soon as `CARGO_CFG_TARGET_ABI` is
    `polyasm` (`build/cargo.rs:140`), compiling no C and never reaching the endian read at `:150`.
- **`3rd/contrib/rust-patch`** — history, not a source: the pre-clean fork's tracked diff and its
  corrupt overlay, holding a superseded `CLOCK_HZ` evidence trait. Not subsumed; nothing reads it.

## `crates/` edits (applied, described by DESIGN-POLY-OTHERS.md section 6)

Most share one reason: unchanged `services/s3` guests must run on PolyASM inside the real gateway
binary `crates/wasm-direct`, to which no `contrib/` crate can add an engine or a signing half.

- `crates/hello-world-runner`, `crates/wasm-direct/src/gateway{,/evidence,/polyasm}.rs` — exact-one
  engines run unchanged hello/HTTP work; loaded bytes, request cell, actual completion and oracle join.
- `crates/wasm-direct/src/bench_http.rs` — engine-free S3/generic client; exact responses and optional
  raw intervals serve both gateways without moving signing or setup into the timed body.
- `crates/wasm-direct/src/watcher.rs` — `.poly` joins `.so` and `.wasm` (`:24`); the file extension
  stays the only place a module kind is decided.
- `crates/wasm-direct/src/bench.rs`, `src/main.rs` — the criterion driver became a feature
  (`main.rs:3`) and refuses `.poly` (`bench.rs:559`), having no PolyASM engine; `:5183` pins it.
- `crates/wasm-direct-s3v4/src/lib.rs`, `crates/wasm-direct-http/src/{lib,server}.rs` — the `s3v4`
  verifier gained its `Signer`; HTTP owns method parsing and non-consuming fixed-buffer body prefetch.
- `crates/wasm-direct{,-core}/Cargo.toml`, `Cargo.toml`, `Cargo.lock` — granular engine, client,
  PolyASM host/runtime, parser, timer and signing dependencies; one-engine builds share no engine.
- `Justfile:187` — the benchmark gateway is built `--no-default-features --features
gateway-wasmtime`, naming one engine and no Wasm target triple.
- `crates/wasm-direct-core/src/{alloc,epipe}/*,{fd,page,path}.rs`, `panic/mod.rs`, and
  `crates/wasm-direct-bindgen/src/interface.rs` — granular no-std abort, parser, page/path,
  cross-target allocator, runtime TLS-link and owned-fd-close boundaries; PolyASM enables no `std` suite.

## Failure boundary

- Four old `ui/polyasm` build artifacts open `POLY` then `05 00`; public v6 rejects them, so no
  fresh current-format guest artifact is recorded. `AtomicLoadLittle` remains a real `0x3d`
  opcode (`polyasm/src/instruction.rs:115`, lowered by `polyasm-compiler/src/lower.rs:638`).
- No `services/s3` guest `.poly` exists in the tree, and no line of `bench_http`'s report format
  (`bench_http.rs:672`) is recorded anywhere in it: outside this ledger, `median_ns=` occurs only in
  that source and in `contrib/indis26-lakehouse-q6/runner/src/main.rs:542`. So no executed Connected
  Data Lake, ePipe or S3 result on PolyASM exists, and none against Wasmtime.
- `hack/polyasm/validate.sh` has not run to completion; its closing line (`:12363`) appears only in
  `README.md:863` and `DESIGN-POLY-CI.md:188`, both describing the script, never as run output.
- No PASS is recorded without a fresh build and an execution receipt.
