# BLAME.md

Ledger; at most 100 lines / 8 KiB. PolyASM code belongs in `contrib/` and `3rd/contrib/`, this
project's own. `crates/` is edited only when necessary, each edit named below with its reason.
`scenarios/` and `services/` hold guest sources and are never edited.

## Why `3rd/contrib` is used at all

All PolyASM code belongs in `contrib/`; three kinds cannot. `3rd/contrib` is in-repository
because `hack/polyasm/validate.sh:486` rejects a protected path resolving outside the root.

- **`3rd/contrib/rust`** — a Rust target, an `auto trait`, a MIR rule and a codegen backend can only
  exist inside `rustc`. The fork holds the `polyasm-unknown-unknown` target, the four `polyasm` lang
  items (`rustc_hir/src/lang_items.rs:368`-`:379`) and their trait selection, the byte-order rule
  (`rustc_mir_transform/src/polyasm_endian.rs`) with its post-monomorphization check
  (`rustc_monomorphize/src/mono_checks/polyasm.rs`), `core::polyasm`, and the Cranelift driver whose
  link step writes the `.poly` image (`src/driver/polyasm/link.rs:188`). `polyasm-format` is the
  only `contrib/` path in any manifest under the fork (`rustc_trait_selection/Cargo.toml:9`,
  `rustc_codegen_cranelift/Cargo.toml:20`); `contrib/polyasm-compiler` is in none, serving
  `polyasm-cli`, `polyasm-frontend` and `polyasm-runtime`. See DESIGN-POLY-COMPILER.md.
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
    `same_layout`/`same_layout_pointer` (`src/utils.rs:981`, `:993`), used at `src/lib.rs:2978`,
    `src/imp/core_atomic.rs:296` and `src/imp/fallback/mod.rs:114`.
  - _what cannot exist without a native order is gone_: `zerocopy` compiles no `native_endian`
    module and no `NativeEndian` alias, each gated on a set `target_endian` (`src/byteorder.rs:148`,
    `:155`, `:1009`); `num-traits` drops `ops::bytes` and its re-export (`src/ops/mod.rs:1`,
    `src/lib.rs:39`); `portable-atomic`'s `ZeroExtended` keeps its trailing `pad` under
    `not(target_endian = "big")` (`src/utils.rs:451`).
  - _an unconditional explicit-endian call, with no `cfg` at all_: `httparse` turned all eight of
    its native-order calls little-endian (`src/simd/swar.rs:127`, `:151`, `:170`, `:232`,
    `src/simd/neon.rs:174`, `src/lib.rs:761`-`:767`) and spells `polyasm`, `target_abi` and
    `target_endian` nowhere; `getrandom` builds `inner_u32`/`inner_u64` from filled bytes with
    `from_le_bytes` (`src/util.rs:44`-`:56`), naming `polyasm` only in a doc comment (`:41`);
    `ring`'s `xor_16` xors both inputs as `u128::from_le_bytes` values (`src/bb/bytes.rs:72`-`:79`);
    `zerocopy`'s `hash_name` returns `i128::from_le_bytes` (`src/util/macro_util.rs:497`, `:512`).
  - _build script only_: `ring`'s `ring_build_rs_main` returns as soon as `CARGO_CFG_TARGET_ABI` is
    `polyasm` (`build/cargo.rs:140`), compiling no C and never reaching the endian read at `:150`.
- **`3rd/contrib/rust-patch`** — history, not a source: the pre-clean fork's tracked diff and its
  corrupt overlay, holding a superseded `CLOCK_HZ` evidence trait. Not subsumed; nothing reads it.

## `crates/` edits (applied, described by DESIGN-POLY-OTHERS.md section 6)

Most share one reason: unchanged `services/s3` guests must run on PolyASM inside the real gateway
binary `crates/wasm-direct`, to which no `contrib/` crate can add an engine or a signing half.

- `crates/wasm-direct/src/gateway/polyasm.rs` — new; the PolyASM engine, flattened into the same
  clap group and dispatched by the same match as the Wasmtime one.
- `crates/wasm-direct/src/bench_http.rs` — new; the signed S3 measurement client the validator runs
  as `wasm-direct bench-http` for 14 lifecycle requests and a 21-cell matrix, 7 sizes by
  PUT/GET/HEAD; its `bench-http` feature names no engine (`wasm-direct/Cargo.toml:43`).
- `crates/wasm-direct/src/gateway.rs` — the engine set, its command-line group and dispatch are
  feature-selected (`:56`, `:84`, `:217`-`:234`): a build refuses a kind it has no engine for.
- `crates/wasm-direct/src/watcher.rs` — `.poly` joins `.so` and `.wasm` (`:24`); the file extension
  stays the only place a module kind is decided.
- `crates/wasm-direct/src/bench.rs`, `src/main.rs` — the criterion driver became a feature
  (`main.rs:3`) and refuses `.poly` (`bench.rs:559`), having no PolyASM engine; `:5183` pins it.
- `crates/wasm-direct-s3v4/src/lib.rs`, `crates/wasm-direct-http/src/lib.rs` — the `s3v4` verifier
  gained the `Signer` half producing one (`:232`); `HttpMethod` gained `FromStr` (`:97`).
- `crates/wasm-direct/Cargo.toml`, `Cargo.toml`, `Cargo.lock` — the features `bench` (`:27`),
  `bench-http` (`:43`), `gateway-wasmtime` (`:67`) and `polyasm-engine` (`:68`), and `polyasm-host`,
  `polyasm-runtime`, `httparse`, `jiff` and `wasm-direct-s3v4` in the dependency tables. No other
  feature names `dylib-wasm-wasmtime` or a `polyasm-*` dependency, so the gateway engine set holds
  exactly the engines a build names. `jiff` is pinned `=0.2` and sorted (`Cargo.toml:127`).
- `Justfile:187` — the benchmark gateway is built `--no-default-features --features
gateway-wasmtime`, naming one engine and no Wasm target triple.
- `crates/wasm-direct-core/src/{alloc,epipe}/*,panic/mod.rs,{page,path}.rs` — `imp_abort`
  `not(test)`, `path` tests `std`-gated, `PAGE_EXP` an `option_env!` of 12, parser tests, a gate
  per never-built `epipe` item; `LinuxAllocator` public, so `foreign-lang-items` artifacts own it.

## Failure boundary

- Guests do produce `.poly`: the vendored rustc writes v5 images for its `ui/polyasm` tests — four
  under its build tree, each opening `POLY` then `05 00`, the largest 15,299 bytes, matching
  `FORMAT_VERSION = 5` (`polyasm-format/src/lib.rs:61`); and `AtomicLoadLittle` is a real `0x3d`
  opcode (`polyasm/src/instruction.rs:115`, lowered by `polyasm-compiler/src/lower.rs:638`).
- No `services/s3` guest `.poly` exists in the tree, and no line of `bench_http`'s report format
  (`bench_http.rs:672`) is recorded anywhere in it: outside this ledger, `median_ns=` occurs only in
  that source and in `contrib/indis26-lakehouse-q6/runner/src/main.rs:542`. So no executed Connected
  Data Lake, ePipe or S3 result on PolyASM exists, and none against Wasmtime.
- `hack/polyasm/validate.sh` has not run to completion; its closing line (`:12363`) appears only in
  `README.md:863` and `DESIGN-POLY-CI.md:188`, both describing the script, never as run output.
- No PASS is recorded without a fresh build and an execution receipt.
