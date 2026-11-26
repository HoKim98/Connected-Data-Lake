#!/usr/bin/env bash
# Copyright (c) 2026 Ho Kim (ho.kim@ulagbulag.io). All rights reserved.
# Use of this source code is governed by a GPL-3-style license that can be
# found in the LICENSE file.

# Prohibit errors
set -o nounset -o pipefail

# Reports every ordering and column-alignment violation in the repository,
# and every practice that AGENTS.md, the user's standing orders, the agent
# memory notes and the hooks of `.claude/hooks` and `~/.claude/hooks`
# forbid.
#
# Usage: hack/<this script> [path...]
#
# Each argument names a file or a directory of the repository; the default
# is the whole repository. Each report line reads
# `<path>:<line>: <kind>: <message>`, with line 0 for a finding over a whole
# file or directory, the report count goes to stderr, and the exit status is
# 1 on any report, 2 on an argument outside the repository and 0 on zero
# reports.
#
# Scope: the files the repository owns, and every path the scan reads lies
# inside the repository. The line kinds skip `3rd/`, `benchmarks/`,
# `.claude/`, `data/`, `build/`, every `target/`, `node_modules/`, `.git/`,
# `__pycache__/`, `.venv/` and `vendor*/` directory, the `t[e]sts/` and
# `benches/` directories of a crate (the `harness` kind reports each as a
# whole) and generated sources; the kinds that name their files read those
# as well. The tree, manifest, submodule and version control kinds read the
# whole repository and report the lines under the scanned paths, and `3rd/`
# takes the kinds that concern the 3rd/ repositories; the work tree and fork
# scans of a 3rd/ repository run when a scanned path reaches it. The
# Markdown kinds leave the user's instruction files at the root
# (`AGENTS.md`, `CLAUDE.md`, `PROMPT.md`, `_PROMPT.md`, `_USER_FEEDBACK.md`)
# in the user's own words.
#
# Orderings codify the orderings of the core crate (its manifest and its
# sources), and a rule stands over any line of that crate that departs from
# it. Sorting compares bytes, with `/` and `?` (path and feature separators)
# first; Rust names compare in the Rust style version order (`_` first,
# digits by value).
#
# - `toml-key`: keys sort within each block of consecutive key lines, a
#   blank or comment line starting a new block. `[package]` holds `name`
#   alone in its first block, a blank line, then the other keys.
#   `[features]` leads with `default`, then `full`; the block of `default`
#   lists the platform tiers `alloc`, `std`, `standalone` in tier order
#   before its other features, and an aggregate `<prefix>-full` directly
#   follows `<prefix>` and leads its family. `[lib]`, `[[bin]]`, `[[bench]]`
#   and `[[example]]` lead with `name`.
# - `toml-heading`: section headings (the first comment line of a group,
#   such as `# Compatibility / Wasmer`) sort case-insensitively within a
#   table, and a group that opens with a key line starts a new run.
# - `toml-array`: string arrays sort, commented-out entries counting at
#   their place, a blank line starting a new group and entries with
#   trailing comments sorting apart; arrays whose order carries meaning
#   (commands, arguments, authors) keep theirs.
# - `toml-inline`: inline-table keys follow the core order `package`,
#   `path`, `git`, `branch`, `tag`, `rev`, `version`, `registry`,
#   `workspace`, `default-features`, `optional`, `features`, `level`,
#   `priority`, `check-cfg`, the other keys sorted after them.
# - `toml-table`: Cargo manifest tables follow the core manifest order
#   (package, lints, lib, bin, features, build-dependencies, dependencies,
#   target dependencies, dev-dependencies, bench, example) with the
#   workspace tables, profiles and patches around it and every other table
#   after them, sorted by name; other TOML files sort their tables by name.
# - `toml-comment`: trailing comments of a block share one column, one
#   space after its widest line.
# - `gitmodules`: `.gitmodules` sorts its sections by name and the keys of
#   each section, every line at the first column.
# - `pattern-order`, `pattern-negation`, `pattern-heading`: `.gitignore` and
#   the other pattern files sort their lines within each block, a
#   `!pattern` line sits directly after the pattern it re-includes, and
#   section headings sort the way TOML headings sort.
# - `rustfmt`: `rustfmt --check` with the repository `.rustfmt.toml`, file
#   by file, holds every Rust source.
# - `derive`: derive lists follow the core order `Copy`, `Clone`, `Debug`,
#   `Default`, `PartialEq`, `Eq`, `PartialOrd`, `Ord`, `H[a]sh`, then serde
#   `Serialize`, `Deserialize`, then the zerocopy family `KnownLayout`,
#   `Immutable`, `FromZeros`, `TryFromBytes`, `FromBytes`, `IntoBytes`,
#   `Unaligned`, then every other derive macro in the author's order, and
#   `TryDefault` last, each name read at its last path segment;
#   `derive_const` lists alike.
# - `feature`: consecutive `#![feature(..)]` names sort, and the crate-root
#   `cfg_attr(.., feature(..))` lines lead them.
# - `mod-order`, `use-order`: consecutive `mod` items sort inside brace
#   macros, and consecutive `use` items inside brace macros other than
#   `cfg_select!` (rustfmt orders those).
# - `use-group`: each run of `use` items reads `alloc`, `core` and `std`
#   first, then external crates, then `crate::`, then `super::` and each
#   `super::super::` upward, then `self::` and the modules and names of the
#   file last; each group sorts, and a blank line separates two groups; a
#   path into a module or name of the file starts with `self::`, and a crate
#   root reaches its own modules through `self::` as well; a `mod`
#   item and a private `use` item stand in separate blocks of lines; a
#   private `use` item of the file level stands above the items of the file.
# - `use-merge`: in each run of `use` items, the items of one root (`crate`,
#   `super`, `self`, `alloc`, `core`, `std` or one external crate) with one
#   visibility and one set of attributes form one item, and the entries of
#   one brace list that start with one segment form one nested entry.
# - `consts-order`: each module of a `consts.rs` lists use items, then
#   constants, then nested modules sorted by name.
# - `md-table`: Markdown table pipes stand at one display column per
#   column, wide CJK characters counting two.
# - `md-list`: `-` marks unordered items and `N.` ordered ones, numbered in
#   sequence or all alike; one space follows a marker, and a nested item
#   starts at its parent's content column.
#
# Workspaces and manifests:
#
# - `member-dependency`: a workspace member writes every dependency as
#   `{ workspace = true }`, with `features`, `optional` and
#   `default-features` beside it, and the `[workspace.dependencies]` of its
#   workspace root defines it; the root exclude list and `3rd/` stand
#   outside.
# - `member-homepage`: member manifests leave `homepage` to the root
#   `[workspace.package]`.
# - `unused-crate`: every in-tree crate of a `[workspace.dependencies]`
#   table has a member that depends on it.
# - `unused-dependency`: every external entry of a
#   `[workspace.dependencies]` table has a member that depends on it, and
#   every patch serves the build (zero `[[patch.unused]]` in a Cargo.lock).
# - `unused-member`: every library member of the root workspace serves a
#   manifest, a cdylib or staticlib load, a toolchain script of
#   `hack/polytime` or a compiler manifest of 3rd/rust;
#   polytime-backend-pulley, wasm-direct-store and wasm-direct-utils stand
#   free of the rule.
# - `workspace-member`: every package under `contrib/`, `crates/`,
#   `examples/`, `models/`, `scenarios/` and `services/` is a member of the
#   root workspace, by a members glob or a path dependency of a member.
# - `tracing-dependency`: `crates/wasm-direct-core` alone depends on
#   `tracing`, any `tracing-*` crate or `openark-core`.
# - `tracing-feature`: a crate keeps a `tracing*` feature for the items it
#   gates on it (its subscriber items).
# - `third-contrib`: `3rd/contrib` stays absent, and manifest paths stay
#   clear of it.
# - `removed-crate`: `polytime-llvm-aot`, `polytime-pe-emulate` and
#   `poolmap` stay removed from the tree and from every manifest.
# - `guest-core`: each `examples/**/guest` depends on `wasm-direct-core` as
#   a plain dependency, and an optional `wasm-direct-core` lives in
#   `contrib/polyasm` and `crates/wasm-direct-*` alone.
# - `example-name`: `examples/<kind>/guest` is
#   `wasm-direct-example-<kind>-guest` and `examples/<kind>/runner` is
#   `wasm-direct-example-<kind>`, `<kind>` joining the path below
#   `examples/` with `-`, dots included.
# - `root-manifest`: the root `[workspace]` members and exclude lists and
#   the in-tree `[workspace.dependencies]` paths keep the entries of the
#   indexed manifest and grow for a brand-new crate alone.
# - `new-crate`: a package manifest or a bin source outside the root index
#   goes to the main session, which sorts the user's additions from agent
#   additions.
# - `tree-removal`: the tree keeps every file the root index holds (harness
#   code, build products and the removed crates aside), the files and
#   crates the user restored stay in place, and the restored crates stay
#   workspace members.
# - `vendored-crate`: a vendored crate lives in its upstream clone under
#   `3rd/<original_name>`, and every patch reaches that clone.
# - `ci-source`: `Cargo.ci.toml` serves each `3rd/` package of the root
#   `[patch.crates-io]` from `https://github.com/ulagbulag/polyasm-<name>`
#   on branch `feat/polyasm`.
#
# Targets:
#
# - `bin-target`: bin targets (`[[bin]]`, `src/bin/`) live in
#   `examples/*/runner` and `examples/*/*/runner` alone, the eBPF programs
#   of `ebpf/` aside.
# - `runner-clap`: a runner depends on `clap` and parses its command line
#   through a `#[derive(Parser)]` struct in `src/main.rs`.
# - `runner-observe`: a runner whose sources emit facade events installs
#   the subscriber through `EDMABuilder::observe` with its clap
#   `OpenArkArgs`, boots a runtime, or flattens `RuntimeBuilder`.
# - `python-lane`: a RustPython example guest is `.py` alone, and the Python
#   runner defaults to `Backend::Llvm` and the `polyasm-stage1-llvm`
#   toolchain.
#
# Architecture:
#
# - `component-crate`: each frontend, plugin, backend and machine crate of
#   `contrib/polytime-*` implements its own polytime-core trait,
#   polytime-machine-device aside.
# - `component-exposure`: each frontend, plugin, backend and machine crate
#   exposes exactly its impl struct, the struct implementing its role trait:
#   its crate root holds zero other pub module, re-export, function,
#   constant, static, macro, trait or type, and the impl struct carries zero
#   pub inherent method or constant; settings are fields of the impl struct.
# - `component-impl`: a component trait impl lives in the crates of its
#   kind; polytime-core holds traits, shared types, `()` identity impls and
#   generic forwarders.
# - `component-copy`: the component boundaries exist once, as the traits of
#   polytime-core.
# - `redistribution`: contrib/polytime redistributes every polytime-* crate
#   (an optional `{ workspace = true }` dependency, a feature naming
#   `dep:<crate>` and a `pub use`), and an `examples/**/runner` composes
#   each one in `polytime::Runtime`; polytime-backend-pulley stands free of
#   the rule.
# - `runtime-bypass`: a consumer reaches a component through
#   `polytime::Runtime` and a `polytime` dependency, and imports zero
#   component trait of polytime-core.
# - `runtime-unit`: a Runtime composed from component crates takes the
#   place of `Runtime<(), (), (), ()>` beside hand-run components.
# - `guest-device`: a guest is plain device-agnostic code: its code,
#   literals, comments, manifest dependencies and Python sources name zero
#   device, device command or runtime internal; the comments of the serving
#   guests in services/ai-inference name the device and the accelerator
#   command of each call.
# - `guest-storage`: guest storage goes through wasm-direct-fs; `std::fs`
#   and the `fs` of wasm-direct-core stay outside the guest.
# - `runner-device`: a runner passes availability and settings, and the
#   machine crate lowers, assembles, loads and launches.
# - `polylogy-host`: the polylogy crates are guests and reach the host
#   through wasm-direct-core operations.
# - `hardware-control`: every hardware control (module, PCI and IPMI tools,
#   writes to the PCI control files of sysfs, host card enumeration) goes
#   through contrib/polylogy-*.
# - `model-crate`: model code lives in `services/ai-inference/<model>`
#   alone: tokenizer, checkpoint and template modules stay out of the other
#   example and contrib crates, and `services/ai-inference` holds one crate
#   per model.
# - `model-service`: a service crate is its model code plus one
#   `cdl_model_ai_inference::serve!` call, its one exposure the handler
#   that macro registers, and models/ai-inference holds the registration
#   macro.
# - `model-name`: the compiler, the runtime and the polytime, polylogy and
#   polyasm crates carry zero model names.
# - `edf-route`: the own EDF/FXB output route stays out of the tree;
#   official EDF task binaries serve as the reference.
# - `host-interface`: host interfaces outside the sanctuary build on the
#   `wasm-direct::*` namespaces the sanctuary declares.
# - `module-tree`: every source file under the `src/` of a crate belongs to
#   the module tree its crate roots reach.
# - `compiler-glue`, `compiler-spawn`: the PolyASM files of 3rd/rust hold
#   glue alone, the lowering to PolyASM wire values living in the frontend
#   crates, and the compiler links those crates as libraries.
# - `polyasm-intrinsic`: every guest-visible PolyASM intrinsic lives in
#   `core::polyasm::intrinsics`, pairs one to one with an
#   `Emitter::emit_<Row>` method, and that method carries its default
#   (fallback) body.
# - `polyasm-target`: rustc_target carries the `polyasm`, `polyasm32` and
#   `polyasm64` targets, and `supported_targets!` lists them.
# - `placement-attr`: the open math module and the guests bind by zero
#   symbol names (`inline(never)`, `used`, `no_mangle`, `export_name`,
#   `link_name`); the compiler places each call.
#
# Rust practices:
#
# - `path-attr`: `#[path]` lives in `contrib/polyasm` alone.
# - `env-read`: the top-level clap struct of a runner reads the environment
#   and the command line through `env =` on its derive fields. `std::env`
#   reads (`var`, `var_os`, `vars`, `vars_os`, `args`, `args_os`,
#   `set_var`, `remove_var`, `temp_dir`, `home_dir`, imported names alike),
#   the `/proc/self/environ`, `/proc/self/cmdline` and `/proc/cmdline`
#   literals, `*from_env` and `*from_environment` readers and clap parses of
#   a fixed argument array report everywhere, and a clap builder
#   `.env(name)` or a clap parse reports outside the entry files of
#   executables (`examples/**/runner`, `src/main.rs`, `src/bin/`); build
#   scripts read the environment of cargo.
# - `env-macro`: `env!` and `option_env!` read the names of cargo and the
#   `rustc-env=` names of the build script alone; every other value reaches
#   code through a clap env field and travels as a parameter.
# - `guest-env`: values reach our own programs as arguments and stdin, and
#   child environment variables carry the names of the toolchain alone.
# - `python-env`: a Python guest takes its settings as arguments.
# - `tracing-path`: tracing reaches code through
#   `::wasm_direct_core::tracing` outside wasm-direct-core (`use tracing`,
#   `extern crate tracing`, `::tracing::` and a bare `tracing::` path, which
#   names the facade once a use item or a `mod tracing` binds that name).
# - `tracing-gate`: facade events run with zero `cfg(feature = "tracing")`
#   gate around them.
# - `unsaid`: the tracing facade of wasm-direct-core holds the one helper
#   for tracing-only values; the `unsaid` and `quiet` helpers of other
#   crates stay out.
# - `error-drop`: an error reaches `crate::tracing::warn!` (or `error!`,
#   `debug!`) through the facade in place of a `let _ =` (a binding on the
#   next line and a typed `let _: T =` included) or a `_ =` statement; the
#   print, panic and error modules of wasm-direct-core write directly, and a
#   `let _ =` of a call to a fn of the same file whose every return type
#   holds no Result and no error drops a value, and no error.
# - `libc-value`: a C library value reaches code as the crate's own literal
#   const in its `consts.rs`, compared with the libc value at compile time
#   where libc is a dependency; libc functions, types and those compile-time
#   comparisons (an `assert!` line with `==`, or a line of a
#   `const _: () = const { .. };` block) read libc, and a file that names its
#   own module `libc` (`.. as libc;`) reads its own literal consts; a `use`
#   item that imports a libc value names it as well.
# - `consts-file`: a crate keeps its constants in the `consts.rs` of its
#   source root (the directory of its `lib.rs`, its `main.rs` or the
#   `meson.build` whose structured sources name it); a module directory
#   `consts.rs` joins that file.
# - `libc-place`: a module-level const named after a C library value (a
#   syscall number, an errno or a flag family such as `O_`, `MAP_`, `SO_`)
#   lives in the `consts.rs` of the crate source root alone.
# - `consts-bare`: a C library value reaches a syscall number, an ioctl
#   request, an fcntl command, a signal, a socket domain or option, an mmap
#   protection, an madvise advice, an errno compare and the open flag word
#   of a file through its name in that `consts.rs`.
# - `consts-invented`: a `consts.rs` const takes values for the targets
#   whose C library defines it: a `cfg_select!` arm for a target whose every
#   libc check of that name stands under a gate that excludes the target,
#   and a doc line naming a made-up bit, report.
# - `print`: output goes through the same facade (`print!`, `println!`,
#   `eprint!`, `eprintln!`, `dbg!` and `stdout()` or `stderr()` handles);
#   build scripts, tracing subscriber and layer impls, and the print, panic
#   and error modules of wasm-direct-core write directly.
# - `const-place`: a named `const` lives in the `consts.rs` of its crate;
#   associated consts, `const _`, const generics, const fn and macro
#   templates stay in place.
# - `cfg-macro`, `cfg-pair`: `cfg_select!` chooses between configurations,
#   in place of `cfg!` and of paired `#[cfg(P)]` and `#[cfg(not(P))]`
#   items, statements and match arms.
# - `cfg-define`: a name an item, a single `use` or a `let` binds under two
#   `#[cfg]` predicates of one block takes one definition over `cfg_select!`.
# - `cfg-arm-define`: a name the items or single `use` lines of two arms of
#   an item-level `cfg_select!` define takes one definition whose differing
#   part is the `cfg_select!`; arms that import one name from one path
#   define it once.
# - `cfg-order`: the entries of every `all(..)` and `any(..)` of a cfg
#   predicate (`cfg(..)`, `cfg!(..)`, the predicate of `cfg_attr(..)` and the
#   `cfg_select!` arm conditions) sort alphabetically, digit runs by value.
# - `enum-string`: a choice an enum carries reaches code as an enum: a block
#   whose two or more string-literal match arms run code, and an `==` or
#   `!=` against a string that keys two or more choices of its file (arm
#   patterns and comparisons), take an enum whose conversion reads the text
#   once; arms that map a string to a variant or a value are that
#   conversion.
# - `macro-rules`: a declarative macro is a `pub macro` item (decl_macro),
#   in place of `macro_rules!`.
# - `const-enum`: a choice among named alternatives is an enum; a module of
#   integer constants numbered 0.. or 1.. in order stands for one.
# - `anonymous-type`: a trait names its Self and takes its arguments as
#   parameters; a one-tuple or an impl for a tuple stands for an anonymous
#   type.
# - `exposure`: exposure goes through `#[export]` or `#[offload]`;
#   `no_mangle` and `export_name` attributes stay in the driver, authority
#   and plugin crates: examples/furiosa-npu-driver-rngd, the kernel
#   programs of polytime-machine-sigbpf, the QEMU device plugin and kernel
#   programs of services/device/smartssd, wasm-direct-core,
#   wasm-direct-http, wasm-direct-fio, wasm-direct-bindgen,
#   wasm-direct-http-bindgen, the host ABI of wasm-direct-dylib-polytime and
#   the UEFI `efi_main` entry.
# - `export-cfg`: `sandbox_export_fn.rs` emits one body for every target,
#   with zero target cfg.
# - `include-macro`: data reaches a crate at run time; `include_s[t]r!` and
#   `include_b[y]tes!` stay out of the code.
# - `harness`: harness code stays out of the repository (AGENTS.md): the
#   `t[e]sts/` and `benches/` directories of a crate, `[[t[e]st]]` and
#   `[[bench]]` targets, `#[t[e]st]` attributes, `t[e]st` cfg predicates,
#   `mod t[e]sts`, `t[o]do!` and `T[O]DO` comments; experiments live in
#   `benchmarks/<kind>-<datetime>`.
#
# Words (AGENTS.md) spell the word list zero times: `t[e]st`, `f[i]xture`,
# `v[a]lidat*`, `v[e]rif*`, `p[r]oof`, `e[v]idence`, `c[o]ntract`,
# `h[i]story`, `l[i]neage`, `v[e]rsioning`, `t[o]do`, `r[e]produce`,
# `d[i]gest`, `h[a]sh`, `s[h]a`, `include_s[t]r`, `include_b[y]tes` and
# their Korean names:
#
# - `banned-name`: paths stay clear of the word list; algorithm names such
#   as `s[h]a256`, the S3 operation names under `models/s3` and
#   `services/s3`, and this script keep their names.
# - `code-word`: the Rust identifiers the repository defines, comments and
#   literals; byte and C strings carry data, and external names keep their
#   spelling (paths of crates outside the workspace, the H[a]sh family of
#   std, the methods of external trait impls, the s[h]a algorithms of
#   external data, the names external specifications define, and the S3
#   operation names of the S3 crates).
# - `text-word`: the comments, strings and defined names of scripts,
#   manifests and configuration; the manifest keys of cargo, external
#   packages and their features, Ansible module parameters and external
#   commands keep their spelling.
# - `md-word`: Markdown as words, code included; s[h]a d[i]gests of
#   external data and the `r[e]produce.py` scripts of `benchmarks/` keep
#   their names.
#
# Wording (AGENTS.md):
#
# - `md-wording`, `doc-wording`, `comment-wording`, `message-wording`:
#   Markdown prose, Rust doc comments (`///`, `//!`), the plain comments of
#   Rust, scripts, manifests and configuration, Python docstrings, and the
#   literals of tracing events, panics, error details and clap help texts
#   state what holds in direct positive sentences, with zero negative forms
#   (`않`, `아니`, `아닌`, `없다`, `못하`, `수 없`, `not`, `never`, `cannot`,
#   `n't`) and zero hedged or detached forms (`수 있`, `해당하`,
#   `라고 말하`, `것 같`, `듯하`, `can`, `could`, `may`, `might`,
#   `probably`, `perhaps`, `somewhat`); code spans, link targets, URLs and
#   fenced examples stand outside the prose.
# - `arrogant-word`: every text file spells the r[e]fus family zero times;
#   the errno names `ECONNR[E]FUSED`, `ConnectionR[e]fused`,
#   `ConnectionR[e]fusedError` and "Connection r[e]fused" keep their
#   spelling.
#
# Time (AGENTS.md):
#
# - `md-time`: Markdown documents hold present-tense knowledge: zero dates
#   and date stamps on any line (`YYYY-MM-DD`, `-YYYYMMDD/`, `YYYY년`), zero
#   relative time words (`now`, `currently`, `previously`, `no longer`,
#   `지금`, `이제`, `현재 트리`, `이전에`), zero diary narration (`was`,
#   `were`, `had been`, `I traced`, `the fifth VM`, `round 2`, Hangul tense
#   on a syllable closing on ㅆ other than `있`, `라운드`, `회차`) and zero
#   change sections (`Changelog`, `Release notes`, `변경 이[력]`).
# - `doc-time`: comments of every form hold zero dates, timestamps and
#   calendar words (`today`, `yesterday`, `tomorrow`, `오늘`, `어제`); the
#   Unix epoch names a format.
# - `diary-file`: text documents (`.txt`, `.rst`, `.adoc`) take the
#   `md-time` forms, and the repository keeps zero journal, log or change
#   files.
#
# Version control and the 3rd/ repositories:
#
# - `git-call`: version control runs in the `3rd/` repositories alone; shell
#   scripts, the Justfile, Python and Rust sources, experiment scripts and
#   the hooks call zero version control commands outside
#   `g[i]t -C <...>/3rd/<name>`, override the repository location zero times
#   (`--g[i]t-dir`, `--work-tree`, `G[I]T_DIR` and its kin) and spell the
#   command name whole, as one word.
# - `git-lock`: the repository's `.git` holds zero `*.lock` files.
# - `submodule`: every `3rd/` entry is a `.gitmodules` submodule at an
#   existing `3rd/<name>` path, and a fork reads
#   `git@github.com:ulagbulag/polyasm-<name>.git` on branch `feat/polyasm`.
# - `submodule-index`: the root index holds one gitlink per `.gitmodules`
#   section, at `3rd/<name>` alone, and zero regular `3rd/` entries.
# - `third-commit`: a `feat/polyasm` submodule sits on `feat/polyasm` with
#   one signed commit over its upstream base, authored and committed by the
#   user, its message `feat: add support for polyasm` and the user's
#   Signed-off-by alone, the directory carrying the original name of its
#   upstream remote; a submodule on an upstream url carries zero polyasm
#   commits.
# - `third-clean`: the work tree of each 3rd/ repository equals its index,
#   the build-disk links aside, so the polyasm commit holds every change.
# - `third-serve`: a patch reaches a 3rd/ repository that carries the
#   polyasm commit; an unmodified crate comes from the registry.
# - `third-secret`: the tracked files of a public fork carry zero sensitive
#   data (the NPU node's host name, IPMI command lines and password,
#   addresses of the 10.33 network, paths of this machine, the user's
#   address, GitHub tokens).
# - `third-word`: the lines a fork's polyasm commit adds take the wording,
#   word list and r[e]fus forms, and rustfmt under the fork's own
#   configuration and edition; the names and comments of the parent blob (of
#   a moved file, the blob it leaves) stay upstream's, and the harness code
#   the commit writes reports as `harness`.
#
# Sanctuary:
#
# - `sanctuary`: a report under a sanctuary crate (wasm-direct-core,
#   wasm-direct-http, wasm-direct-bindgen, wasm-direct-http-bindgen,
#   wasm-direct-kernel and wasm-direct-utils, the open math module of
#   wasm-direct-core aside) takes this kind, with the breached kind leading
#   its message, for the permanent sanctuary rule to settle.
# - `sanctuary-edit`: every sanctuary file equals the blob of its root
#   index entry, the files listed in `.claude/sanctuary-open.txt` and the
#   open math module aside.
# - `sanctuary-text`: text about the sanctuary keeps clear of permission
#   phrasing; the permanent self-fix rule settles every sanctuary change.
# - `agents-file`: AGENTS.md holds the user's words exactly as the blob of
#   its index entry.
#
# Hardware and the NPU node:
#
# - `npu-cards`: every NPU card on the node serves runs, chosen by polylogy
#   availability and named by the runner's `--available`, whose default
#   takes every card; a vanished card comes back through its polylogy lease
#   first, and a chassis power cycle runs under `/mnt/build/npu-hw.lock`.
# - `card-literal`: card positions and counts come from configuration,
#   availability and the polylogy graph: zero PCI address literals in code
#   and scripts, and zero fixed card counts.
# - `node-measurement`: node measurements run through the NPU runner's
#   `experiment` command with arguments alone; scripts reach the node, its
#   IPMI, furiosa-llm serve and VFIO through it.
# - `npu-tool`: the Python harnesses of the NPU crates stay retired.
# - `cluster-name`: cluster names live in configuration.
# - `gpu-node`: GPUs live on the NPU node, and text names the GPU path
#   there.
# - `doc-size`: NPU documents live in
#   `contrib/polytime-machine-npu/docs/furiosa/rngd`, a knowledge file
#   within 200 lines and 16384 bytes, an index or README file within 40
#   lines and 3200 bytes.
#
# Repository:
#
# - `build-disk`: build trees live under
#   `/mnt/build/connected-data-lake/artifacts/<path>` with a symlink at
#   `<path>`, an x.py build tree sits at `<directory holding x.py>/build`,
#   and a script changes into that directory before it runs x.py.
# - `build-product`: build products and editor leftovers (`__pycache__/`,
#   `*.pyc`, `*.orig`, `*.rej`, `*.bak`, `*.tmp`) stay out of the tree.
# - `benchmark-layout`: `benchmarks/` holds `stat.csv` and
#   `<kind>-<datetime>` directories, the kind clear of round numbers and of
#   the word list, each with one script (`r[e]produce.sh` or
#   `r[e]produce.py`) that reads zero other experiments, and text results;
#   binaries and build products leave.
# - `stat-row`: task efficiency rows live in `benchmarks/stat.csv`, which
#   opens with `utc,owner,task,outcome`; each row holds four fields, a UTC
#   stamp, an owner and a task, and rows ascend by stamp.
# - `checker-script`: the alignment script holds every check; the checker
#   scripts of `hack/docs` and `hack/hygiene` duplicate its kinds.
# - `hook-registration`: every hook of `.claude/hooks` runs as a command of
#   `.claude/settings.json`.
# - `open-list`: `.claude/sanctuary-open.txt` and
#   `.claude/keep-tree-open.txt` hold an entry during its one edit or
#   removal alone.
# - `toolchain-pin`: the toolchain follows `channel = "nightly"`, with zero
#   dated nightly pins.

export LC_ALL='C.UTF-8'

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
program="$(basename -- "${BASH_SOURCE[0]}" .sh)"

###########################################################
#   Display Width                                         #
###########################################################

# Code point ranges a terminal renders two columns wide, and the zero-width
# marks it renders in place.
wide_ranges=(
    1100-115F 231A-231B 2329-232A 23E9-23EC 23F0 23F3 25FD-25FE 2614-2615
    2648-2653 267F 2693 26A1 26AA-26AB 26BD-26BE 26C4-26C5 26CE 26D4 26EA
    26F2-26F3 26F5 26FA 26FD 2705 270A-270B 2728 274C 274E 2753-2755 2757
    2795-2797 27B0 27BF 2B1B-2B1C 2B50 2B55 2E80-303E 3041-33FF 3400-4DBF
    4E00-9FFF A000-A4CF A960-A97F AC00-D7A3 F900-FAFF FE10-FE19 FE30-FE6F
    FF00-FF60 FFE0-FFE6 1F004 1F0CF 1F18E 1F191-1F19A 1F200-1F251 1F300-1F64F
    1F680-1F6FF 1F900-1F9FF 1FA70-1FAFF 20000-3FFFD
)
zero_ranges=(0300-036F 200B-200F FE00-FE0F)

char_class() {
    local range first last class=''
    for range in "$@"; do
        first="${range%-*}"
        last="${range#*-}"
        if [ "${#first}" -gt 4 ]; then
            class+="$(printf "\\U${first}")"
        else
            class+="$(printf "\\u${first}")"
        fi
        if [ "$first" != "$last" ]; then
            if [ "${#last}" -gt 4 ]; then
                class+="-$(printf "\\U${last}")"
            else
                class+="-$(printf "\\u${last}")"
            fi
        fi
    done
    printf '[%s]' "$class"
}

wide="$(char_class "${wide_ranges[@]}")"
zero="$(char_class "${zero_ranges[@]}")"

###########################################################
#   Shared AWK Functions                                  #
###########################################################

read -r -d '' awk_common <<'AWK'
# Input files and name lists arrive through files, so every list stays clear
# of the argument size limit: `input_files` names a file of input paths, one
# per line, and `input_lists` holds `name=path` words, each file filling the
# variable it names with its lines.
BEGIN {
    if (input_files != "") {
        while ((getline list_entry < input_files) > 0) {
            if (list_entry != "") {
                ARGV[ARGC++] = list_entry
            }
        }
        close(input_files)
    }
    list_count = split(input_lists, list_pairs, " ")
    for (list_k = 1; list_k <= list_count; list_k++) {
        list_at = index(list_pairs[list_k], "=")
        SYMTAB[substr(list_pairs[list_k], 1, list_at - 1)] = lines_of(substr(list_pairs[list_k], list_at + 1))
    }
}

# The lines of file `path`, joined by newlines.
function lines_of(path,    text, line) {
    text = ""
    while ((getline line < path) > 0) {
        text = text (text == "" ? "" : "\n") line
    }
    close(path)
    return text
}

# A file another process removes mid-scan leaves the scan.
BEGINFILE {
    if (ERRNO != "") {
        nextfile
    }
}

# Repository-relative path of the current file.
function relpath(name) {
    if (index(name, root "/") == 1) {
        return substr(name, length(root) + 2)
    }
    return name
}

function report(line, kind, message) {
    printf "%s:%d: %s: %s\n", rel, line, kind, message
}

# Byte order with the path and feature separators first.
function tkey(text) {
    gsub(/[?\/]/, "\001", text)
    return text
}

# A section heading: the first line of a comment block that opens a group,
# a short title ending in a word, such as `# Compatibility / Wasmer`.
function heading_text(text) {
    sub(/^[ \t]*#+[ \t]*/, "", text)
    sub(/[ \t]+$/, "", text)
    if (text == "" || length(text) > 48 || text ~ /[.,;:!?]$/ || text ~ /[=`"]/ || text ~ /^[A-Z]+:/) {
        return ""
    }
    return text
}

# Section headings of one run sort case-insensitively, and a group that opens
# with a key line starts a new run.
function heading_order(kind,    text, sort_key) {
    if (head_pending) {
        text = heading_text(head_text)
        if (text != "") {
            sort_key = tkey(tolower(text))
            if (head_prev != "" && sort_key < head_prev) {
                report(head_line, kind, sprintf("section \"%s\" belongs before section \"%s\"", text, head_prev_text))
            }
            head_prev = sort_key
            head_prev_text = text
        }
    } else if (head_gap) {
        head_prev = ""
    }
    head_pending = 0
    head_gap = 0
}

# Tracks the comment line or blank line before a group.
function heading_line(comment, text, line) {
    if (!comment) {
        head_gap = 1
        head_pending = 0
    } else if (head_gap) {
        head_text = text
        head_line = line
        head_pending = 1
        head_gap = 0
    }
}

function heading_reset() {
    head_gap = 1
    head_pending = 0
    head_prev = ""
}

function dwidth(text,    copy, extra, none) {
    copy = text
    extra = gsub(wide, "", copy)
    copy = text
    none = gsub(zero, "", copy)
    return length(text) + extra - none
}

# Rust style version order: `_` first, digit runs by value.
function vcmp(a, b,    ca, cb, da, db, na, nb) {
    while (a != "" && b != "") {
        da = match(a, /^[0-9]+/)
        if (!da) {
            match(a, /^[^0-9]+/)
        }
        ca = substr(a, 1, RLENGTH)
        a = substr(a, RLENGTH + 1)
        db = match(b, /^[0-9]+/)
        if (!db) {
            match(b, /^[^0-9]+/)
        }
        cb = substr(b, 1, RLENGTH)
        b = substr(b, RLENGTH + 1)
        if (da && db) {
            na = ca + 0
            nb = cb + 0
            if (na != nb) {
                return na < nb ? -1 : 1
            }
            continue
        }
        gsub(/_/, "\001", ca)
        gsub(/_/, "\001", cb)
        if (ca != cb) {
            return ca < cb ? -1 : 1
        }
    }
    if (a == b) {
        return 0
    }
    return a == "" ? -1 : 1
}

# Wording forms of AGENTS.md, one pattern per form. English forms read a
# lowercased text.
BEGIN {
    # Hangul syllables closing on ㅆ carry the past and future marks (`했`,
    # `됐`, `왔`, `졌`, `겠`); `있` keeps the present tense.
    for (syllable = 44032 + 20; syllable <= 55203; syllable += 28) {
        if (syllable != 51080) {
            wording_past = wording_past sprintf("%c", syllable)
        }
    }
    form_negative = "않|아니[다라고며면]|아닌|아닙|(^|[^잘])못( |하|한|할|했|함)|없(다|습니다|음)|(^|[ \t])수 ?없" \
        "|(^|[^[:alnum:]_])(cannot|can not|never|not|[a-z]+n['’]t)([^[:alnum:]_]|$)"
    form_hedged = "(^|[ \t])수도? ?있|해당(하|한|합|해|할|함)|라고 (말하|말한|말합|한다|합니다|할 수)|것 같|듯하|아마" \
        "|(^|[^[:alnum:]_])(can|could|may|might|probably|maybe|perhaps|possibly|likely|unlikely|seems?|seemingly|somewhat|should be fine)([^[:alnum:]_'’]|$)"
    form_date = "(^|[^0-9])(19|20)[0-9][0-9]-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])|(19|20)[0-9][0-9]년|[0-9]+월 [0-9]+일" \
        "|(Jan(uary)?|Feb(ruary)?|Mar(ch)?|Apr(il)?|May|June?|July?|Aug(ust)?|Sep(t|tember)?|Oct(ober)?|Nov(ember)?|Dec(ember)?)\\.? ([0-9]+(st|nd|rd|th)?,? )?(19|20)[0-9][0-9]" \
        "|(^|[^[:alnum:]_])(in|since|until|during|early|late|mid) 20[2-3][0-9]([^0-9]|$)"
    form_stamp = "(^|[^[:alnum:]])20[0-9][0-9](0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])(T[0-9]+)?([^0-9]|$)"
    form_time = "(^|[^[:alnum:]_])(today|tonight|yesterday|tomorrow|recently|currently|nowadays|lately|formerly|previously|now|no longer|any ?more" \
        "|at present|at the moment|right now|for now|later on|going forward|from now on|these days|at the time|at one point|still does" \
        "|next up|what['’]?s next|left to do|tbd)([^[:alnum:]_]|$)" \
        "|오늘|어제|내일|최근|현재(는|로는|까지|에는|로서는|시점)|현재 (트리|구현|코드|버전|저장소)|이전에|이번에|이번 (변경|판정|턴|몫|작업|세션|수정|측정|실행)" \
        "|지난(번|주|달|해)|지난 (주|달|해|번|회차|라운드|실행|측정|작업|세션)|당시|방금|전에는|이후에는|지금|이제|여전히|앞으로|종전|한동안|당분간|더 이상|한때|요즘|올해|작년" \
        "|예정|하명|질문창"
    form_diary = "(^|[^[:alnum:]_])(was|were|had been|has been|have been|had [a-z]+ed|became|existed|has ever|have ever|turned out|turns out|used to|note that" \
        "|(i|we) [a-z]+ed|(i|we) (ran|saw|found|made|wrote|took|got|did|had|built|kept|sent|put|set|tried)|(this|last|next|previous) round|round [0-9]+" \
        "|(first|second|third|fourth|fifth|sixth|seventh|eighth|ninth|tenth)[ -](run|attempt|try|round|vm))([^[:alnum:]_]|$)" \
        "|[" wording_past "](다([^가-힣 ]|$)|다 [^가-힣]|던|고|으며|지만|는데|습니다|음)|[가-힣]던 |바 있|적이 있|던 적|해 왔|있어 왔|앞서 (적|본|말|판정|보고)|내가 " \
        "|라운드|회차|(^|[^가-힣])턴(마다|을|에|이)?([^가-힣]|$)|이번 몫|한 바퀴"
    form_section = "^#+[ \t].*(change ?log|release notes|what['’]?s new|h[i]stor|변경 ?(이[력]|내역|사항|기록)|이[력]|연혁|일지)"

    # Calendar words, which name the day of writing in every context.
    form_clock = "(^|[^[:alnum:]_])(today|tonight|yesterday|tomorrow|nowadays|these days)([^[:alnum:]_]|$)|오늘|어제|내일|요즘|올해|작년"
    form_macro = "include_(s[t]r|b[y]tes)"
    form_word = "(^|[^a-z])(t[e]st(s|ed|ing|er|ers)?|v[a]lidat(e|es|ed|ing|ion|ions|or|ors)|v[e]rif(y|ies|ied|ying|ication|ications|ier|iers|iable)" \
        "|p[r]oofs?|e[v]idences?|f[i]xtures?|v[e]rsioning|h[i]stor(y|ies|ic|ical|ically)|l[i]neages?|t[o]dos?" \
        "|r[e]produc(e|es|ed|ing|tion|tions|ible|ibly|ibility)|c[o]ntracts?|h[a]sh(es|ed|ing|er|ers)?)([^a-z]|$)" \
        "|검[증]|테[스]트|시[험]|증[명]|증[거]|재[현]|이[력]|해[시]|계[약]|계[보]|픽[스]처|할 [일]"
}

# Prose of a Markdown or doc comment line: code spans, link targets and URLs
# leave the text, and an unclosed code span runs to the end of the line.
function prose(text) {
    gsub(/``[^`]*``|`[^`]*`/, " ", text)
    sub(/`.*/, " ", text)
    gsub(/\]\([^)]*\)/, "]", text)
    gsub(/<?https?:\/\/[^ \t<>)]*>?/, " ", text)
    return text
}

# The next match of wording form `form` in `text`, with RSTART and RLENGTH
# set the way match() sets them; `~` runs the fast matcher first.
function form_match(text, form) {
    if (form == "negative") return text ~ form_negative && match(text, form_negative)
    if (form == "hedged") return text ~ form_hedged && match(text, form_hedged)
    if (form == "date") return text ~ form_date && match(text, form_date)
    if (form == "stamp") return text ~ form_stamp && match(text, form_stamp)
    if (form == "time") return text ~ form_time && match(text, form_time)
    if (form == "diary") return text ~ form_diary && match(text, form_diary)
    if (form == "section") return text ~ form_section && match(text, form_section)
    if (form == "clock") return text ~ form_clock && match(text, form_clock)
    if (form == "macro") return text ~ form_macro && match(text, form_macro)
    if (form == "word") return text ~ form_word && match(text, form_word)
    return 0
}

# Reports each match of wording form `form` in `text` as
# `<label> "<match>"; <rule>`, the boundary characters around the form
# trimmed.
function scan(text, line, kind, form, label, rule,    found) {
    while (form_match(text, form)) {
        found = substr(text, RSTART, RLENGTH)
        text = substr(text, RSTART + RLENGTH)
        gsub(/^[^[:alnum:]가-힣]+|[^[:alnum:]가-힣]+$/, "", found)
        if (found ~ /^[A-Za-z0-9]/) {
            sub(/[^A-Za-z0-9]+$/, "", found)
        } else if (found ~ /[가-힣]$/) {
            sub(/^[^가-힣]+/, "", found)
        }
        report(line, kind, sprintf("%s \"%s\"; %s", label, found, rule))
    }
}

# AGENTS.md wording: zero negative, defensive and detached forms.
function wording(text, line, kind) {
    text = tolower(prose(text))
    scan(text, line, kind, "negative", "negative form", "the sentence states what holds")
    scan(text, line, kind, "hedged", "hedged form", "the sentence states the fact directly")
}
AWK

###########################################################
#   TOML                                                  #
###########################################################

read -r -d '' awk_toml <<'AWK'
function file_start() {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    cargo = (base == "Cargo.toml" || base ~ /^Cargo\..*\.toml$/)
    sp = 0
    mode = "key"
    keytext = ""
    table = ""
    table_array = 0
    nh = 0
    block_reset()
    heading_reset()
    multi = ""
    align_flush()
}

# Display name of table header `k`, with the `name` of an array table.
function header_name(k) {
    if (harray[k]) {
        return "[[" hname[k] "]]" (hkey[k] != "" ? " " hkey[k] : "")
    }
    return "[" hname[k] "]"
}

function file_end(    k, rank, sort_key, prev_rank, prev_key, prev) {
    align_flush()
    prev_rank = -1
    for (k = 1; k <= nh; k++) {
        rank = table_rank(hname[k], harray[k])
        if (rank < 0) {
            continue
        }
        sort_key = harray[k] ? tkey(hkey[k]) : tkey(hname[k])
        if (prev_rank >= 0 && (rank < prev_rank || (rank == prev_rank && sort_key < prev_key))) {
            report(hline[k], "toml-table", sprintf("%s belongs before %s", header_name(k), header_name(prev)))
        }
        prev_rank = rank
        prev_key = sort_key
        prev = k
    }
}

# Cargo manifest table order around the core manifest order; other TOML
# files sort their tables by name.
function table_rank(name, array) {
    if (!cargo) {
        return array ? -1 : 0
    }
    if (array) {
        if (name == "bin") return 41
        if (name == "bench") return 80
        if (name == "example") return 81
        return 99
    }
    if (name == "package" || name ~ /^package\./) return 10
    if (name == "badges") return 11
    if (name == "workspace") return 20
    if (name == "workspace.package") return 21
    if (name ~ /^workspace\.lints(\.|$)/) return 22
    if (name ~ /^workspace\.dependencies(\.|$)/) return 23
    if (name ~ /^workspace\./) return 24
    if (name ~ /^lints(\.|$)/) return 30
    if (name == "lib") return 40
    if (name == "features") return 50
    if (name ~ /^build-dependencies(\.|$)/) return 60
    if (name ~ /^dependencies(\.|$)/) return 61
    if (name ~ /^target\..*\.(build-dependencies|dependencies)(\.|$)/) return 62
    if (name ~ /^dev-dependencies(\.|$)/) return 70
    if (name ~ /^target\..*\.dev-dependencies(\.|$)/) return 71
    if (name ~ /^profile(\.|$)/) return 90
    if (name ~ /^patch(\.|$)/) return 95
    if (name == "replace") return 96
    return 99
}

function block_reset() {
    block_key = ""
    block_rank = -1
    block_sort = ""
    block_default = 0
}

# `[features]` order of the core manifest: `default`, then the aggregate
# `full`; the block of `default` lists the platform tiers `alloc`, `std` and
# `standalone` in tier order before its other features.
function feature_rank(name) {
    if (name == "default") return 0
    if (name == "full") return 1
    if (block_default) {
        if (name == "alloc") return 2
        if (name == "std") return 3
        if (name == "standalone") return 4
    }
    return 5
}

function key_rank(name) {
    if (table == "features") {
        return feature_rank(name)
    }
    if (table == "package" || table == "lib" || (table_array && table ~ /^(bin|bench|example)$/)) {
        return name == "name" ? 0 : 1
    }
    return 1
}

function key_sort(name) {
    if (table == "features" && name ~ /.-full$/) {
        name = substr(name, 1, length(name) - 5) "\001"
    }
    return tkey(name)
}

function unquote(text) {
    gsub(/["']/, "", text)
    gsub(/[ \t]/, "", text)
    return text
}

function on_key(text, line,    name, rank, sort_key) {
    name = unquote(text)
    if (table == "features" && name == "default") {
        block_default = 1
    }
    rank = key_rank(name)
    sort_key = key_sort(name)
    heading_order("toml-heading")
    if (block_rank >= 0 && (rank < block_rank || (rank == block_rank && sort_key < block_sort))) {
        report(line, "toml-key", sprintf("\"%s\" belongs before \"%s\"", name, block_key))
    } else if (table == "package" && block_key == "name") {
        report(line, "toml-key", sprintf("a blank line separates \"name\" from \"%s\"", name))
    }
    block_key = name
    block_rank = rank
    block_sort = sort_key
    top_key = name
    if (table_array && name == "name") {
        name_pending = 1
    }
}

# Inline-table key order of the core manifest.
function inline_rank(name) {
    if (name == "package") return 1
    if (name == "path") return 2
    if (name == "git") return 3
    if (name == "branch") return 4
    if (name == "tag") return 5
    if (name == "rev") return 6
    if (name == "version") return 7
    if (name == "registry") return 8
    if (name == "workspace") return 9
    if (name == "default-features") return 10
    if (name == "optional") return 11
    if (name == "features") return 12
    if (name == "level") return 13
    if (name == "priority") return 14
    if (name == "check-cfg") return 15
    return 99
}

# Arrays whose element order carries meaning.
function ordered_array(name) {
    if (table == "alias") return 1
    return name ~ /^(args|authors|cmd|command|entrypoint|link-args|pre-build|run|runner|script|scripts|steps)$/
}

function push(type, name) {
    sp++
    stype[sp] = type
    skey[sp] = name
    sn[sp] = 0
    sstr[sp] = 1
    sgroup[sp] = 0
    tmode[sp] = "key"
    tkeytext[sp] = ""
}

function pending_key() {
    if (sp == 0) {
        return top_key
    }
    if (stype[sp] == "t") {
        return tpending[sp]
    }
    return skey[sp]
}

function add_element(value, string, line, note) {
    sn[sp]++
    sval[sp, sn[sp]] = value
    sline[sp, sn[sp]] = line
    sgrp[sp, sn[sp]] = sgroup[sp]
    snote[sp, sn[sp]] = note
    if (!string) {
        sstr[sp] = 0
    }
}

function pop(    k, rank, prev_rank, name, prev_name) {
    if (stype[sp] == "a") {
        if (sstr[sp] && sn[sp] > 1 && !ordered_array(skey[sp])) {
            for (k = 2; k <= sn[sp]; k++) {
                if (sgrp[sp, k] == sgrp[sp, k - 1] && snote[sp, k] == snote[sp, k - 1] && tkey(sval[sp, k]) < tkey(sval[sp, k - 1])) {
                    report(sline[sp, k], "toml-array", sprintf("\"%s\" belongs before \"%s\" in %s", sval[sp, k], sval[sp, k - 1], skey[sp]))
                }
            }
        }
    } else {
        for (k = 2; k <= sn[sp]; k++) {
            name = sval[sp, k]
            prev_name = sval[sp, k - 1]
            rank = inline_rank(name)
            prev_rank = inline_rank(prev_name)
            if (rank < prev_rank || (rank == prev_rank && rank == 99 && tkey(name) < tkey(prev_name))) {
                report(sline[sp, k], "toml-inline", sprintf("\"%s\" belongs before \"%s\"", name, prev_name))
            }
        }
    }
    sp--
    value_done(0)
}

function value_done(scalar) {
    if (sp == 0) {
        mode = "key"
    } else if (stype[sp] == "t") {
        tmode[sp] = "key"
    } else if (!scalar) {
        sstr[sp] = 0
    }
}

function value_token(k, line) {
    if (T[k] == "[") {
        push("a", pending_key())
        return
    }
    if (T[k] == "{") {
        push("t", pending_key())
        return
    }
    if (sp == 0 && name_pending) {
        hkey[nh] = V[k]
    }
    name_pending = 0
    if (sp > 0 && stype[sp] == "a") {
        add_element(V[k], T[k] == "s", line, line_note)
        return
    }
    value_done(1)
}

function tokenize(s,    i, j, n, c, d, q, buf) {
    NT = 0
    CPOS = 0
    CTEXT = ""
    CEND = 0
    INSIDE = 0
    n = length(s)
    i = 1
    if (multi != "") {
        j = index(s, multi)
        if (j == 0) {
            INSIDE = 1
            return
        }
        i = j + 3
        CEND = i - 1
        multi = ""
    }
    while (i <= n) {
        c = substr(s, i, 1)
        if (c == " " || c == "\t") {
            i++
            continue
        }
        if (c == "#") {
            CPOS = i
            CTEXT = substr(s, i + 1)
            break
        }
        if (c == "\"" || c == "'") {
            q = c c c
            if (substr(s, i, 3) == q) {
                j = index(substr(s, i + 3), q)
                NT++
                T[NT] = "s"
                V[NT] = ""
                if (j == 0) {
                    multi = q
                    CEND = n
                    break
                }
                i += j + 5
                CEND = i - 1
                continue
            }
            j = i + 1
            buf = ""
            while (j <= n) {
                d = substr(s, j, 1)
                if (c == "\"" && d == "\\") {
                    buf = buf substr(s, j, 2)
                    j += 2
                    continue
                }
                if (d == c) {
                    break
                }
                buf = buf d
                j++
            }
            NT++
            T[NT] = "s"
            V[NT] = buf
            i = j + 1
            CEND = j
            continue
        }
        if (index("[]{},=", c)) {
            NT++
            T[NT] = c
            V[NT] = c
            CEND = i
            i++
            continue
        }
        j = i
        while (j <= n && index(" \t[]{},=#\"'", substr(s, j, 1)) == 0) {
            j++
        }
        NT++
        T[NT] = "b"
        V[NT] = substr(s, i, j - i)
        CEND = j - 1
        i = j
    }
}

function parse_line(line,    k, t) {
    for (k = 1; k <= NT; k++) {
        t = T[k]
        if (sp == 0) {
            if (mode == "key") {
                if (t == "b" || t == "s") {
                    if (keytext == "") {
                        keyline = line
                    }
                    keytext = keytext V[k]
                } else if (t == "=") {
                    on_key(keytext, keyline)
                    keytext = ""
                    mode = "value"
                }
                continue
            }
            value_token(k, line)
            continue
        }
        if (stype[sp] == "t") {
            if (tmode[sp] == "key") {
                if (t == "b" || t == "s") {
                    tkeytext[sp] = tkeytext[sp] V[k]
                } else if (t == "=") {
                    tpending[sp] = unquote(tkeytext[sp])
                    tkeytext[sp] = ""
                    sn[sp]++
                    sval[sp, sn[sp]] = tpending[sp]
                    sline[sp, sn[sp]] = line
                    tmode[sp] = "value"
                } else if (t == "}") {
                    pop()
                }
                continue
            }
            if (t == "}") {
                pop()
                continue
            }
            if (t != ",") {
                value_token(k, line)
            }
            continue
        }
        if (t == "]") {
            pop()
        } else if (t != ",") {
            value_token(k, line)
        }
    }
}

# Trailing comments of one block share the column one space after its widest
# line.
function align_add(line, width, column) {
    an++
    aline[an] = line
    awidth[an] = width
    acol[an] = column
}

function align_flush(    k, widest, target) {
    widest = 0
    target = 0
    for (k = 1; k <= an; k++) {
        if (awidth[k] > widest) {
            widest = awidth[k]
        }
        if (acol[k]) {
            target = 1
        }
    }
    if (target) {
        target = widest + 2
        for (k = 1; k <= an; k++) {
            if (acol[k] && acol[k] != target) {
                report(aline[k], "toml-comment", sprintf("trailing comment at column %d, block column %d", acol[k], target))
            }
        }
    }
    an = 0
    adepth = -1
}

FNR == 1 {
    if (NR > 1) {
        file_end()
    }
    file_start()
}

{
    line = $0
    depth = sp
    tokenize(line)
    if (INSIDE) {
        align_flush()
        next
    }
    width = CEND ? dwidth(substr(line, 1, CEND)) : 0
    column = CPOS ? dwidth(substr(line, 1, CPOS - 1)) + 1 : 0

    # Blank and comment-only lines.
    if (NT == 0) {
        align_flush()
        if (sp > 0 && stype[sp] == "a") {
            if (CPOS && CTEXT ~ /^[ \t]*("[^"]*"|'[^']*')[ \t]*,?[ \t]*$/) {
                match(CTEXT, /("[^"]*"|'[^']*')/)
                add_element(substr(CTEXT, RSTART + 1, RLENGTH - 2), 1, FNR, 0)
            } else if (!CPOS) {
                sgroup[sp]++
            }
        } else if (sp == 0) {
            block_reset()
            heading_line(CPOS, "#" CTEXT, FNR)
        }
        next
    }

    # Table headers.
    if (sp == 0 && mode == "key" && T[1] == "[") {
        align_flush()
        align_add(FNR, width, column)
        align_flush()
        header = substr(line, 1, CEND)
        sub(/^[ \t]+/, "", header)
        table_array = (substr(header, 1, 2) == "[[")
        gsub(/^\[+[ \t]*|[ \t]*\]+$/, "", header)
        table = header
        nh++
        hname[nh] = header
        harray[nh] = table_array
        hline[nh] = FNR
        hkey[nh] = ""
        name_pending = 0
        block_reset()
        heading_reset()
        next
    }

    # Column alignment blocks: one depth, closing lines on their own.
    if (T[1] == "]" || T[1] == "}") {
        align_flush()
        align_add(FNR, width, column)
        align_flush()
    } else {
        if (depth != adepth) {
            align_flush()
        }
        adepth = depth
        align_add(FNR, width, column)
    }
    line_note = (CPOS > 0)
    parse_line(FNR)
}

END {
    if (NR > 0) {
        file_end()
    }
}
AWK

###########################################################
#   Git Modules                                           #
###########################################################

read -r -d '' awk_gitmodules <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    section = ""
    key = ""
}

/^[ \t]*\[/ {
    name = $0
    sub(/^[ \t]*\[[^"]*"/, "", name)
    sub(/".*$/, "", name)
    if (section != "" && tkey(name) < tkey(section)) {
        report(FNR, "gitmodules", sprintf("submodule \"%s\" belongs before \"%s\"", name, section))
    }
    section = name
    key = ""
    next
}

/^[ \t]*[A-Za-z]+[ \t]*=/ {
    name = $0
    sub(/^[ \t]*/, "", name)
    sub(/[ \t]*=.*$/, "", name)
    if (key != "" && name < key) {
        report(FNR, "gitmodules", sprintf("key \"%s\" belongs before \"%s\"", name, key))
    }
    key = name
}

# Sections and keys start at the first column.
/^[ \t]+[^ \t]/ {
    report(FNR, "gitmodules", "a .gitmodules line starts at the first column, with zero indentation")
}
AWK

###########################################################
#   Pattern Files                                         #
###########################################################

read -r -d '' awk_patterns <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    prev = ""
    parent = ""
    negated = ""
    heading_reset()
}

/^[ \t]*(#|$)/ {
    prev = ""
    parent = ""
    negated = ""
    heading_line($0 ~ /^[ \t]*#/, $0, FNR)
    next
}

{
    heading_order("pattern-heading")
}

/^!/ {
    pattern = substr($0, 2)
    base = parent
    if (match(base, /[*?[]/)) {
        base = substr(base, 1, RSTART - 1)
    }
    if (parent == "" || index(pattern, base) != 1) {
        report(FNR, "pattern-negation", sprintf("\"%s\" sits directly after the pattern it re-includes", $0))
    } else if (negated != "" && tkey(pattern) < tkey(negated)) {
        report(FNR, "pattern-order", sprintf("\"%s\" belongs before \"!%s\"", $0, negated))
    }
    negated = pattern
    next
}

{
    if (prev != "" && tkey($0) < tkey(prev)) {
        report(FNR, "pattern-order", sprintf("\"%s\" belongs before \"%s\"", $0, prev))
    }
    prev = $0
    parent = $0
    negated = ""
}
AWK

###########################################################
#   Rust                                                  #
###########################################################

read -r -d '' awk_rust <<'AWK'
# The string-literal arms of the previous file report under its own path.
FNR == 1 {
    enum_flush()
    consts_flush()
}

FNR == 1 {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    consts = (base == "consts.rs")
    # A crate keeps its constants in the consts.rs of its source root.
    consts_dir = FILENAME
    sub(/[^\/]*$/, "", consts_dir)
    consts_root = consts && source_root(consts_dir)
    if (consts && !consts_root) {
        report(1, "consts-file", "a consts.rs outside the crate source root; its values join the crate's src/consts.rs")
    }
    consts_flag_word = 0
    comment = 0
    quoted = 0
    raw = -1
    depth = 0
    macros = 0
    attr = ""
    attr_line = 0
    feature_prev = ""
    plain_features = 0
    run_reset()
    block_items = 0
    block_mod = 0
    block_use = 0
    scopes = 0
    scope_depth[0] = 0
    scope_cat[0] = 0
    scope_mod[0] = ""
    use_text = ""
    group_text = ""
    group_prev = -1
    split("", merge_seen)
    merge_attr = ""
    group_blank = 0
    # A crate root reaches its own modules through self::, outside its
    # inline modules.
    use_root = FILENAME ~ /(^|\/)(src\/(lib|main)\.rs|src\/bin\/[^\/]+\.rs|build\.rs|(tests|benches|examples)\/[^\/]+\.rs)$/
    use_inline = 0
    split("", group_local)
    split("", group_inner)
    split("", group_bound)
    split("", enum_key)
    split("", drop_plain)
    split("", drop_error)
    drop_sig = ""
    # The names of an inline `mod x { .. }` reach the use items inside it,
    # keyed by the line that opens it; the names of the file reach the rest.
    group_no = group_depth = group_start = 0
    consts_libc = 0
    while ((getline group_read < FILENAME) > 0) {
        if (index(group_read, "libc")) {
            consts_libc = 1
        }
        group_no++
        enum_keys(group_read)
        group_code = group_read
        gsub(/"([^"\\]|\\.)*"|'([^'\\]|\\.)'|\/\/.*/, "", group_code)
        # The return type of each fn of the file, its signature gathered
        # until its body, its `;` or its `where` clause opens.
        if (drop_sig != "" || group_code ~ /(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/) {
            drop_sig = drop_sig " " group_code
            if (group_code ~ /[{;][ \t]*$/ || group_code ~ /(^|[ \t])where([ \t]|$)/) {
                drop_fn(drop_sig)
                drop_sig = ""
            }
        }
        if (match(group_read, /^[ \t]*(pub(\([^)]*\))?[ \t]+)?(mod|enum|struct|trait|union|type)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
            group_read = substr(group_read, RSTART, RLENGTH)
            sub(/.*[ \t]/, "", group_read)
            group_local[group_read] = 1
            if (group_start) {
                group_inner[group_start, group_read] = 1
            }
        }
        if (!group_start && group_code ~ /^[ \t]*(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\{/) {
            group_start = group_no
            group_open = group_depth + 1
        }
        group_depth += gsub(/\{/, "{", group_code) - gsub(/\}/, "}", group_code)
        if (group_start && group_depth < group_open) {
            group_start = 0
        }
    }
    close(FILENAME)
    # The `extern crate X as Y` aliases of the crate root reach every module
    # through the extern prelude.
    group_root = FILENAME
    if (sub(/\/src\/.*$/, "/src/lib.rs", group_root)) {
        while ((getline group_read < group_root) > 0) {
            if (match(group_read, /^[ \t]*(pub[ \t]+)?extern[ \t]+crate[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+as[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
                group_read = substr(group_read, RSTART, RLENGTH)
                sub(/.*extern[ \t]+crate[ \t]+/, "", group_read)
                group_bound[substr(group_read, match(group_read, /[A-Za-z0-9_]*$/))] = use_group(substr(group_read, 1, index(group_read, " ") - 1))
            }
        }
        close(group_root)
    }

    # Homes of the practices, and their state.
    core = (rel ~ /^crates\/wasm-direct-core\//)
    script = (base == "build.rs")
    runner = (rel ~ /^examples\/(.+\/)?runner\//)
    # The entry file of an executable parses its command line at the top.
    entry_file = runner || rel ~ /(^|\/)src\/(main\.rs|bin\/)/
    path_home = (rel ~ /^contrib\/polyasm\//)
    print_home = (rel ~ /^crates\/wasm-direct-core\/src\/(print\.rs|error\.rs|panic\/)/)
    exposure_home = (rel ~ /^(examples\/furiosa-npu-driver-rngd|contrib\/polytime-machine-sigbpf\/kernel|services\/device\/smartssd|crates\/wasm-direct-(core|http|fio|bindgen|http-bindgen|dylib-polytime))\//)
    export_macro = (rel == "crates/wasm-direct-bindgen/src/sandbox_export_fn.rs")
    alias = 0
    use_tree = ""
    blocks = 0
    block_kind[0] = "o"
    sinks = 0
    header = "o"
    dfence = 0
}

# Source text with comments removed and literal contents emptied.
function code(s,    i, j, n, c, r) {
    if (!comment && !quoted && index(s, "\"") == 0 && index(s, "'") == 0 && index(s, "/*") == 0) {
        i = index(s, "//")
        return i ? substr(s, 1, i - 1) : s
    }
    r = ""
    n = length(s)
    i = 1
    while (i <= n) {
        if (comment) {
            j = index(substr(s, i), "*/")
            if (j == 0) {
                return r
            }
            comment = 0
            i += j + 1
            continue
        }
        if (quoted) {
            closer = "\""
            for (j = 0; j < raw; j++) {
                closer = closer "#"
            }
            while (i <= n) {
                c = substr(s, i, 1)
                if (raw < 0 && c == "\\") {
                    i += 2
                    continue
                }
                if (substr(s, i, length(closer)) == closer) {
                    break
                }
                i++
            }
            if (i > n) {
                return r
            }
            quoted = 0
            i += length(closer)
            raw = -1
            r = r "\""
            continue
        }
        c = substr(s, i, 1)
        if (c == "/" && substr(s, i + 1, 1) == "/") {
            break
        }
        if (c == "/" && substr(s, i + 1, 1) == "*") {
            comment = 1
            i += 2
            continue
        }
        if (c == "\"") {
            quoted = 1
            raw = -1
            r = r "\""
            i++
            continue
        }
        if ((c == "r" || c == "b") && match(substr(s, i), /^b?r#*"/) && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
            quoted = 1
            raw = RLENGTH - (substr(s, i, 1) == "b" ? 3 : 2)
            r = r "\""
            i += RLENGTH
            continue
        }
        if (c == "'") {
            if (substr(s, i + 1, 1) == "\\") {
                j = index(substr(s, i + 2), "'")
                if (j) {
                    r = r "' '"
                    i += j + 2
                    continue
                }
            } else if (substr(s, i + 2, 1) == "'") {
                r = r "' '"
                i += 3
                continue
            }
        }
        r = r c
        i++
    }
    return r
}

function last_segment(path) {
    sub(/.*::/, "", path)
    return path
}

# Derive rank of the core order; the other derive macros share one rank and
# keep the author's order.
function derive_rank(name) {
    name = last_segment(name)
    if (name == "Copy") return 1
    if (name == "Clone") return 2
    if (name == "Debug") return 3
    if (name == "Default") return 4
    if (name == "PartialEq") return 5
    if (name == "Eq") return 6
    if (name == "PartialOrd") return 7
    if (name == "Ord") return 8
    if (name ~ /^H[a]sh$/) return 9
    if (name == "Serialize") return 10
    if (name == "Deserialize") return 11
    if (name == "KnownLayout") return 20
    if (name == "Immutable") return 21
    if (name == "FromZeros") return 22
    if (name == "TryFromBytes") return 23
    if (name == "FromBytes") return 24
    if (name == "IntoBytes") return 25
    if (name == "Unaligned") return 26
    if (name == "TryDefault") return 99
    return 50
}

function derive_cmp(a, b,    ra, rb) {
    ra = derive_rank(a)
    rb = derive_rank(b)
    return ra == rb ? 0 : (ra < rb ? -1 : 1)
}

# `derive(..)` and `derive_const(..)` lists alike.
function check_derives(text, line,    rest, level, i, c, body, n, parts, k, prev, cur) {
    while (match(text, /(^|[^A-Za-z0-9_])derive(_const)?\(/)) {
        rest = substr(text, RSTART + RLENGTH)
        level = 1
        body = ""
        for (i = 1; i <= length(rest); i++) {
            c = substr(rest, i, 1)
            if (c == "(") {
                level++
            } else if (c == ")") {
                level--
                if (level == 0) {
                    break
                }
            }
            body = body c
        }
        text = substr(rest, i + 1)
        n = split(body, parts, ",")
        prev = ""
        for (k = 1; k <= n; k++) {
            cur = parts[k]
            gsub(/[ \t]/, "", cur)
            if (cur == "" || cur ~ /\$/) {
                continue
            }
            if (prev != "" && derive_cmp(cur, prev) < 0) {
                report(line, "derive", sprintf("%s belongs before %s", cur, prev))
            }
            prev = cur
        }
    }
}

function check_features(text, line,    body, n, parts, k, cur) {
    body = text
    sub(/^#!\[feature\(/, "", body)
    sub(/\)\]$/, "", body)
    n = split(body, parts, ",")
    for (k = 1; k <= n; k++) {
        cur = parts[k]
        gsub(/[ \t]/, "", cur)
        if (cur == "") {
            continue
        }
        if (feature_prev != "" && vcmp(cur, feature_prev) < 0) {
            report(line, "feature", sprintf("%s belongs before %s", cur, feature_prev))
        }
        feature_prev = cur
    }
}

function run_reset() {
    mod_prev = ""
    use_prev = ""
}

# Splits a use path at `::` outside braces.
function use_split(path, segs,    n, i, c, level, cur) {
    n = 0
    level = 0
    cur = ""
    for (i = 1; i <= length(path); i++) {
        c = substr(path, i, 1)
        if (c == "{") level++
        if (c == "}") level--
        if (level == 0 && substr(path, i, 2) == "::") {
            segs[++n] = cur
            cur = ""
            i++
            continue
        }
        cur = cur c
    }
    segs[++n] = cur
    return n
}

function root_rank(seg) {
    if (seg == "self") return 0
    if (seg == "super") return 1
    if (seg == "crate") return 2
    if (seg == "") return 3
    return 4
}

function seg_rank(seg) {
    if (seg == "*") return 2
    if (substr(seg, 1, 1) == "{") return 3
    return 1
}

function use_cmp(a, b,    sa, sb, na, nb, k, ra, rb, c) {
    na = use_split(a, sa)
    nb = use_split(b, sb)
    ra = root_rank(sa[1])
    rb = root_rank(sb[1])
    if (ra != rb) {
        return ra < rb ? -1 : 1
    }
    for (k = 1; k <= na && k <= nb; k++) {
        ra = seg_rank(sa[k])
        rb = seg_rank(sb[k])
        if (ra != rb) {
            return ra < rb ? -1 : 1
        }
        c = vcmp(sa[k], sb[k])
        if (c) {
            return c
        }
    }
    return na == nb ? 0 : (na < nb ? -1 : 1)
}

# The group of a use path: 0 `alloc`, `core` and `std`, 1 an external crate,
# 2 `crate`, 3 `self` and the modules and names of the file, 4 `super` and
# one more for each further `super`.
function use_group(path,    root, n) {
    sub(/^::/, "", path)
    if (path ~ /^self::(alloc|core|std)(::|$)/) {
        sub(/^self::/, "", path)
    }
    root = path
    sub(/(::|[{ ]).*/, "", root)
    if (root == "alloc" || root == "core" || root == "std") {
        return 0
    }
    if (root == "crate") {
        return 2
    }
    if (root == "self" || root in group_local) {
        return 50
    }
    if (root == "super") {
        n = 3
        while (path ~ /^super(::|$)/) {
            n++
            sub(/^super(::)?/, "", path)
        }
        return n
    }
    if (root in group_bound) {
        return group_bound[root]
    }
    return 1
}

# Reports a use item that breaks the group order of its run, and binds the
# names it imports to its group.
function use_grouped(text, line,    path, spaced, group, n, items, k, name, root, names) {
    path = text
    sub(/^(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", path)
    sub(/;.*$/, "", path)
    spaced = path
    gsub(/[ \t]+/, " ", spaced)
    gsub(/ as [A-Za-z_][A-Za-z0-9_]*/, "", path)
    gsub(/[ \t]/, "", path)
    group = use_group(path)
    root = path
    sub(/(::|[{ ]).*/, "", root)
    if (path !~ /^::/ && (use_inline ? ((use_inline_start, root) in group_inner) : (root in group_local))) {
        report(line, "use-group", sprintf("use %s reaches an item of the file through self::", path))
    }
    if (use_root && !use_inline && path ~ /^crate::/) {
        name = path
        sub(/^crate::\{?/, "", name)
        sub(/(::|[{},]).*/, "", name)
        if (name in group_local) {
            report(line, "use-group", sprintf("use %s reaches a module of the crate root, which reads self::", path))
        }
    }
    if (text !~ /^pub/ && block_items && depth == 0) {
        report(line, "use-group", sprintf("use %s stands below the items of the file", path))
    }
    if (text !~ /^pub/) {
        block_use = 1
        if (block_mod) {
            report(line, "use-group", sprintf("use %s shares one block of lines with a mod item", path))
        }
    }
    if (text ~ /libc::/ && match(text, /libc::\{[^}]*\}|libc::[A-Z_][A-Z0-9_]*/)) {
        names = substr(text, RSTART + 6, RLENGTH - 6)
        gsub(/[{} \t]/, "", names)
        n = split(names, items, ",")
        for (k = 1; k <= n; k++) {
            if (items[k] ~ /^[A-Z_][A-Z0-9_]*$/) {
                report(line, "libc-value", sprintf("use of libc::%s reaches code as the crate's own const, compared with libc at compile time", items[k]))
            }
        }
    }
    if (group_prev >= 0) {
        if (group < group_prev) {
            report(line, "use-group", sprintf("use %s belongs before the group of use %s", path, group_path))
        } else if (group > group_prev && !group_blank) {
            report(line, "use-group", sprintf("a blank line separates use %s from the group of use %s", path, group_path))
        } else if (group == group_prev && use_cmp(path, group_path) < 0) {
            report(line, "use-group", sprintf("use %s belongs before use %s", path, group_path))
        }
    }
    group_prev = group
    group_path = path
    group_blank = 0
    use_merge(text, path, line)
    # Every leaf of the tree binds its name; a prefix ending in :: binds
    # nothing.
    n = split(spaced, items, /[{},]/)
    for (k = 1; k <= n; k++) {
        name = items[k]
        sub(/^[ ]+/, "", name)
        sub(/[ ]+$/, "", name)
        sub(/.* as /, "", name)
        sub(/.*::/, "", name)
        if (name ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && name != "self") {
            group_bound[name] = group
        }
    }
}

# One use item per root in a run: the use items of one run that share their
# visibility, their attributes and their root form one item, and the entries
# of one brace list that start with one segment form one nested entry.
function use_merge(text, path, line,    vis, root, key, i, c, level, seg, has, rd, list, seen) {
    vis = ""
    if (match(text, /^pub(\([^)]*\))?/)) {
        vis = substr(text, RSTART, RLENGTH)
    }
    root = path
    sub(/^::/, "", root)
    sub(/(::|[{ ]).*/, "", root)
    key = depth SUBSEP vis SUBSEP merge_attr SUBSEP root
    if (key in merge_seen) {
        report(line, "use-merge", sprintf("use %s joins the %s:: item of its run (line %d); one item carries them", path, root, merge_seen[key]))
    } else {
        merge_seen[key] = line
    }
    merge_attr = ""
    level = 0
    rd[0] = 1
    for (i = 1; i <= length(path); i++) {
        c = substr(path, i, 1)
        if (c == "{") {
            level++
            list[level] = i
            seg[level] = ""
            has[level] = 0
            rd[level] = 1
        } else if (c == "," || c == "}") {
            if (level > 0 && has[level] && seg[level] != "self") {
                if ((list[level], seg[level]) in seen) {
                    report(line, "use-merge", sprintf("use %s holds two %s:: entries in one brace list; one nested entry carries them", path, seg[level]))
                }
                seen[list[level], seg[level]] = 1
            }
            if (c == "}") {
                level--
            } else {
                seg[level] = ""
                has[level] = 0
                rd[level] = 1
            }
        } else if (c == ":") {
            if (rd[level]) {
                rd[level] = 0
                has[level] = 1
            }
        } else if (rd[level]) {
            seg[level] = seg[level] c
        }
    }
}

function use_item(text, line,    path, list, n, items, k, prev, cur) {
    path = text
    sub(/^(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", path)
    sub(/;.*$/, "", path)
    gsub(/[ \t]/, "", path)
    if (use_prev != "" && use_cmp(path, use_prev) < 0) {
        report(line, "use-order", sprintf("use %s belongs before use %s", path, use_prev))
    }
    use_prev = path
    mod_prev = ""
    if (match(path, /\{[^{}]*\}$/)) {
        list = substr(path, RSTART + 1, RLENGTH - 2)
        n = split(list, items, ",")
        prev = ""
        for (k = 1; k <= n; k++) {
            cur = items[k]
            if (cur == "") {
                continue
            }
            if (prev != "" && (cur == "self" || (prev != "self" && use_cmp(cur, prev) < 0))) {
                report(line, "use-order", sprintf("%s belongs before %s", cur, prev))
            }
            prev = cur
        }
    }
}

function consts_item(text, line, opens,    cat, name, kind) {
    cat = 0
    if (text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        cat = 1
        kind = "use item"
    } else if (text ~ /^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]/ && text !~ /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+(unsafe[ \t]+)?fn[ \t]/) {
        cat = 2
        kind = "constant"
    } else if (match(text, /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        cat = 3
        kind = "module"
        name = substr(text, RSTART, RLENGTH)
        sub(/.*mod[ \t]+/, "", name)
    }
    if (!cat) {
        return
    }
    if (cat < scope_cat[scopes]) {
        report(line, "consts-order", sprintf("%s after a %s; a constant module lists use items, then constants, then nested modules", kind, scope_kind[scopes]))
    } else {
        scope_cat[scopes] = cat
        scope_kind[scopes] = kind
    }
    if (cat == 3) {
        if (scope_mod[scopes] != "" && vcmp(name, scope_mod[scopes]) < 0) {
            report(line, "consts-order", sprintf("module %s belongs before module %s", name, scope_mod[scopes]))
        }
        scope_mod[scopes] = name
        if (opens) {
            scopes++
            scope_depth[scopes] = depth + 1
            scope_cat[scopes] = 0
            scope_kind[scopes] = ""
            scope_mod[scopes] = ""
        }
    }
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    sub(/[ \t]+$/, "", text)
    copy = clean
    opens = gsub(/\{/, "", copy)
    copy = clean
    closes = gsub(/\}/, "", copy)
    inside = (macros > 0)
    inside_use = inside && !macro_select[macros]

    # The use groups of each run of use items; blank lines, comments and
    # attributes keep a run, every other line ends it.
    if (group_text != "") {
        group_text = group_text " " text
        if (index(text, ";")) {
            use_grouped(group_text, group_line)
            group_text = ""
        }
    } else if (text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        group_line = FNR
        if (index(text, ";")) {
            use_grouped(text, FNR)
        } else {
            group_text = text
        }
    } else if ($0 ~ /^[ \t]*$/) {
        group_blank = 1
        block_mod = 0
        block_use = 0
    } else if (text != "" && text !~ /^#\[/ && attr == "") {
        if (text ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;/) {
            if (block_use) {
                report(FNR, "use-group", "a mod item shares one block of lines with a use item")
            }
            block_mod = 1
        } else if (text !~ /^\/\//) {
            block_mod = 0
            block_use = 0
        }
        if (depth == 0 && $0 ~ /^(pub(\([^)]*\))?[ \t]+)?((const|unsafe|async|extern)[ \t]+)*(fn|struct|enum|impl|trait|const|static|type|union|macro_rules!)[ \t<!]/) {
            block_items = 1
        }
        if (match(text, /^(pub(\([^)]*\))?[ \t]+)?extern[ \t]+crate[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+as[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
            name = substr(text, RSTART, RLENGTH)
            sub(/.*extern[ \t]+crate[ \t]+/, "", name)
            group_bound[substr(name, match(name, /[A-Za-z0-9_]*$/))] = use_group(substr(name, 1, index(name, " ") - 1))
        }
        if (match(text, /^(pub(\([^)]*\))?[ \t]+)?(mod|enum|struct|trait|union|type)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
            name = substr(text, RSTART, RLENGTH)
            sub(/.*[ \t]/, "", name)
            group_local[name] = 1
        }
        group_prev = -1
        split("", merge_seen)
        merge_attr = ""
    }
    # The attributes of the next use item, every line of them with their
    # literal values, key its merging.
    if (group_text == "" && (attr != "" || text ~ /^#\[/)) {
        merge_attr = merge_attr $0
    }

    # Attributes, collected across lines until their brackets close.
    if (attr != "" || text ~ /^#!?\[/) {
        if (attr == "") {
            attr_line = FNR
        }
        attr = attr " " text
        copy = attr
        balance = gsub(/\[/, "", copy)
        copy = attr
        balance -= gsub(/\]/, "", copy)
        if (balance <= 0) {
            sub(/^ /, "", attr)
            check_derives(attr, attr_line)
            if (attr ~ /^#!\[feature\([^()]*\)\]$/) {
                check_features(attr, attr_line)
                plain_features = 1
            } else {
                feature_prev = ""
            }

            # Crate-root `cfg_attr(.., feature(..))` lines lead the plain
            # `#![feature(..)]` lines, as in the core crate.
            if (plain_features && attr ~ /^#!\[[ \t]*cfg_attr[ \t]*\(.*[ \t(,]feature[ \t]*\(/) {
                report(attr_line, "feature", "a cfg_attr(.., feature(..)) line leads the plain #![feature(..)] lines")
            }
            attr = ""
        }
    } else if (use_text != "") {
        use_text = use_text " " text
        if (index(text, ";")) {
            if (inside_use) {
                use_item(use_text, use_line)
            }
            use_text = ""
        }
    } else {
        feature_prev = ""
        if (inside) {
            if (match(text, /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;/)) {
                name = substr(text, RSTART, RLENGTH)
                sub(/.*mod[ \t]+/, "", name)
                sub(/[ \t]*;$/, "", name)
                if (mod_prev != "" && vcmp(name, mod_prev) < 0) {
                    report(FNR, "mod-order", sprintf("mod %s belongs before mod %s", name, mod_prev))
                }
                mod_prev = name
                use_prev = ""
            } else if (text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
                use_line = FNR
                if (index(text, ";")) {
                    if (inside_use) {
                        use_item(text, FNR)
                    }
                } else {
                    use_text = text
                }
            } else {
                run_reset()
            }
        }
    }

    if (consts && depth == scope_depth[scopes] && text != "" && text !~ /^#/) {
        consts_item(text, FNR, opens > closes)
    }

    # Brace macros such as `cfg_if! {` hold items rustfmt leaves alone, and
    # rustfmt orders the use items of `cfg_select! {`.
    if (text ~ /[A-Za-z0-9_]![ \t]*\{$/) {
        macros++
        macro_depth[macros] = depth
        macro_select[macros] = (text ~ /(^|[^A-Za-z0-9_])cfg_select![ \t]*\{$/)
        run_reset()
    }

    # Choices an enum carries: string-literal arms that run code, and
    # comparisons against a string that keys a choice twice or more.
    if (enum_n && depth < enum_depth) {
        enum_flush()
    }
    if (index(clean, "\"\"") && index(clean, "=")) {
        enum_line(clean, FNR)
    }
    if (!use_inline && text ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*\{/) {
        use_inline = depth + 1
        use_inline_start = FNR
    }
    depth += opens - closes
    if (use_inline && depth < use_inline) {
        use_inline = 0
    }
    while (macros > 0 && depth <= macro_depth[macros]) {
        macros--
        run_reset()
    }
    while (scopes > 0 && depth < scope_depth[scopes]) {
        scopes--
    }
}

# The practices of the Rust sources beside their orderings. Their rule reads
# `clean` and `text`, the line the ordering rule leaves with comments removed
# and literal contents emptied, so it follows that rule.

# A use statement whose root is the `tracing` crate, and the local name
# `tracing` a use statement binds to the facade or to a module of its own.
function tracing_use(tree, line,    path) {
    path = tree
    sub(/^(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", path)
    gsub(/[ \t]/, "", path)
    if (path ~ /^(::)?tracing(::|;|as)/) {
        report(line, "tracing-path", "tracing reaches code through ::wasm_direct_core::tracing")
    } else if (path ~ /(::|[{,])tracing([;,}]|as|::\{([^}]*,)?self[,}])/) {
        alias = 1
    }
}

# Block kinds: `i` marks an impl or trait body, `s` the impl of a tracing
# subscriber or layer, `o` every other brace. Bracket groups such as `[T; N]`
# leave the scan first.
function item_blocks(s,    c, stripped) {
    if (index(s, "[")) {
        do {
            stripped = gsub(/\[[^][]*\]/, "", s)
        } while (stripped)
    }
    while (match(s, /[{};]/)) {
        c = substr(s, RSTART, 1)
        s = substr(s, RSTART + 1)
        if (c == "{") {
            blocks++
            block_kind[blocks] = header
            sinks += (header == "s")
            header = "o"
        } else if (c == "}") {
            if (blocks > 0) {
                sinks -= (block_kind[blocks] == "s")
                blocks--
            }
        } else {
            header = "o"
        }
    }
}

# The argument list of the call that opens at `start`, empty when it closes
# on a later line.
function call_args(s, start,    i, c, level) {
    level = 0
    for (i = start; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "(") {
            level++
        } else if (c == ")") {
            level--
            if (level == 0) {
                return substr(s, start + 1, i - start - 1)
            }
        }
    }
    return ""
}

# A clap builder `.env(name)` takes one argument; `Command::env` takes two.
function clap_env(s,    rest, args, copy) {
    rest = s
    while (match(rest, /\.env[ \t]*\(/)) {
        args = call_args(rest, RSTART + RLENGTH - 1)
        rest = substr(rest, RSTART + RLENGTH)
        if (args == "") {
            continue
        }
        copy = args
        gsub(/\([^()]*\)/, "", copy)
        if (index(copy, ",") == 0) {
            return 1
        }
    }
    return 0
}

# Reports each `all(..)` or `any(..)` of a cfg predicate whose entries stand
# out of alphabetical order; quotes and the line breaks of a multi-line
# predicate leave the compared text.
function cfg_order(text, line,    rest, depth, i, c, n, parts, k, prev, cur) {
    rest = text
    while (match(rest, /(^|[^A-Za-z0-9_.])(all|any)[ \t]*\(/)) {
        rest = substr(rest, RSTART + RLENGTH)
        depth = 1
        n = 1
        parts[1] = ""
        for (i = 1; i <= length(rest); i++) {
            c = substr(rest, i, 1)
            if (c == "(") {
                depth++
            } else if (c == ")" && --depth == 0) {
                break
            } else if (c == "," && depth == 1) {
                parts[++n] = ""
                continue
            }
            parts[n] = parts[n] c
        }
        prev = ""
        for (k = 1; k <= n; k++) {
            cur = parts[k]
            gsub(/"/, "", cur)
            gsub(/[ \t]*=[ \t]*/, "=", cur)
            gsub(/[ \t]+/, " ", cur)
            gsub(/\( /, "(", cur)
            gsub(/,? \)/, ")", cur)
            sub(/^ /, "", cur)
            sub(/ $/, "", cur)
            if (cur == "") {
                continue
            }
            if (prev != "" && vcmp(prev, cur) > 0) {
                report(line, "cfg-order", sprintf("%s sorts before %s", cur, prev))
            }
            prev = cur
        }
    }
}

# Whether column `at` of the line lies inside a string literal of the code.
function in_literal(s, at,    before) {
    if (!at || index(clean, "\"") == 0) {
        return 0
    }
    before = substr(s, 1, at - 1)
    return gsub(/"/, "", before) % 2 == 1
}

# Counts the string literals of a source line that key a choice: the
# patterns of a match arm and the operands of `==` and `!=`.
function enum_keys(s,    lit, plain) {
    if (s ~ /^[ \t]*\/\//) {
        return
    }
    if (s ~ /^[ \t]*(Some\(|Ok\()?"([^"\\]|\\.)*"([ \t]*\|[ \t]*"([^"\\]|\\.)*")*\)?[ \t]*(if[ \t].*)?=>/) {
        sub(/=>.*/, "", s)
        while (match(s, /"([^"\\]|\\.)*"/)) {
            enum_key[substr(s, RSTART, RLENGTH)]++
            s = substr(s, RSTART + RLENGTH)
        }
        return
    }
    plain = enum_plain(s)
    while (match(plain, /[=!]=[ \t]*"([^"\\]|\\.)*"|(^|[^A-Za-z0-9_"])"([^"\\]|\\.)*"[ \t]*[=!]=[^>]/)) {
        lit = substr(s, RSTART, RLENGTH)
        s = substr(s, RSTART + RLENGTH)
        plain = substr(plain, RSTART + RLENGTH)
        sub(/^[^"]*/, "", lit)
        sub(/"[^"]*$/, "\"", lit)
        if (lit != "\"\"") {
            enum_key[lit]++
        }
    }
}

# The line with each `=` and `!` inside its string literals spelled `_`, so a
# comparison operator stands outside every literal; every other character
# keeps its column.
function enum_plain(s,    r, i, c, q) {
    r = ""
    q = 0
    for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (q && c == "\\") {
            r = r c substr(s, i + 1, 1)
            i++
            continue
        }
        if (!q && c == "'" && substr(s, i + 1, 2) == "\"'") {
            r = r "'\"'"
            i += 2
            continue
        }
        if (c == "\"") {
            q = !q
        } else if (q && (c == "=" || c == "!")) {
            c = "_"
        }
        r = r c
    }
    return r
}

# A string-literal arm with a code body joins the arms of its block, and a
# comparison reports when its string keys two or more choices of the file.
function enum_line(s, line,    raw, lit, plain) {
    if (s ~ /^[ \t]*(Some\(|Ok\()?""([ \t]*\|[ \t]*"")*\)?[ \t]*(if[ \t].*)?=>/) {
        raw = s
        sub(/^[^=]*=>[ \t]*/, "", raw)
        if (raw !~ /^((Ok|Some|Err)\([ \t]*)*&?(mut[ \t]+)?("|b"|-?[0-9]|true([^A-Za-z0-9_]|$)|false([^A-Za-z0-9_]|$)|'|None([^A-Za-z0-9_]|$)|(format|vec|json)![ \t]*[(\[]|String::from\(|\([ \t]*(-?[0-9]|"|b"|[A-Z&]|self([^A-Za-z0-9_]|$))|[A-Za-z_][A-Za-z0-9_]*((::|\.)[A-Za-z_][A-Za-z0-9_]*)*(::[A-Z][A-Za-z0-9_]*[ \t]*[({]|[ \t]*[,)]|[ \t]*$))/) {
            if (enum_n && depth != enum_depth) {
                enum_flush()
            }
            enum_depth = depth
            enum_at[++enum_n] = line
        }
        return
    }
    if (s ~ /assert(_eq|_ne)?!/) {
        return
    }
    raw = $0
    plain = enum_plain(raw)
    while (match(plain, /[=!]=[ \t]*"([^"\\]|\\.)*"|(^|[^A-Za-z0-9_"])"([^"\\]|\\.)*"[ \t]*[=!]=[^>]/)) {
        lit = substr(raw, RSTART, RLENGTH)
        raw = substr(raw, RSTART + RLENGTH)
        plain = substr(plain, RSTART + RLENGTH)
        sub(/^[^"]*/, "", lit)
        sub(/"[^"]*$/, "\"", lit)
        if (lit != "\"\"" && enum_key[lit] >= 2) {
            report(line, "enum-string", sprintf("the string %s keys %d choices of the file; an enum carries the choice", lit, enum_key[lit]))
        }
    }
}

# Reports the string-literal arms of one block when two or more run code.
# Whether a directory holds the root file of a crate.
function source_root(dir,    probe, k, found) {
    found = 0
    for (k = 1; k <= 3 && !found; k++) {
        probe = dir (k == 1 ? "lib.rs" : k == 2 ? "main.rs" : "meson.build")
        if ((getline consts_probe < probe) >= 0) {
            found = 1
            close(probe)
        }
    }
    return found
}

# The cfg_select! arms of each const of a consts.rs, the gates of its libc
# checks, and doc lines naming a made-up bit.
function consts_track(text,    name, pred) {
    if (match(text, /const[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:[^=;]*=[ \t]*cfg_select![ \t]*\{/)) {
        name = substr(text, RSTART, RLENGTH)
        sub(/^const[ \t]+/, "", name)
        sub(/[ \t]*:.*/, "", name)
        consts_open = name
    } else if (consts_open != "" && match($0, /target_os[ \t]*=[ \t]*"[a-z]+"[ \t]*=>/)) {
        pred = substr($0, index($0, "target_os"))
        sub(/[ \t]*=>.*/, "", pred)
        consts_arm[consts_open, pred] = FNR
        consts_arms[consts_open] = consts_arms[consts_open] SUBSEP pred
    } else if (consts_open != "" && text ~ /^[ \t]*\};/) {
        consts_open = ""
    }
    if (text ~ /^#\[cfg\(/) {
        consts_gate = $0
    } else if (text ~ /^const _: \(\) = const \{/) {
        consts_in_check = 1
    } else if (consts_in_check && text ~ /^\};/) {
        consts_in_check = 0
        consts_gate = ""
    } else if (consts_in_check && match($0, /assert!\([ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*==[ \t]*(::)?libc::/)) {
        name = substr($0, RSTART, RLENGTH)
        sub(/^assert!\([ \t]*/, "", name)
        sub(/[ \t]*==.*/, "", name)
        consts_gates[name] = consts_gates[name] SUBSEP consts_gate
    } else if (text !~ /^#\[/) {
        consts_gate = ""
    }
    if ($0 ~ /^[ \t]*\/\/\/.*(names no such flag|made-up|sits above the [A-Za-z]+ flag word)/) {
        report(FNR, "consts-invented", "a doc line names a made-up bit; the item exists where the OS defines it")
    }
}

# Reports each arm of a const for a target whose every libc check excludes
# that target, then forgets the file.
function consts_flush(    key, parts, name, pred, n, k, all, gates) {
    for (key in consts_arm) {
        split(key, parts, SUBSEP)
        name = parts[1]
        pred = parts[2]
        if (!(name in consts_gates)) {
            continue
        }
        n = split(substr(consts_gates[name], 2), gates, SUBSEP)
        all = n > 0
        for (k = 1; k <= n; k++) {
            if (index(gates[k], "not(" pred ")") == 0) {
                all = 0
            }
        }
        if (all) {
            report(consts_arm[key], "consts-invented", sprintf("%s takes a value for %s, where every check of it is gated away; the item exists where the OS defines it", name, pred))
        }
    }
    split("", consts_arm)
    split("", consts_arms)
    split("", consts_gates)
    consts_open = ""
    consts_gate = ""
    consts_in_check = 0
}

function enum_flush(    k) {
    if (enum_n >= 2) {
        for (k = 1; k <= enum_n; k++) {
            report(enum_at[k], "enum-string", "a string-literal match arm runs code; an enum carries the choice")
        }
    }
    enum_n = 0
}

# Files the fn of one gathered signature under the names whose return type
# holds no Result and no error, or under the names that answer an error.
function drop_fn(sig,    name, at, level, i, c, ret) {
    if (!match(sig, /(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        return
    }
    name = substr(sig, RSTART, RLENGTH)
    sub(/.*fn[ \t]+/, "", name)
    at = index(substr(sig, RSTART + RLENGTH), "(")
    if (!at) {
        return
    }
    at += RSTART + RLENGTH - 1
    level = 0
    for (i = at; i <= length(sig); i++) {
        c = substr(sig, i, 1)
        if (c == "(") {
            level++
        } else if (c == ")" && --level == 0) {
            break
        }
    }
    ret = substr(sig, i + 1)
    if (!sub(/^[ \t]*->[ \t]*/, "", ret)) {
        ret = ""
    }
    sub(/[ \t]*([{;]|(^|[ \t])where([ \t]|$)).*$/, "", ret)
    if (ret == "" || ret ~ /Result|Error|Err([^A-Za-z0-9_]|$)/) {
        drop_error[name] = 1
    } else {
        drop_plain[name] = 1
    }
}

# A `let _ =` of a call to a fn of the file whose every declaration returns a
# type with no Result and no error in it drops a value, and no error.
function drop_value(s,    name) {
    if (!match(s, /^[ \t]*let _ = (self\.)?[A-Za-z_][A-Za-z0-9_]*[ \t]*(::<[^;]*>)?\(/)) {
        return 0
    }
    name = substr(s, RSTART, RLENGTH)
    sub(/^[ \t]*let _ = (self\.)?/, "", name)
    sub(/[^A-Za-z0-9_].*$/, "", name)
    return (name in drop_plain) && !(name in drop_error)
}

{
    item = text
    if (substr(item, 1, 1) == "#") {
        sub(/^(#!?\[[^]]*\][ \t]*)+/, "", item)
    }

    # `#[path]` lives in contrib/polyasm alone.
    if (!path_home && index(text, "path") && (text ~ /^#!?\[[ \t]*path[ \t]*=/ || text ~ /^#!?\[[ \t]*cfg_attr[ \t]*\(.*[(,][ \t]*path[ \t]*=/)) {
        report(FNR, "path-attr", "code of one crate reaches another as a { workspace = true } dependency; #[path] lives in contrib/polyasm alone")
    }

    # The runner's clap struct reads the environment and the command line.
    if (!script) {
        if (index(clean, "env::") && (clean ~ /(^|[^A-Za-z0-9_])env::(var|var_os|vars|vars_os|args|args_os|set_var|remove_var|temp_dir|home_dir)([^A-Za-z0-9_]|$)/ || clean ~ /(^|[^A-Za-z0-9_])env::\{([^}]*[{, \t])?(var|var_os|vars|vars_os|args|args_os|set_var|remove_var|temp_dir|home_dir)[ \t]*[,}]/)) {
            report(FNR, "env-read", "the runner's clap struct reads the environment and the command line; the value reaches here as a parameter")
        }
        if (index($0, "/proc/") && in_literal($0, match($0, /\/proc\/(self\/environ|self\/cmdline|cmdline)/))) {
            report(FNR, "env-read", "the runner's clap struct reads the environment and the command line; the value reaches here as a parameter")
        }
        if (!entry_file && index(clean, ".env") && clap_env(clean)) {
            report(FNR, "env-read", "the runner's clap struct reads a variable through the env attribute of its field")
        }
        if (clean ~ /from_|parse|get_matches/ && (clean ~ /(^|[^A-Za-z0-9_])([A-Za-z0-9_]*_)?from_(default_)?env(ironment)?[ \t]*\(/ || clean ~ /(parse|get_matches)_from[ \t]*\([ \t]*\[/ || (!entry_file && (clean ~ /[A-Za-z0-9_>]::(try_)?parse(_from[ \t]*\(|[ \t]*\([ \t]*\))/ || clean ~ /\.(try_)?get_matches(_from|_mut)?[ \t]*\(/)))) {
            report(FNR, "env-read", "the runner's clap struct holds every setting; a library takes it as a parameter")
        }
    }

    # Tracing reaches code through ::wasm_direct_core::tracing.
    if (!core) {
        if (use_tree == "" && index(item, "use") && item ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
            use_tree = item
            tree_line = FNR
        } else if (use_tree != "") {
            use_tree = use_tree " " text
        }
        if (use_tree != "") {
            if (index(text, ";")) {
                tracing_use(use_tree, tree_line)
                use_tree = ""
            }
        } else if (index(clean, "tracing")) {
            if (item ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+tracing([ \t;{]|$)/) {
                alias = 1
            } else if (item ~ /^extern[ \t]+crate[ \t]+tracing([ \t;]|$)/ || clean ~ /(^|[^A-Za-z0-9_:])::tracing::/ || (!alias && clean ~ /(^|[^A-Za-z0-9_:$])tracing::/)) {
                report(FNR, "tracing-path", "tracing reaches code through ::wasm_direct_core::tracing")
            }
        }
        if (clean ~ /unsaid|quiet/ && (item ~ /^(pub(\([^)]*\))?[ \t]+)?((macro_rules![ \t]*|macro[ \t]+|mod[ \t]+)(unsaid|quiet)|fn[ \t]+unsaid)[A-Za-z0-9_]*/ || clean ~ /(^|[^A-Za-z0-9_])(crate|self|super)::unsaid/ || clean ~ /(^|[^A-Za-z0-9_:])unsaid[A-Za-z0-9_]*!/)) {
            report(FNR, "unsaid", "wasm-direct-core's tracing facade holds the one helper for tracing-only values")
        }
    }

    # Output goes through tracing; build scripts speak to cargo on stdout, a
    # tracing subscriber writes the events it receives, and wasm-direct-core
    # writes through its own print module.
    if (!script && !print_home && !sinks && !(core && index(clean, "crate::print::")) && clean ~ /print|dbg|stdout|stderr/ && (clean ~ /(^|[^A-Za-z0-9_])(print|println|eprint|eprintln|dbg)![ \t]*[(\[{]/ || clean ~ /(^|[^A-Za-z0-9_.])(stdout|stderr)[ \t]*\([ \t]*\)/)) {
        report(FNR, "print", "output goes through ::wasm_direct_core::tracing")
    }

    # Every named const lives in consts.rs; associated consts, `const _`,
    # const generics and const fn stay where they are.
    if (index(item, "const") && !consts && match(item, /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:/) && item !~ /^(pub(\([^)]*\))?[ \t]+)?const[ \t]+_[ \t]*:/ && item !~ /[,>][ \t]*$/ && item !~ /:.*[$#]/ && block_kind[blocks] == "o") {
        name = item
        sub(/^(pub(\([^)]*\))?[ \t]+)?const[ \t]+/, "", name)
        sub(/[ \t]*:.*/, "", name)
        report(FNR, "const-place", sprintf("const %s lives in the crate's consts.rs", name))
    }
    if (item ~ /impl|trait/) {
        if (item ~ /^(pub(\([^)]*\))?[ \t]+)?((unsafe|default|const)[ \t]+)*impl([ \t<]|$).*(Subscriber|Layer(<.*>)?)[ \t]+for[ \t]/) {
            header = "s"
        } else if (item ~ /^(pub(\([^)]*\))?[ \t]+)?((unsafe|default|const|auto)[ \t]+)*(impl|trait)([ \t<]|$)/) {
            header = "i"
        }
    }
    if (clean ~ /[{};]/) {
        item_blocks(clean)
    }

    # cfg_select! over cfg!.
    if (index(clean, "cfg!") && clean ~ /(^|[^A-Za-z0-9_])cfg![ \t]*\(/) {
        report(FNR, "cfg-macro", "cfg_select! chooses between configurations")
    }

    # Sorted cfg predicates, gathered until their parentheses close.
    if (cfg_file != FILENAME) {
        cfg_file = FILENAME
        cfg_text = ""
    }
    if (cfg_text != "" || clean ~ /(^|[^A-Za-z0-9_])cfg(_attr)?!?[ \t]*\(|^[ \t]*(all|any|not)[ \t]*\(/) {
        if (cfg_text == "") {
            cfg_line = FNR
        }
        # The predicates sort with their values, which `clean` blanks.
        cfg_raw = $0
        sub(/\/\/.*/, "", cfg_raw)
        cfg_text = cfg_text " " cfg_raw
        copy = cfg_text
        if (gsub(/\)/, "", copy) >= gsub(/\(/, "", copy)) {
            cfg_order(cfg_text, cfg_line)
            cfg_text = ""
        }
    }

    # C library values through the crate's own consts; a file that names its
    # own module `libc` reads its own literal consts, and the lines of a
    # `const _: () = const { .. };` block compare them with libc.
    if (clean ~ /[ \t]as[ \t]+libc[ \t]*;/) {
        libc_own = FILENAME
    }
    if (clean ~ /^[ \t]*const _: \(\) = const \{/) {
        libc_check = FILENAME
    } else if (clean ~ /^[ \t]*\};/) {
        libc_check = ""
    }
    if (index(clean, "libc::") && libc_own != FILENAME && libc_check != FILENAME && clean !~ /assert!\(.*==|abs_diff\(/) {
        copy = clean
        at = 0
        while (match(copy, /(^|[^A-Za-z0-9_])(::)?libc::[A-Za-z_][A-Za-z0-9_]*/)) {
            name = substr(copy, RSTART, RLENGTH)
            at += RSTART + RLENGTH - 1
            copy = substr(copy, RSTART + RLENGTH)
            sub(/.*libc::/, "", name)
            # A value spells its whole name in capitals; a function or a
            # type of libc (`__errno_location`, `Ioctl`) reads libc.
            if (name ~ /^(SYS_[A-Za-z0-9_]+|[A-Z_][A-Z0-9_]*)$/ && copy !~ /^[ \t]*\(/ && name !~ /^(DIR|FILE)$/ && !in_literal(clean, at)) {
                report(FNR, "libc-value", sprintf("libc::%s reaches code as the crate's own const, compared with libc at compile time", name))
            }
        }
    }

    # C library values by name: a module-level const named after one, in a
    # file that reads libc, lives in the crate-root consts.rs, and the calls, errno compares and flag
    # words that take one read that name.
    if (consts_libc && !consts_root && index(item, "const") && block_kind[blocks] == "o" && match(item, /^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:/)) {
        name = item
        sub(/^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]+/, "", name)
        sub(/[ \t]*:.*/, "", name)
        if (name ~ /^(SYS_[a-z0-9_]+|(AF|AT|CLOCK|EPOLL|F|FD|IPPROTO|LOCK|MADV|MAP|MFD|MSG|O|POLL|PROT|RLIMIT|SFD|SO|SOCK|SOL|SPLICE_F|STATX|TCP|_SC)_[A-Z0-9_]+|SIG(INT|QUIT|TERM|KILL|HUP|USR1|USR2|PIPE|CHLD|ALRM|SEGV|BUS|ILL|FPE|ABRT|TRAP|STOP|CONT)|STD(IN|OUT|ERR)_FILENO|CPU_SETSIZE|(0))$/) {
            report(FNR, "libc-place", sprintf("const %s names a C library value; it lives in the crate's src/consts.rs", name))
        }
    }
    if (index(clean, "FileOptions") || index(clean, "libc::")) {
        consts_flag_word = 1
    }
    if (clean ~ /(^|[^A-Za-z0-9_])(syscall[ \t]*\([ \t]*|(ioctl|fcntl)[ \t]*\([^,()]+,[ \t]*|(kill|tgkill)[ \t]*\([^,()]+,[ \t]*|raise[ \t]*\([ \t]*|socket[ \t]*\([ \t]*|(setsockopt|getsockopt)[ \t]*\([^,()]+,[ \t]*([^,()]+,[ \t]*)?|madvise[ \t]*\([^,()]+,[^,()]+,[ \t]*)-?(0x[0-9a-fA-F_]+|[0-9][0-9_]*)([ \t]*as[ \t]+[A-Za-z_:]+)?[ \t]*[,)]/ || clean ~ /raw_os_error[ \t]*\([ \t]*\)[ \t]*(==|!=)[ \t]*Some[ \t]*\([ \t]*[1-9][0-9]*[ \t]*\)|errno[ \t]*\([ \t]*\)[ \t]*(==|!=)[ \t]*[1-9]/ || (consts_flag_word && clean ~ /(^|[^A-Za-z0-9_.])(flags|operation)[ \t]*&[ \t]*([2-9]|[1-9][0-9]+|0x[0-9a-fA-F]+)([^0-9A-Za-z_x]|$)|^[ \t]*\((64|128|512|1024),[ \t]*/)) {
        report(FNR, "consts-bare", "a C library value spelled as a bare number; the code reads its name in the crate's src/consts.rs")
    }
    if (consts) {
        consts_track(clean)
    }

    # Errors through the facade; a value of a fn whose return type holds no
    # error carries none.
    if (!print_home && (clean ~ /^[ \t]*let _ = / || clean ~ /^[ \t]*let _ =[ \t]*$/ || clean ~ /^[ \t]*let _[ \t]*:[^=]*=[ \t]/ || (clean ~ /^[ \t]*_ = / && clean !~ /=>/)) && clean !~/^[ \t]*let _ = (&|\(|[A-Za-z_][A-Za-z0-9_.]*;)|ManuallyDrop|Box::from_raw|::into_raw\(|\.load\(|(\?|\.unwrap\(\));[ \t]*$/ && rel !~ /\/tracing\.rs$/ && !drop_value(clean)) {
        report(FNR, "error-drop", "an error reaches crate::tracing::warn! through the facade")
    }

    # One definition per name across the arms of an item-level cfg_select!.
    if (arm_file != FILENAME) {
        arm_file = FILENAME
        arm_indent = -1
    }
    if (clean ~ /^[ \t]*cfg_select![ \t]*\{[ \t]*$/) {
        match(clean, /^[ \t]*/)
        arm_indent = RLENGTH
        arm_id = FNR
        arm_n = 0
    } else if (arm_indent >= 0) {
        match(clean, /^[ \t]*/)
        ind = RLENGTH
        if (ind <= arm_indent && clean ~ /^[ \t]*\}/) {
            arm_indent = -1
        } else if (ind == arm_indent + 4 && clean ~ /=>[ \t]*\{[ \t]*$/) {
            arm_n++
        } else if (ind == arm_indent + 8 && arm_n > 0) {
            name = ""
            what = "item"
            if (match(clean, /^[ \t]*(pub(\([^)]*\))?[ \t]+)?((const|unsafe|async|extern)[ \t]+)*(fn|struct|enum|union|trait|type|const|static|mod|macro)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
                name = substr(clean, RSTART, RLENGTH)
                sub(/.*[ \t]/, "", name)
            } else if (match(clean, /^[ \t]*(pub(\([^)]*\))?[ \t]+)?use[ \t]+[^{};]*;/)) {
                what = substr(clean, RSTART, RLENGTH)
                sub(/^[ \t]*(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", what)
                sub(/;$/, "", what)
                name = what
                if (name ~ / as /) {
                    sub(/.* as /, "", name)
                } else {
                    sub(/.*::/, "", name)
                }
            }
            if (name != "" && name != "_" && name != "self" && name != "*") {
                if ((arm_id, name) in arm_seen && arm_seen[arm_id, name] != arm_n && (what == "item" || arm_what[arm_id, name] != what)) {
                    report(FNR, "cfg-arm-define", sprintf("%s takes one definition whose differing part is the cfg_select!", name))
                }
                arm_seen[arm_id, name] = arm_n
                arm_what[arm_id, name] = what
            }
        }
    }

    # pub macro over macro_rules!.
    if (index(item, "macro_rules!") && item ~ /^macro_rules![ \t]*[A-Za-z_]/) {
        report(FNR, "macro-rules", "a declarative macro is a pub macro item (decl_macro)")
    }

    # AGENTS.md bans the file-embedding macros.
    if (index(clean, "include_") && match(clean, /(^|[^A-Za-z0-9_])include_(s[t]r|b[y]tes)![ \t]*[(\[{]/)) {
        name = substr(clean, RSTART, RLENGTH)
        sub(/^[^A-Za-z0-9_]/, "", name)
        sub(/![ \t]*.$/, "", name)
        report(FNR, "include-macro", sprintf("data reaches the crate at run time; AGENTS.md bans %s!", name))
    }

    # AGENTS.md bans harness code and open-work markers in code and comments.
    if (clean ~ /t[e]st|t[o]do/ && (text ~ /^#!?\[[ \t]*([A-Za-z_][A-Za-z0-9_]*::)*t[e]st[ \t]*(\]|\()/ || (text ~ /^#!?\[[ \t]*cfg(_attr)?[ \t]*\(/ && text ~ /[(, \t]t[e]st[ \t]*[),]/) || clean ~ /(^|[^A-Za-z0-9_])cfg![ \t]*\([^)]*(^|[(, \t])t[e]st[ \t]*[),]/ || item ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+t[e]sts?([ \t;{]|$)/ || clean ~ /(^|[^A-Za-z0-9_])t[o]do![ \t]*[(\[{]/)) {
        report(FNR, "harness", "the tree holds production code alone (AGENTS.md)")
    }
    if ($0 ~ /[Tt][Oo][Dd][Oo]/ && $0 ~ /(^|[^A-Za-z0-9_])[Tt][Oo][Dd][Oo]([^A-Za-z0-9_]|$)/ && clean !~ /(^|[^A-Za-z0-9_])[Tt][Oo][Dd][Oo]([^A-Za-z0-9_]|$)/) {
        report(FNR, "harness", "comments state present knowledge (AGENTS.md)")
    }

    # A trait names its Self: zero one-tuples and zero impls for a tuple.
    if (clean ~ /(^|[^$])\([^(),]*[^ (),],\)/ || clean ~ /^[ \t]*impl(<[^>]*>)?[ \t]+[^{]*[ \t]for[ \t]+\([^)]/) {
        report(FNR, "anonymous-type", "a trait names its Self and takes its arguments as parameters: zero one-tuples, zero impls for a tuple")
    }

    # A choice among named alternatives is an enum: a module of integer
    # constants numbered 0.. or 1.. in order stands for one.
    if (consts_module_line && clean ~ /^[ \t]*}[ \t]*$/) {
        if (enum_ok && enum_count >= 2) {
            report(consts_module_line, "const-enum", "a choice among named alternatives is an enum, never a module of numbered constants")
        }
        consts_module_line = 0
    } else if (consts_module_line && clean ~ /^[ \t]*(pub(\([^)]*\))?[ \t]+)?const[ \t]+[A-Z0-9_]+[ \t]*:[ \t]*[iu](8|16|32|64|128|size)[ \t]*=[ \t]*[0-9]+[ \t]*;[ \t]*$/) {
        value = clean
        sub(/;.*/, "", value)
        sub(/.*=[ \t]*/, "", value)
        value += 0
        if ((enum_count == 0 && value > 1) || (enum_count > 0 && value != enum_value + 1)) {
            enum_ok = 0
        }
        enum_value = value
        enum_count++
    } else if (consts_module_line && clean !~ /^[ \t]*$/) {
        enum_ok = 0
    }
    if (clean ~ /^[ \t]*(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[a-z0-9_]+[ \t]*\{[ \t]*$/) {
        consts_module_line = FNR
        enum_ok = 1
        enum_count = 0
    }

    # Exposure goes through #[export] or #[offload].
    if (!exposure_home && substr(text, 1, 1) == "#" && text ~ /^#!?\[/ && text ~ /[[(, \t](no_mangle|export_name)([^A-Za-z0-9_]|$)/ && $0 !~ /export_name[ \t]*=[ \t]*"efi_main"/) {
        report(FNR, "exposure", "exposure goes through #[export] or #[offload]")
    }

    # One #[export] expansion serves every target.
    if (export_macro && (clean ~ /(^|[^A-Za-z0-9_])target_(arch|os|family|env|abi|vendor|endian|pointer_width|has_atomic)([^A-Za-z0-9_]|$)/ || clean ~ /cfg(_attr)?[ \t]*\(([^)]*[(, \t])?(unix|windows)[ \t]*[),]/)) {
        report(FNR, "export-cfg", "the #[export] expansion carries one body for every target")
    }
}

# Doc comment wording: `///` and `//!` lines outside their fenced examples.
/^[ \t]*\/\/[\/!]/ {
    dtext = $0
    sub(/^[ \t]*\/\/[\/!][ \t]?/, "", dtext)
    if (dtext ~ /^[ \t]*(```|~~~)/) {
        dfence = !dfence
    } else if (!dfence) {
        wording(dtext, FNR, "doc-wording")
    }
}

!/^[ \t]*\/\/[\/!]/ {
    dfence = 0
}

END {
    enum_flush()
    consts_flush()
}
AWK

###########################################################
#   Markdown                                              #
###########################################################

read -r -d '' awk_markdown <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    fence = ""
    table = 0
    levels = 0

    # The user's instruction files at the root carry the user's own words.
    user = (rel ~ /^(AGENTS|CLAUDE|PROMPT|_PROMPT|_USER_FEEDBACK)\.md$/)
}

# AGENTS.md banned words as words, code included. S[h]a d[i]gests of external
# data stay as the rule allows, and the `r[e]produce.py` scripts of
# `benchmarks/` keep their name.
function md_words(text, line,    lower) {
    gsub(/benchmarks\/[^ \t`)]*\/r[e]produce\.py/, " ", text)
    scan(tolower(text), line, "md-word", "macro", "banned word", "AGENTS.md bans it at the source")
    lower = tolower(gensub(/([a-z])([A-Z])/, "\\1 \\2", "g", text))
    gsub(/_/, " ", lower)
    scan(lower, line, "md-word", "word", "banned word", "AGENTS.md bans it at the source")
}

# Relative time words, diary narration and change sections in prose; the
# idioms `as it was`, `round trip` and `round robin` stay.
function md_time(text, line) {
    text = tolower(text)
    gsub(/as (it|they) (was|were)|round[ -](trip|robin)/, " ", text)
    scan(text, line, "md-time", "time", "time word", "documents hold present-tense knowledge")
    scan(text, line, "md-time", "diary", "diary form", "documents state what holds in the present tense")
    scan(text, line, "md-time", "section", "change section", "documents hold present-tense knowledge")
}

function table_row(line,    n, i, c, column, ascii) {
    n = 0
    column = 0
    ascii = (line ~ /^[\t -~]*$/)
    for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (c == "\\") {
            column += ascii ? 2 : dwidth(substr(line, i, 2))
            i++
            continue
        }
        column += ascii ? 1 : dwidth(c)
        if (c == "|") {
            pipes[++n] = column
        }
    }
    if (!table) {
        table = FNR
        ref_n = n
        for (i = 1; i <= n; i++) {
            ref[i] = pipes[i]
        }
        return
    }
    if (n != ref_n) {
        report(FNR, "md-table", sprintf("row holds %d pipes, header row %d holds %d", n, table, ref_n))
        return
    }
    for (i = 1; i <= n; i++) {
        if (pipes[i] != ref[i]) {
            report(FNR, "md-table", sprintf("pipe %d at display column %d, header row at %d", i, pipes[i], ref[i]))
            return
        }
    }
}

function list_item(indent, marker, gap,    ordered, content, k, found, number, parent) {
    ordered = (marker ~ /^[0-9]/)
    if (!ordered && marker != "-") {
        report(FNR, "md-list", sprintf("marker \"%s\"; unordered lists use \"-\"", marker))
    }
    if (ordered && marker ~ /\)$/) {
        report(FNR, "md-list", sprintf("marker \"%s\"; ordered lists use \"N.\"", marker))
    }
    if (gap != 1) {
        report(FNR, "md-list", sprintf("%d spaces after the marker; one space follows a marker", gap))
    }
    content = indent + length(marker) + 1
    number = ordered ? substr(marker, 1, length(marker) - 1) + 0 : 0
    found = 0
    for (k = levels; k >= 1; k--) {
        if (lindent[k] == indent) {
            found = 1
            break
        }
        if (lcontent[k] == indent) {
            found = 2
            break
        }
        if (lindent[k] < indent) {
            break
        }
    }
    if (indent == 0) {
        found = (levels >= 1 && lindent[1] == 0) ? 1 : 3
        k = found == 1 ? 1 : 0
    }
    if (found == 1 && lordered[k] == ordered) {
        levels = k
        if (ordered) {
            if (lstyle[k] == "") {
                lstyle[k] = (number == lnumber[k]) ? "alike" : (number == lnumber[k] + 1 ? "sequence" : "")
                if (lstyle[k] == "") {
                    report(FNR, "md-list", sprintf("item %d after item %d; ordered items run in sequence or all alike", number, lnumber[k]))
                    lstyle[k] = "sequence"
                }
            } else if ((lstyle[k] == "alike" && number != lnumber[k]) || (lstyle[k] == "sequence" && number != lnumber[k] + 1)) {
                report(FNR, "md-list", sprintf("item %d after item %d; this list runs %s", number, lnumber[k], lstyle[k] == "alike" ? "all alike" : "in sequence"))
            }
            lnumber[k] = number
        }
        return
    }
    if (found == 0) {
        parent = levels >= 1 ? lcontent[levels] : 0
        for (k = levels; k >= 1; k--) {
            if (lindent[k] < indent) {
                parent = lcontent[k]
                break
            }
        }
        report(FNR, "md-list", sprintf("item indented %d columns; a nested item starts at its parent's content column %d", indent, parent))
        k = levels
    } else if (found == 1) {
        k = k - 1
    } else if (found == 3) {
        k = 0
    }
    levels = k + 1
    lindent[levels] = indent
    lcontent[levels] = content
    lordered[levels] = ordered
    lnumber[levels] = number
    lstyle[levels] = ""
}

{
    line = $0

    # Dates and banned words count on every line, fenced code included; the
    # other wording forms read the prose.
    if (!user) {
        scan(line, FNR, "md-time", "date", "date", "documents hold present-tense knowledge")
        scan(line, FNR, "md-time", "stamp", "timestamp", "documents name a run by its kind, `<kind>-*`")
        md_words(line, FNR)
    }
    if (fence != "") {
        if (match(line, /^[ \t]*(```+|~~~+)[ \t]*$/) && index(line, fence)) {
            fence = ""
        }
        next
    }
    if (match(line, /^[ \t]*(```+|~~~+)/)) {
        fence = substr(line, RSTART, RLENGTH)
        sub(/^[ \t]+/, "", fence)
        table = 0
        next
    }
    if (!user) {
        wording(line, FNR, "md-wording")
        md_time(prose(line), FNR)
    }
    if (line ~ /^[ \t]*\|/) {
        table_row(line)
    } else {
        table = 0
    }
    if (line ~ /^ *([-*_] *)([-*_] *)([-*_] *)+$/) {
        levels = 0
        next
    }
    if (match(line, /^ *([-*+]|[0-9]+[.)]) +/)) {
        prefix = substr(line, 1, RLENGTH)
        match(prefix, /^ */)
        indent = RLENGTH
        marker = substr(prefix, indent + 1)
        sub(/ +$/, "", marker)
        gap = length(prefix) - indent - length(marker)
        list_item(indent, marker, gap)
        next
    }
    if (line ~ /^[ \t]*$/) {
        next
    }
    if (line !~ /^[ \t]/) {
        levels = 0
    }
}
AWK

###########################################################
#   Arrogant Wording                                      #
###########################################################

read -r -d '' awk_arrogant <<'AWK'
# The r[e]fus family in every repository text file, read byte-wise under the
# C locale. External names keep their spelling: the errno `ECONNR[E]FUSED`,
# Rust's `ConnectionR[e]fused`, Python's `ConnectionR[e]fusedError` and the
# errno text "Connection r[e]fused".
FNR == 1 {
    rel = relpath(FILENAME)
}

# Each distinct word of a line reports once.
/[Rr][Ee][Ff][Uu][Ss]/ {
    n = patsplit($0, words, /[[:alnum:]_]*[Rr][Ee][Ff][Uu][Ss][[:alnum:]_]*/, gaps)
    delete seen
    for (k = 1; k <= n; k++) {
        word = tolower(words[k])
        if (word ~ /^(econnr[e]fused|connectionr[e]fused(error)?)$/) {
            continue
        }
        if (word ~ /^r[e]fused$/ && tolower(substr(gaps[k - 1], length(gaps[k - 1]) - 10)) == "connection ") {
            continue
        }
        if (!seen[words[k]]++) {
            report(FNR, "arrogant-word", sprintf("\"%s\"; a positive verb names what happens (\"X goes through Y\", \"Y takes X\")", words[k]))
        }
    }
}
AWK

###########################################################
#   Repository Layout                                     #
###########################################################

# Cargo manifests: workspace membership, dependency sources, package names,
# targets and the `[patch.crates-io]` sources of `Cargo.ci.toml`.
read -r -d '' awk_layout_manifest <<'AWK'
# Code of a physical line up to its comment (`CODE`), and the same text
# with every string character but the quotes turned into `x` (`BLANK`), so
# brackets, dots and `=` inside strings leave the structure alone.
function toml_code(text,    i, n, c, q, code, blank) {
    code = ""
    blank = ""
    q = ""
    n = length(text)
    for (i = 1; i <= n; i++) {
        c = substr(text, i, 1)
        if (q != "") {
            code = code c
            if (q == "\"" && c == "\\" && i < n) {
                code = code substr(text, i + 1, 1)
                blank = blank "xx"
                i++
            } else if (c == q) {
                q = ""
                blank = blank c
            } else {
                blank = blank "x"
            }
            continue
        }
        if (c == "#") {
            break
        }
        if (c == "\"" || c == "'") {
            q = c
        }
        code = code c
        blank = blank c
    }
    CODE = code
    BLANK = blank
}

function trim(text) {
    gsub(/^[ \t]+|[ \t]+$/, "", text)
    return text
}

function unquote(text) {
    gsub(/["' \t]/, "", text)
    return text
}

# Content of the first string of a value.
function unstring(text) {
    if (match(text, /"[^"]*"|'[^']*'/)) {
        return substr(text, RSTART + 1, RLENGTH - 2)
    }
    return ""
}

function dirname(path) {
    if (path !~ /\//) {
        return ""
    }
    sub(/\/[^\/]*$/, "", path)
    return path
}

function manifest_of(path) {
    return path == "" ? "Cargo.toml" : path "/Cargo.toml"
}

function depth_of(blank,    copy, open) {
    copy = blank
    open = gsub(/[[{]/, "", copy)
    copy = blank
    return open - gsub(/[]}]/, "", copy)
}

# Splits the top-level keys of an inline table into `ITEM_KEY[1..]`,
# `ITEM_VALUE[1..]` and `ITEM_BLANK[1..]`, and returns their count.
function inline_items(code, blank,    start, stop, k, n, c, depth, piece, pblank, eq) {
    start = index(blank, "{")
    stop = length(blank)
    while (stop > start && substr(blank, stop, 1) != "}") {
        stop--
    }
    n = 0
    depth = 0
    piece = ""
    pblank = ""
    for (k = start + 1; k <= stop; k++) {
        c = substr(blank, k, 1)
        if (k == stop || (c == "," && depth == 0)) {
            eq = index(pblank, "=")
            if (eq) {
                n++
                ITEM_KEY[n] = unquote(substr(piece, 1, eq - 1))
                ITEM_VALUE[n] = trim(substr(piece, eq + 1))
                ITEM_BLANK[n] = trim(substr(pblank, eq + 1))
            }
            piece = ""
            pblank = ""
            continue
        }
        if (c == "[" || c == "{") {
            depth++
        } else if (c == "]" || c == "}") {
            depth--
        }
        piece = piece substr(code, k, 1)
        pblank = pblank c
    }
    return n
}

# One dependency of one table of the current manifest.
function dep(name, line,    id, k) {
    id = rel SUBSEP dep_table SUBSEP name
    if (id in dep_id) {
        return dep_id[id]
    }
    k = ++dn
    dep_id[id] = k
    dfile[k] = rel
    dname[k] = name
    dline[k] = line
    dplain[k] = dep_plain
    dkeys[k] = ""
    return k
}

function dep_key(k, key, value, vblank) {
    dkeys[k] = dkeys[k] " " key
    if (key == "workspace" && vblank == "true") {
        dws[k] = 1
    } else if (key == "optional" && vblank == "true") {
        dopt[k] = 1
    } else if (key == "package") {
        dpkg[k] = unstring(value)
    }
}

function table_open(blank, code, line,    name, raw, array) {
    array = (blank ~ /^[ \t]*\[\[/)
    name = blank
    gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", name)
    raw = code
    gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", raw)
    table = name
    entry = 0
    dep_table = ""
    if (name == "workspace" || name ~ /^workspace\./) {
        isws[dir] = 1
    }
    if (name == "package") {
        haspkg[rel] = 1
    }
    if (array && name ~ /^(bin|t[e]st|bench)$/) {
        tn++
        tfile[tn] = rel
        tkind[tn] = name
        tline[tn] = line
    }
    if (!array && name ~ /^(target\.[^.]+\.)?(dev-|build-)?dependencies$/) {
        dep_table = name
        dep_plain = (name !~ /(dev|build)-dependencies$/)
    } else if (!array && name ~ /^(target\.[^.]+\.)?(dev-|build-)?dependencies\.[^.]+$/) {
        # `[dependencies.<name>]`: the keys below describe one dependency.
        dep_table = name
        sub(/\.[^.]+$/, "", dep_table)
        dep_plain = (dep_table !~ /(dev|build)-dependencies$/)
        sub(/.*\./, "", raw)
        entry = dep(unquote(raw), line)
    }
}

function statement(code, blank, line,    eq, key, value, vblank, name, rest, k, n, j, path) {
    if (blank ~ /^[ \t]*\[/) {
        table_open(blank, code, line)
        return
    }
    eq = index(blank, "=")
    if (!eq) {
        return
    }
    key = unquote(substr(code, 1, eq - 1))
    value = trim(substr(code, eq + 1))
    vblank = trim(substr(blank, eq + 1))
    if (entry) {
        dep_key(entry, key, value, vblank)
        return
    }
    if (dep_table != "") {
        name = key
        rest = ""
        if (index(key, ".")) {
            name = substr(key, 1, index(key, ".") - 1)
            rest = substr(key, index(key, ".") + 1)
        }
        k = dep(name, line)
        if (rest != "") {
            dep_key(k, rest, value, vblank)
        } else if (vblank ~ /^\{/) {
            n = inline_items(value, vblank)
            for (j = 1; j <= n; j++) {
                dep_key(k, ITEM_KEY[j], ITEM_VALUE[j], ITEM_BLANK[j])
            }
        } else {
            dep_key(k, "version", value, vblank)
        }
        return
    }
    if (table == "package") {
        if (key == "name") {
            pkgname[rel] = unstring(value)
            pkgline[rel] = line
        } else if (key == "homepage") {
            homeline[rel] = line
        }
        return
    }
    if (table == "workspace" && key == "exclude") {
        while (match(value, /"[^"]*"/)) {
            excl[dir, ++excl_n[dir]] = substr(value, RSTART + 1, RLENGTH - 2)
            value = substr(value, RSTART + RLENGTH)
        }
        return
    }
    if (table != "workspace.dependencies" && table != "patch.crates-io") {
        return
    }
    name = key
    sub(/\..*/, "", name)
    path = ""
    n = vblank ~ /^\{/ ? inline_items(value, vblank) : 0
    for (j = 1; j <= n; j++) {
        if (ITEM_KEY[j] == "path") {
            path = unstring(ITEM_VALUE[j])
        } else if (table == "workspace.dependencies" && ITEM_KEY[j] == "package") {
            wspkg[dir, name] = unstring(ITEM_VALUE[j])
        } else if (table == "patch.crates-io" && ITEM_KEY[j] == "git") {
            purl[rel, name] = unstring(ITEM_VALUE[j])
        } else if (table == "patch.crates-io" && ITEM_KEY[j] == "branch") {
            pbranch[rel, name] = unstring(ITEM_VALUE[j])
        }
    }
    if (table == "workspace.dependencies") {
        wsdef[dir, name] = line
        wn++
        wroot[wn] = dir
        wfile[wn] = rel
        wname[wn] = name
        wline[wn] = line
        wpath[wn] = path
    } else {
        pn[rel]++
        pname[rel, pn[rel]] = name
        pline[rel, name] = line
        ppath[rel, name] = path
    }
}

# Directories the repository root's exclude list keeps outside.
function outside(path,    k) {
    for (k = 1; k <= excl_n[""]; k++) {
        if (path == excl["", k] || index(path, excl["", k] "/") == 1) {
            return 1
        }
    }
    return 0
}

# The workspace root of a package directory, or `-` outside every workspace.
function ws_root(path,    at, below, k, excluded) {
    if (outside(path)) {
        return "-"
    }
    at = path
    while (1) {
        if (at in isws) {
            below = at == "" ? path : substr(path, length(at) + 2)
            excluded = 0
            for (k = 1; at != path && k <= excl_n[at]; k++) {
                if (below == excl[at, k] || index(below, excl[at, k] "/") == 1) {
                    excluded = 1
                }
            }
            if (!excluded) {
                return at
            }
        }
        if (at == "") {
            return "-"
        }
        at = dirname(at)
    }
}

# Cargo.ci.toml serves every 3rd/ package of the root [patch.crates-io] from
# its ulagbulag fork.
function ci_sources(ci,    k, name, repo, rrepo, line, url, fork) {
    for (k = 1; k <= pn["Cargo.toml"]; k++) {
        name = pname["Cargo.toml", k]
        repo = ppath["Cargo.toml", name]
        if (repo !~ /^(\.\/)?3rd\/[^\/]+/) {
            continue
        }
        sub(/^(\.\/)?3rd\//, "", repo)
        sub(/\/.*/, "", repo)
        rrepo[name] = repo
        if (!((ci, name) in pline)) {
            rel = "Cargo.toml"
            report(pline[rel, name], "ci-source", sprintf("Cargo.ci.toml serves \"%s\" from https://github.com/ulagbulag/polyasm-%s on branch feat/polyasm", name, repo))
        }
    }
    rel = ci
    for (k = 1; k <= pn[ci]; k++) {
        name = pname[ci, k]
        line = pline[ci, name]
        if ((ci, name) in purl) {
            url = purl[ci, name]
            fork = url
            sub(/^https:\/\/github\.com\/ulagbulag\/polyasm-/, "", fork)
            if (fork == url || fork ~ /\// || pbranch[ci, name] != "feat/polyasm") {
                report(line, "ci-source", sprintf("\"%s\" comes from \"https://github.com/ulagbulag/polyasm-<name>\" on branch \"feat/polyasm\"", name))
            } else if (!(name in rrepo)) {
                report(line, "ci-source", sprintf("the root [patch.crates-io] serves \"%s\" from its 3rd/%s submodule", name, fork))
            } else if (rrepo[name] != fork) {
                report(line, "ci-source", sprintf("\"%s\" comes from https://github.com/ulagbulag/polyasm-%s, the fork of its 3rd/%s submodule", name, rrepo[name], rrepo[name]))
            }
        } else if (ppath[ci, name] != ppath["Cargo.toml", name]) {
            report(line, "ci-source", sprintf("\"%s\" reads the source of the root [patch.crates-io]", name))
        }
    }
}

FNR == 1 {
    rel = relpath(FILENAME)
    dir = dirname(rel)
    files[++fn] = rel
    table = ""
    entry = 0
    dep_table = ""
    stmt = ""
    sblank = ""
    sdepth = 0
}

{
    toml_code($0)

    # Paths and names on every manifest line, comments aside.
    if (CODE ~ /3rd\/contrib([\/"']|$)/) {
        report(FNR, "third-contrib", "manifest paths stay clear of 3rd/contrib; every 3rd/ entry is a submodule of .gitmodules")
    }
    if (match(CODE, /(^|[^A-Za-z0-9_-])(polytime-llvm-aot|polytime-pe-emulate|poolmap)([^A-Za-z0-9_-]|$)/)) {
        removed = substr(CODE, RSTART, RLENGTH)
        gsub(/[^A-Za-z0-9-]/, "", removed)
        report(FNR, "removed-crate", sprintf("\"%s\" stays removed from every manifest", removed))
    }

    # Statements join their lines until their brackets close.
    if (stmt == "") {
        if (BLANK ~ /^[ \t]*$/) {
            next
        }
        sline = FNR
    }
    stmt = stmt " " CODE
    sblank = sblank " " BLANK
    sdepth += depth_of(BLANK)
    if (sdepth <= 0) {
        statement(stmt, sblank, sline)
        stmt = ""
        sblank = ""
        sdepth = 0
    }
}

END {
    runner = "^examples/[^/]+(/[^/]+)?/runner$"
    guest = "^examples/.+/guest$"

    for (k = 1; k <= fn; k++) {
        if (files[k] ~ /(^|\/)Cargo\.toml$/) {
            mroot[files[k]] = ws_root(dirname(files[k]))
        }
    }

    # Dependencies of every package.
    for (k = 1; k <= dn; k++) {
        rel = dfile[k]
        r = mroot[rel]
        name = dname[k]
        crate = name
        if (dpkg[k] != "") {
            crate = dpkg[k]
        } else if (dws[k] && (r, name) in wspkg) {
            crate = wspkg[r, name]
        }
        if (haspkg[rel] && r != "-") {
            used[r, name] = 1
            if (!dws[k]) {
                report(dline[k], "member-dependency", sprintf("\"%s\" reads { workspace = true }, with its source in the root [workspace.dependencies]", name))
            } else {
                split(dkeys[k], keys, " ")
                for (j in keys) {
                    if (keys[j] !~ /^(workspace|features|optional|default-features)$/) {
                        report(dline[k], "member-dependency", sprintf("\"%s\" holds features, optional and default-features beside workspace = true; %s lives in the root [workspace.dependencies]", name, keys[j]))
                    }
                }
                if (!((r, name) in wsdef)) {
                    report(dline[k], "member-dependency", sprintf("the [workspace.dependencies] of %s defines \"%s\"", manifest_of(r), name))
                }
            }
        }
        if (crate ~ /^(tracing(-[a-z0-9-]+)?|openark-core)$/ && rel != "crates/wasm-direct-core/Cargo.toml") {
            report(dline[k], "tracing-dependency", sprintf("crates/wasm-direct-core alone depends on %s; this crate reaches tracing through the wasm-direct-core/tracing feature, and a runner installs the subscriber through ::wasm_direct_core::edma::EDMABuilder::observe", crate))
        }
        if (crate == "wasm-direct-core") {
            if (dopt[k] && rel !~ /^(contrib\/polyasm|crates\/wasm-direct-[^\/]+)\/Cargo\.toml$/) {
                report(dline[k], "guest-core", "wasm-direct-core is a plain dependency here; optional lives in contrib/polyasm and crates/wasm-direct-* alone")
            }
            if (dplain[k] && !dopt[k]) {
                core[rel] = 1
            }
        }
        if (crate == "clap" && dplain[k]) {
            clap[rel] = 1
        }
    }

    # Package keys, names and the guest and runner shapes.
    for (k = 1; k <= fn; k++) {
        rel = files[k]
        if (!haspkg[rel]) {
            continue
        }
        path = dirname(rel)
        line = (rel in pkgline) ? pkgline[rel] : 1
        if (mroot[rel] != "-" && rel in homeline) {
            report(homeline[rel], "member-homepage", "a member manifest leaves homepage to the root [workspace.package]")
        }
        if (path ~ guest && !core[rel]) {
            report(line, "guest-core", "a guest depends on wasm-direct-core as a plain [dependencies] entry")
        }
        if (path ~ runner && !clap[rel]) {
            report(line, "runner-clap", "a runner depends on clap and parses its command line through a #[derive(Parser)] struct")
        }
        if (path ~ "^examples/.+/(guest|runner)$" && rel in pkgname) {
            kind = path
            sub(/^examples\//, "", kind)
            sub(/\/(guest|runner)$/, "", kind)
            gsub(/[\/.]/, "-", kind)
            expected = "wasm-direct-example-" kind (path ~ /guest$/ ? "-guest" : "")
            if (pkgname[rel] != expected) {
                report(line, "example-name", sprintf("the package name reads \"%s\"", expected))
            }
        }
    }

    # Bin and harness targets.
    for (k = 1; k <= tn; k++) {
        rel = tfile[k]
        if (tkind[k] == "bin") {
            if (dirname(rel) !~ runner && rel !~ /^ebpf\//) {
                report(tline[k], "bin-target", "bin targets live in examples/*/runner and examples/*/*/runner alone")
            }
        } else {
            report(tline[k], "harness", sprintf("[[%s]] targets stay out of the repository; experiments live in benchmarks/<kind>-<datetime>", tkind[k]))
        }
    }

    # In-tree crates of a [workspace.dependencies] table serve a member.
    for (k = 1; k <= wn; k++) {
        if (wpath[k] == "" || wpath[k] ~ /^(\.\.\/|(\.\/)?3rd\/)/ || outside(wroot[k])) {
            continue
        }
        if (!((wroot[k], wname[k]) in used)) {
            rel = wfile[k]
            report(wline[k], "unused-crate", sprintf("a member of this workspace depends on \"%s\"", wname[k]))
        }
    }

    if (("Cargo.ci.toml" in pn) && ("Cargo.toml" in pn)) {
        ci_sources("Cargo.ci.toml")
    }
}
AWK

# The tree below the repository root as `<type> <path>` records: crate
# harness directories, bin directories, removed crates and the AGENTS.md word
# list in path names.
read -r -d '' awk_layout_tree <<'AWK'
function dirname(path) {
    if (path !~ /\//) {
        return ""
    }
    sub(/\/[^\/]*$/, "", path)
    return path
}

# A path inside a directory that carries a report of its own.
function covered(path,    k) {
    for (k = 1; k <= cn; k++) {
        if (index(path, cover[k] "/") == 1) {
            return 1
        }
    }
    return 0
}

function cover_dir(k) {
    if (etype[k] == "d") {
        cover[++cn] = epath[k]
    }
}

# The first word of the AGENTS.md list a name carries; algorithm names such
# as `s[h]a256` and `s[h]a1sum` serve external data, the case AGENTS.md
# admits.
function listed(name,    words, word) {
    name = tolower(name)
    gsub(/s[h]a[0-9]+(sum)?/, " ", name)
    words = "t[e]st(s|ing)?|f[i]xtures?|v[a]lidat(e|es|ed|ing|ion|ions|or|ors)|v[e]rif(y|ies|ied|ier|iers|ication|ications)|p[r]oofs?|e[v]idences?|t[o]dos?|r[e]produc(e|es|ed|er|ers|ing|ible|tion|tions)|c[o]ntracts?|l[i]neages?|h[i]stor(y|ies)|v[e]rsioning|d[i]gests?|h[a]sh(es|ing)?|s[h]a|i[n]clude_str|i[n]clude_bytes"
    if (match(name, "(^|[^a-z])(" words ")([^a-z]|$)")) {
        word = substr(name, RSTART, RLENGTH)
        gsub(/^[^a-z]+|[^a-z]+$/, "", word)
        return word
    }
    return ""
}

BEGIN {
    RS = "\0"
}

{
    n++
    etype[n] = substr($0, 1, 1)
    epath[n] = substr($0, 3)
    if (etype[n] == "f" && epath[n] ~ /(^|\/)Cargo\.toml$/) {
        crate = epath[n]
        sub(/\/?Cargo\.toml$/, "", crate)
        pkg[crate] = 1
    }
}

END {
    runner = "^examples/[^/]+(/[^/]+)?/runner$"
    for (k = 1; k <= n; k++) {
        rel = epath[k]
        if (covered(rel)) {
            continue
        }
        base = rel
        sub(/.*\//, "", base)
        up = dirname(rel)
        if (base ~ /^(polytime-llvm-aot|polytime-pe-emulate|poolmap)$/) {
            report(0, "removed-crate", sprintf("\"%s\" stays removed from the tree", base))
            cover_dir(k)
            continue
        }
        if (etype[k] == "d" && base ~ /^(t[e]sts|benches)$/ && up in pkg) {
            report(0, "harness", sprintf("a crate holds its product code alone; %s/ stays out and experiments live in benchmarks/<kind>-<datetime>", base))
            cover_dir(k)
            continue
        }
        if (etype[k] == "d" && base == "bin" && up ~ /(^|\/)src$/ && dirname(up) in pkg && dirname(up) !~ runner && rel !~ /^ebpf\//) {
            report(0, "bin-target", "bin targets live in examples/*/runner and examples/*/*/runner alone")
            cover_dir(k)
            continue
        }
        if (rel ~ /^hack\/v[a]lidate-alignment\.sh$/ || rel ~ /^(models|services)\/s3\//) {
            continue
        }
        word = listed(base)
        if (word != "") {
            report(0, "banned-name", sprintf("names stay clear of the AGENTS.md word list (\"%s\")", word))
            cover_dir(k)
        }
    }
}
AWK

# `.gitmodules` against the entries of `3rd/` (`entries`, one per line).
read -r -d '' awk_layout_submodules <<'AWK'
function value(text) {
    sub(/^[^=]*=[ \t]*/, "", text)
    sub(/[ \t]+$/, "", text)
    return text
}

# Every submodule is a 3rd/ repository, and a fork of ulagbulag tracks
# `feat/polyasm` at `git@github.com:ulagbulag/polyasm-<name>.git`.
function finish(    name, fork) {
    if (section_line == 0) {
        return
    }
    if (path == "") {
        report(section_line, "submodule", "a submodule names its 3rd/<name> path")
    } else {
        registered[path] = 1
        if (path !~ /^3rd\/[^\/]+$/) {
            report(path_line, "submodule", "every submodule lives at 3rd/<name>")
        } else if (!(path in present)) {
            report(path_line, "submodule", sprintf("%s names an existing 3rd/ repository", path))
        }
    }
    name = path
    sub(/^3rd\//, "", name)
    fork = "git@github.com:ulagbulag/polyasm-" name ".git"
    if (url ~ /ulagbulag/) {
        if (url != fork) {
            report(url_line, "submodule", sprintf("the fork url reads %s", fork))
        }
        if (branch != "feat/polyasm") {
            report(branch_line ? branch_line : section_line, "submodule", "the ulagbulag fork tracks branch = feat/polyasm")
        }
    } else if (branch == "feat/polyasm") {
        report(branch_line, "submodule", sprintf("branch feat/polyasm lives on the fork %s", fork))
    }
}

BEGIN {
    count = split(entries, list, "\n")
    for (k = 1; k <= count; k++) {
        if (list[k] != "") {
            present[list[k]] = 1
        }
    }
}

FNR == 1 {
    rel = relpath(FILENAME)
}

/^[ \t]*\[/ {
    finish()
    section_line = FNR
    path = ""
    url = ""
    branch = ""
    path_line = url_line = branch_line = 0
    next
}

/^[ \t]*path[ \t]*=/ {
    path = value($0)
    path_line = FNR
}

/^[ \t]*url[ \t]*=/ {
    url = value($0)
    url_line = FNR
}

/^[ \t]*branch[ \t]*=/ {
    branch = value($0)
    branch_line = FNR
}

END {
    finish()
    for (entry in present) {
        if (!(entry in registered)) {
            rel = entry
            report(0, "submodule", "every 3rd/ entry is a submodule registered in .gitmodules")
        }
    }
}
AWK

# A runner's `src/main.rs`, read whole.
read -r -d '' awk_layout_runner <<'AWK'
BEGIN {
    RS = "^$"
}

{
    rel = relpath(FILENAME)
    if ($0 !~ /#\[derive\([^)]*Parser/) {
        report(1, "runner-clap", "the runner parses its command line through a #[derive(Parser)] struct in src/main.rs")
    }
}
AWK

# Version control runs in the `3rd/` repositories alone: shell scripts, the
# Justfile, Python and Rust sources call zero version control commands
# outside `g[i]t -C <repository>/3rd/<name>`, override the repository
# location zero times and spell the command name whole.
read -r -d '' awk_layout_vcs <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    lang = rel ~ /\.rs$/ ? "rust" : rel ~ /\.py$/ ? "python" : "shell"
}

# Overrides of the repository location, and the command name joined from
# quoted pieces (`'g'"it"`, `"g" + "it"`, `concat!("g", "it")`).
$0 !~ /^[ \t]*(#|\/\/)/ {
    if ($0 ~ /(^|[^[:alnum:]_-])-[-](g[i]t-dir|work-tree)([= \t"']|$)|(^|[^[:alnum:]_])G[I]T_(DIR|WORK_TREE|COMMON_DIR|INDEX_FILE)[ \t]*[=:"']/) {
        report(FNR, "git-call", "the repository location comes from -C naming a 3rd/ repository alone")
    }
    rest = $0
    while (match(rest, /(["'][A-Za-z]*["'][ \t]*([+,.][ \t]*)?){2,}/)) {
        pieces = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        joined = pieces
        gsub(/["' \t+,.]/, "", joined)
        if (joined ~ /^g[i]t$/ && pieces !~ /g[i]t/) {
            report(FNR, "git-call", "the command name stands whole; version control runs in the 3rd/ repositories alone")
        }
    }
}

# A command word at a command position.
lang == "shell" {
    text = $0
    if (text ~ /^[ \t]*#/) {
        next
    }
    sub(/[ \t]+#[^"'`]*$/, "", text)
    if (text ~ /(^|[;&|(`{])[ \t]*[@-]?[ \t]*((sudo|exec|env|command|nohup|time|then|do|else|if|elif|while|until|!|xargs)[ \t]+(-[^ \t]+[ \t]+)*)*(\/usr\/bin\/)?g[i]t([ \t]|$)/ && text !~ /g[i]t[ \t]+-C[ \t]+["']?[^ \t"']*3rd\/[^ \t"'\/]+/) {
        report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this command line calls it")
    }
    next
}

# The program name as a string of its own, or a shell command string.
lang == "python" && $0 !~ /^[ \t]*#/ && ($0 ~ /["']g[i]t["']/ || $0 ~ /(system|popen|run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\([^)]*["']g[i]t[ \t]/) {
    report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this source calls it")
}

lang == "rust" && $0 !~ /^[ \t]*\/\// && $0 ~ /"g[i]t"/ {
    report(FNR, "git-call", "version control runs in the 3rd/ repositories alone; this source calls it")
}
AWK

# Succeeds when the scan reaches repository path `rel`: a scanned path
# holds it or lies inside it, and zero scanned paths name the whole tree.
scope_reaches() {
    local rel="$1" path
    shift
    [ "$#" -gt 0 ] || return 0
    for path in "$@"; do
        case "${root}/${rel}/" in
        "${path%/}/"*) return 0 ;;
        esac
        case "${path}/" in
        "${root}/${rel}/"*) return 0 ;;
        esac
    done
    return 1
}

# Keeps the report lines under the scanned paths.
layout_scope() {
    local path
    local -a prefixes=()
    if [ "$#" -eq 0 ]; then
        cat
        return
    fi
    for path in "$@"; do
        path="$(realpath -- "$path")"
        if [ "$path" = "$root" ]; then
            cat
            return
        fi
        prefixes+=("${path#"${root}/"}")
    done
    path="$(mktemp -p "$work")"
    printf '%s\n' "${prefixes[@]}" >"$path"
    awk -v list="$path" '
        BEGIN {
            while ((getline line < list) > 0) {
                prefix[++count] = line
            }
            close(list)
        }
        {
            for (k = 1; k <= count; k++) {
                if (prefix[k] != "" && (index($0, prefix[k] ":") == 1 || index($0, prefix[k] "/") == 1)) {
                    print
                    next
                }
            }
        }
    '
}

# Reports the layout of the whole repository, kept to the scanned paths.
layout_reports() {
    local entry rel type entries=''
    local -a records=() manifests=() mains=() sources=()
    while IFS= read -r -d '' entry; do
        records+=("$entry")
        type="${entry%% *}"
        rel="${entry#* }"
        [ "$type" = f ] || continue
        # Runners sit one or two levels below `examples/`.
        case "/${rel}" in
        */Cargo.toml) manifests+=("${root}/${rel}") ;;
        /examples/*/*/*/runner/*) ;;
        /examples/*/runner/src/main.rs) mains+=("${root}/${rel}") ;;
        esac
        case "/${rel}" in
        *.sh | *.bash | *.zsh | *.py | *.rs | */Justfile | */justfile | *.just) sources+=("${root}/${rel}") ;;
        esac
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -printf '%y %P\0'
    )
    if [ -f "${root}/Cargo.ci.toml" ]; then
        manifests+=("${root}/Cargo.ci.toml")
    fi

    # The experiment scripts and the repository hooks call commands too.
    for entry in "${root}"/benchmarks/*/r[e]produce.* "${root}"/.claude/hooks/*.sh; do
        [ -f "$entry" ] && sources+=("$entry")
    done

    {
        if [ "${#manifests[@]}" -gt 0 ]; then
            awk_list layout-manifests "${manifests[@]}"
            awk -v root="$root" -v input_files="${work}/layout-manifests.list" -f "${work}/layout-manifest.awk"
        fi
        printf '%s\0' "${records[@]}" |
            awk -v root="$root" -f "${work}/layout-tree.awk"

        # A runner holds `src/main.rs`.
        for entry in "${manifests[@]}"; do
            rel="${entry#"${root}/"}"
            case "/${rel}" in
            /examples/*/*/*/runner/Cargo.toml) ;;
            /examples/*/runner/Cargo.toml)
                [ -f "${entry%/Cargo.toml}/src/main.rs" ] ||
                    printf '%s:1: runner-clap: a runner holds src/main.rs with a #[derive(Parser)] struct\n' "$rel"
                ;;
            esac
        done
        if [ "${#mains[@]}" -gt 0 ]; then
            awk_list layout-mains "${mains[@]}"
            awk -v root="$root" -v input_files="${work}/layout-mains.list" -f "${work}/layout-runner.awk"
        fi
        if [ "${#sources[@]}" -gt 0 ]; then
            awk_list layout-sources "${sources[@]}"
            awk -v root="$root" -v input_files="${work}/layout-sources.list" -f "${work}/layout-vcs.awk"
        fi

        # Every 3rd/ entry is a submodule; `3rd/.forks` holds fresh clones.
        if [ -e "${root}/3rd/contrib" ]; then
            printf '3rd/contrib:0: third-contrib: 3rd/contrib stays empty; every 3rd/ entry is a submodule of .gitmodules\n'
        fi
        for entry in "${root}"/3rd/* "${root}"/3rd/.[!.]*; do
            [ -e "$entry" ] || continue
            [ "${entry##*/}" != .forks ] || continue
            entries+="${entry#"${root}/"}"$'\n'
        done
        if [ -f "${root}/.gitmodules" ]; then
            printf '%s' "$entries" >"${work}/layout-entries.list"
            awk -v root="$root" -v input_lists="entries=${work}/layout-entries.list" \
                -f "${work}/layout-submodules.awk" "${root}/.gitmodules"
        fi

        # The repository's version control stays unlocked; the 3rd/
        # repositories under `.git/modules` keep their own.
        if [ -d "${root}/.git" ]; then
            find "${root}/.git" -path "${root}/.git/modules" -prune -o \
                -type f -name '*.lock' \
                -printf '.git/%P:0: git-lock: the repository version control stays unlocked\n'
        fi
    } | layout_scope "$@"
}

###########################################################
#   Repository Tree and Version Control                   #
###########################################################

# Git files read as bytes under the C locale: the index, loose and packed
# objects, refs, the config, ignore patterns and commit signatures.
read -r -d '' awk_git <<'AWK'
# Byte values, the base64 alphabet, and the gzip member header that turns an
# object zlib stream into gzip input.
BEGIN {
    for (k = 0; k < 256; k++) {
        byte[sprintf("%c", k)] = k
        unhexbyte[sprintf("%02x", k)] = sprintf("%c", k)
    }
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    for (k = 1; k <= 64; k++) {
        base64[substr(alphabet, k, 1)] = k - 1
    }
    split("commit tree blob tag", object_names, " ")
    gzip_head = "printf '\\037\\213\\010\\000\\000\\000\\000\\000\\000\\003'"
    NUL = sprintf("%c", 0)
}

# A path as one shell word.
function quote(text) {
    gsub(/'/, "'\\''", text)
    return "'" text "'"
}

function parent_dir(path) {
    if (path !~ /\//) {
        return ""
    }
    sub(/\/[^\/]*$/, "", path)
    return path
}

# Whole contents of a file; FOUND tells whether the file opened.
function slurp(path,    data, rs, status) {
    rs = RS
    RS = "^$"
    data = ""
    status = (getline data < path)
    close(path)
    RS = rs
    FOUND = (status >= 0)
    return FOUND ? data : ""
}

# Whole output of a shell command.
function output(command,    data, rs) {
    rs = RS
    RS = "^$"
    data = ""
    command | getline data
    close(command)
    RS = rs
    return data
}

# `count` bytes of a file from byte offset `offset`.
function bytes_at(path, offset, count) {
    return output("tail -c +" (offset + 1) " " quote(path) " 2>/dev/null | head -c " count)
}

function u16(data, at) {
    return byte[substr(data, at, 1)] * 256 + byte[substr(data, at + 1, 1)]
}

function u32(data, at) {
    return u16(data, at) * 65536 + u16(data, at + 2)
}

function hex(data, at, count,    k, text) {
    text = ""
    for (k = 0; k < count; k++) {
        text = text sprintf("%02x", byte[substr(data, at + k, 1)])
    }
    return text
}

function unhex(text,    k, data) {
    data = ""
    for (k = 1; k < length(text); k += 2) {
        data = data unhexbyte[substr(text, k, 2)]
    }
    return data
}

function unbase64(text,    k, c, bits, count, data) {
    bits = 0
    count = 0
    data = ""
    for (k = 1; k <= length(text); k++) {
        c = substr(text, k, 1)
        if (!(c in base64)) {
            continue
        }
        bits = bits * 64 + base64[c]
        count += 6
        if (count >= 8) {
            count -= 8
            data = data sprintf("%c", int(bits / 2 ^ count))
            bits = bits % 2 ^ count
        }
    }
    return data
}

# The object directory of a work tree: its `.git` directory, or the directory a
# `gitdir:` file names.
function git_dir(tree,    text) {
    text = slurp(tree "/.git")
    if (!FOUND) {
        return tree "/.git"
    }
    sub(/^gitdir:[ \t]*/, "", text)
    sub(/[ \t\r\n]+$/, "", text)
    return text ~ /^\// ? text : tree "/" text
}

# Entries of an index file (DIRC versions 2, 3 and 4), indexed from 1:
# IPATH, IMODE (octal), ISIZE, IMTIME (`seconds.nanoseconds`), IRAW (the
# 20 object id bytes) and ISKIP (assume-unchanged or skip-worktree).
function index_read(path,    data, version, count, at, k, flags, extra, start, size, name, strip, c, prev) {
    delete IPATH
    delete IMODE
    delete ISIZE
    delete IMTIME
    delete IRAW
    delete ISKIP
    data = slurp(path)
    if (substr(data, 1, 4) != "DIRC") {
        return 0
    }
    version = u32(data, 5)
    count = u32(data, 9)
    at = 13
    prev = ""
    for (k = 1; k <= count; k++) {
        start = at
        IMTIME[k] = u32(data, at + 8) "." sprintf("%09d", u32(data, at + 12))
        IMODE[k] = sprintf("%o", u32(data, at + 24))
        ISIZE[k] = u32(data, at + 36)
        IRAW[k] = substr(data, at + 40, 20)
        flags = u16(data, at + 60)
        extra = (version >= 3 && and(flags, 16384)) ? u16(data, at + 62) : 0
        ISKIP[k] = and(flags, 32768) || and(extra, 16384)
        at += (version >= 3 && and(flags, 16384)) ? 64 : 62
        if (version >= 4) {
            c = byte[substr(data, at++, 1)]
            strip = and(c, 127)
            while (and(c, 128)) {
                c = byte[substr(data, at++, 1)]
                strip = (strip + 1) * 128 + and(c, 127)
            }
            size = index(substr(data, at, 4096), NUL) - 1
            name = substr(prev, 1, length(prev) - strip) substr(data, at, size)
            at += size + 1
        } else {
            size = and(flags, 4095)
            if (size == 4095) {
                size = index(substr(data, at), NUL) - 1
            }
            name = substr(data, at, size)
            at = start + int((at - start + size + 8) / 8) * 8
        }
        IPATH[k] = name
        prev = name
    }
    return count
}

# Content of object `oid` (hex) in object directory `dir`, its type in OTYPE
# (empty when the store lacks it): a loose object, or a packed one.
function object(dir, oid,    path, data, line, status) {
    OTYPE = ""
    path = dir "/objects/" substr(oid, 1, 2) "/" substr(oid, 3)
    status = (getline line < path)
    close(path)
    if (status >= 0) {
        data = output("{ " gzip_head "; tail -c +3 " quote(path) "; } | gzip -dc 2>/dev/null")
        OTYPE = substr(data, 1, index(data, " ") - 1)
        return substr(data, index(data, NUL) + 1)
    }
    return pack_object(dir, oid)
}

function pack_object(dir, oid,    list, n, k, idx, offset) {
    if (!(dir in pack_list)) {
        pack_list[dir] = output("ls " quote(dir "/objects/pack") " 2>/dev/null")
    }
    n = split(pack_list[dir], list, "\n")
    for (k = 1; k <= n; k++) {
        if (list[k] !~ /\.idx$/) {
            continue
        }
        idx = dir "/objects/pack/" list[k]
        offset = idx_find(idx, oid)
        if (offset >= 0) {
            sub(/\.idx$/, ".pack", idx)
            return pack_entry(dir, idx, offset)
        }
    }
    OTYPE = ""
    return ""
}

# Offset of `oid` in the pack of the version 2 pack index `idx`, or -1.
function idx_find(idx, oid,    fan, b, lo, hi, total, slice, key, at, pos, offset, large) {
    if (!(idx in fanout)) {
        fanout[idx] = bytes_at(idx, 8, 1024)
    }
    fan = fanout[idx]
    b = strtonum("0x" substr(oid, 1, 2))
    lo = b ? u32(fan, b * 4 - 3) : 0
    hi = u32(fan, b * 4 + 1)
    total = u32(fan, 1021)
    if (hi <= lo) {
        return -1
    }
    slice = bytes_at(idx, 1032 + lo * 20, (hi - lo) * 20)
    key = unhex(oid)
    at = 1
    while (1) {
        pos = index(substr(slice, at), key)
        if (!pos) {
            return -1
        }
        pos += at - 1
        if ((pos - 1) % 20 == 0) {
            break
        }
        at = pos + 1
    }
    pos = lo + (pos - 1) / 20
    offset = u32(bytes_at(idx, 1032 + total * 24 + pos * 4, 4), 1)
    if (offset >= 2147483648) {
        large = bytes_at(idx, 1032 + total * 28 + (offset - 2147483648) * 8, 8)
        offset = u32(large, 1) * 4294967296 + u32(large, 5)
    }
    return offset
}

# The object at `offset` of a pack, deltas applied onto their bases. The
# deflate bound of the object size caps the bytes gzip reads.
function pack_entry(dir, pack, offset,    head, c, type, size, scale, at, rel, base, kind, limit, data) {
    head = bytes_at(pack, offset, 64)
    c = byte[substr(head, 1, 1)]
    type = and(rshift(c, 4), 7)
    size = and(c, 15)
    scale = 16
    at = 2
    while (and(c, 128)) {
        c = byte[substr(head, at++, 1)]
        size += and(c, 127) * scale
        scale *= 128
    }
    base = ""
    if (type == 6) {
        c = byte[substr(head, at++, 1)]
        rel = and(c, 127)
        while (and(c, 128)) {
            c = byte[substr(head, at++, 1)]
            rel = (rel + 1) * 128 + and(c, 127)
        }
        base = pack_entry(dir, pack, offset - rel)
        kind = OTYPE
    } else if (type == 7) {
        base = object(dir, hex(head, at, 20))
        kind = OTYPE
        at += 20
    } else {
        kind = object_names[type]
    }
    limit = size + int(size / 4096) + int(size / 16384) + 64
    data = output("{ " gzip_head "; tail -c +" (offset + at + 2) " " quote(pack) " | head -c " limit "; } | gzip -dc 2>/dev/null")
    OTYPE = kind
    return type >= 6 ? delta(base, data) : data
}

function delta(base, data,    at, n, c, k, offset, size, scale, text) {
    at = 1
    for (n = 0; n < 2; n++) {
        do {
            c = byte[substr(data, at++, 1)]
        } while (and(c, 128))
    }
    text = ""
    while (at <= length(data)) {
        c = byte[substr(data, at++, 1)]
        if (and(c, 128)) {
            offset = 0
            size = 0
            scale = 1
            for (k = 0; k < 4; k++) {
                if (and(c, lshift(1, k))) {
                    offset += byte[substr(data, at++, 1)] * scale
                }
                scale *= 256
            }
            scale = 1
            for (k = 4; k < 7; k++) {
                if (and(c, lshift(1, k))) {
                    size += byte[substr(data, at++, 1)] * scale
                }
                scale *= 256
            }
            text = text substr(base, offset + 1, size ? size : 65536)
        } else if (c) {
            text = text substr(data, at, c)
            at += c
        }
    }
    return text
}

# The object id a ref names: its loose file, its symbolic target, or its
# packed-refs line; empty when absent.
function ref_oid(dir, ref,    text, lines, n, k) {
    text = slurp(dir "/" ref)
    if (FOUND) {
        sub(/[ \t\r\n]+$/, "", text)
        return text ~ /^ref: / ? ref_oid(dir, substr(text, 6)) : text
    }
    if (!(dir in packed_refs)) {
        packed_refs[dir] = slurp(dir "/packed-refs")
    }
    n = split(packed_refs[dir], lines, "\n")
    for (k = 1; k <= n; k++) {
        if (substr(lines[k], 42) == ref && lines[k] ~ /^[0-9a-f]+ /) {
            return substr(lines[k], 1, 40)
        }
    }
    return ""
}

# Remote urls of a repository config into REMOTE_URL, their names in
# REMOTE_LIST.
function remotes_read(dir,    lines, n, k, line, name) {
    delete REMOTE_URL
    delete REMOTE_LIST
    REMOTES = 0
    n = split(slurp(dir "/config"), lines, "\n")
    name = ""
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (line ~ /^[ \t]*\[remote "/) {
            name = line
            sub(/^[ \t]*\[remote "/, "", name)
            sub(/".*/, "", name)
            REMOTE_LIST[++REMOTES] = name
        } else if (line ~ /^[ \t]*\[/) {
            name = ""
        } else if (name != "" && line ~ /^[ \t]*url[ \t]*=/) {
            sub(/^[^=]*=[ \t]*/, "", line)
            sub(/[ \t\r]+$/, "", line)
            REMOTE_URL[name] = line
        }
    }
}

# A commit's header fields and message: CPARENTS with CPARENT[1..],
# CAUTHOR, CCOMMITTER (name and address), CSIG (the armored signature) and
# CMESSAGE.
function commit_read(text,    cut, lines, n, k, line, signature) {
    delete CPARENT
    CPARENTS = 0
    CAUTHOR = ""
    CCOMMITTER = ""
    CSIG = ""
    cut = index(text, "\n\n")
    CMESSAGE = cut ? substr(text, cut + 2) : ""
    n = split(cut ? substr(text, 1, cut - 1) : text, lines, "\n")
    signature = 0
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (signature && substr(line, 1, 1) == " ") {
            CSIG = CSIG "\n" substr(line, 2)
            continue
        }
        signature = 0
        if (line ~ /^parent /) {
            CPARENT[++CPARENTS] = substr(line, 8)
        } else if (line ~ /^author /) {
            CAUTHOR = identity(substr(line, 8))
        } else if (line ~ /^committer /) {
            CCOMMITTER = identity(substr(line, 11))
        } else if (line ~ /^gpgsig /) {
            CSIG = substr(line, 8)
            signature = 1
        }
    }
}

function identity(text) {
    sub(/ [0-9]+ [-+][0-9]+$/, "", text)
    return text
}

# The issuer fingerprint subpacket (type 33) of an armored OpenPGP
# signature, in upper-case hex.
function issuer(armor,    lines, n, k, line, body, headers, data, c, at, size, version, area, stop, count, type) {
    n = split(armor, lines, "\n")
    body = ""
    headers = 0
    for (k = 1; k <= n; k++) {
        line = lines[k]
        sub(/\r$/, "", line)
        if (line ~ /^-----BEGIN /) {
            headers = 1
        } else if (line ~ /^-----END /) {
            break
        } else if (headers) {
            headers = (line != "")
        } else if (line !~ /^=/) {
            body = body line
        }
    }
    data = unbase64(body)
    c = byte[substr(data, 1, 1)]
    if (and(c, 64)) {
        size = byte[substr(data, 2, 1)]
        at = size < 192 ? 3 : size < 224 ? 4 : 7
    } else {
        at = 2 + (and(c, 3) == 0 ? 1 : and(c, 3) == 1 ? 2 : 4)
    }
    version = byte[substr(data, at, 1)]
    at += 4
    for (area = 0; area < 2; area++) {
        count = version >= 5 ? u32(data, at) : u16(data, at)
        at += version >= 5 ? 4 : 2
        stop = at + count
        while (at < stop) {
            c = byte[substr(data, at, 1)]
            if (c < 192) {
                size = c
                at += 1
            } else if (c < 255) {
                size = (c - 192) * 256 + byte[substr(data, at + 1, 1)] + 192
                at += 2
            } else {
                size = u32(data, at + 1)
                at += 5
            }
            type = and(byte[substr(data, at, 1)], 127)
            if (type == 33) {
                return toupper(hex(data, at + 2, size - 2))
            }
            at += size
        }
    }
    return ""
}

# A gitignore glob as an extended regular expression over a relative path.
function ignore_regex(glob,    text, k, c, close_at) {
    text = ""
    k = 1
    while (k <= length(glob)) {
        c = substr(glob, k, 1)
        if (substr(glob, k, 3) == "**/" && (k == 1 || substr(glob, k - 1, 1) == "/")) {
            text = text "(.*/)?"
            k += 3
        } else if (substr(glob, k, 2) == "**" && k + 1 == length(glob) && k > 1 && substr(glob, k - 1, 1) == "/") {
            text = text ".*"
            k += 2
        } else if (c == "*") {
            text = text "[^/]*"
            k += substr(glob, k, 2) == "**" ? 2 : 1
        } else if (c == "?") {
            text = text "[^/]"
            k++
        } else if (c == "[" && (close_at = index(substr(glob, k + 2), "]"))) {
            c = substr(glob, k + 1, close_at)
            sub(/^!/, "^", c)
            gsub(/\\/, "\\\\", c)
            text = text "[" c "]"
            k += close_at + 2
        } else if (c == "\\" && k < length(glob)) {
            c = substr(glob, k + 1, 1)
            text = text (index("][.+^$(){}|*?\\", c) ? "\\" c : c)
            k += 2
        } else {
            text = text (c ~ /[.+^$(){}|\\]/ ? "\\" c : c)
            k++
        }
    }
    return text
}

# Patterns of an ignore file whose directory is `base` (relative to the
# work tree, "" at its root) into IGNORE_* under key `key`.
function ignore_load(key, base, text,    lines, n, k, line, negate, directory, anchored, m) {
    n = split(text, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        sub(/\r$/, "", line)
        if (line == "" || line ~ /^#/) {
            continue
        }
        line = gensub(/([^\\])[ \t]+$/, "\\1", 1, line)
        negate = (substr(line, 1, 1) == "!")
        if (negate) {
            line = substr(line, 2)
        } else if (line ~ /^\\[#!]/) {
            line = substr(line, 2)
        }
        directory = (line ~ /\/$/)
        sub(/\/+$/, "", line)
        if (line == "") {
            continue
        }
        anchored = (index(line, "/") > 0)
        sub(/^\//, "", line)
        m = ++IGNORE_COUNT[key]
        IGNORE_RE[key, m] = (anchored ? "^" : "(^|/)") ignore_regex(line) "$"
        IGNORE_NEGATE[key, m] = negate
        IGNORE_DIRECTORY[key, m] = directory
    }
    IGNORE_BASE[key] = base
}

# Whether the ignore patterns of work tree `tree` exclude `path` (a
# directory when `directory` is set): an excluded parent directory
# excludes everything below it; else the nearest `.gitignore` with a
# matching pattern decides, its last match first, then `info/exclude`.
function ignored(tree, gitdir, path, directory,    at) {
    at = parent_dir(path)
    if (at != "") {
        if (!((tree, at) in IGNORED_DIRECTORY)) {
            IGNORED_DIRECTORY[tree, at] = ignored(tree, gitdir, at, 1)
        }
        if (IGNORED_DIRECTORY[tree, at]) {
            return 1
        }
    }
    return ignore_match(tree, gitdir, path, directory)
}

function ignore_match(tree, gitdir, path, directory,    at, key, rel, m) {
    at = parent_dir(path)
    while (1) {
        key = tree SUBSEP at
        if (!(key in IGNORE_BASE)) {
            ignore_load(key, at, slurp(tree "/" (at == "" ? "" : at "/") ".gitignore"))
        }
        rel = at == "" ? path : substr(path, length(at) + 2)
        for (m = IGNORE_COUNT[key]; m >= 1; m--) {
            if ((directory || !IGNORE_DIRECTORY[key, m]) && rel ~ IGNORE_RE[key, m]) {
                return !IGNORE_NEGATE[key, m]
            }
        }
        if (at == "") {
            break
        }
        at = parent_dir(at)
    }
    key = tree SUBSEP "\001exclude"
    if (!(key in IGNORE_BASE)) {
        ignore_load(key, "", slurp(gitdir "/info/exclude"))
    }
    for (m = IGNORE_COUNT[key]; m >= 1; m--) {
        if ((directory || !IGNORE_DIRECTORY[key, m]) && path ~ IGNORE_RE[key, m]) {
            return !IGNORE_NEGATE[key, m]
        }
    }
    return 0
}

# How a work tree file departs from index entry `k` of object directory
# `gitdir`: "" when it matches, else a word. Size first, the executable bit,
# then the bytes against the blob when the modification time differs; a
# zero size marks a smudged entry, which the bytes decide.
function entry_state(gitdir, file, k, type, size, mtime, mode, link,    blob) {
    if (IMODE[k] == "120000") {
        if (type != "l") {
            return "type"
        }
    } else if (type != "f") {
        return "type"
    } else if ((IMODE[k] == "100755") != (and(strtonum("0" mode), 64) > 0)) {
        return "mode"
    }
    if (size == ISIZE[k] && substr(mtime, 1, index(mtime, ".") + 9) == IMTIME[k]) {
        return ""
    }
    if (size != ISIZE[k] && ISIZE[k] != 0) {
        return "content"
    }
    blob = object(gitdir, hex(IRAW[k], 1, 20))
    return blob == (IMODE[k] == "120000" ? link : slurp(file)) ? "" : "content"
}
AWK

# Root index kinds: submodule gitlinks, removed and new files, the sanctuary
# blobs and the root manifest against its indexed blob. `listing` names the
# file of `<type> <size> <mtime> <mode> <path>` and link target records of
# the tree outside `3rd/` and `.git/`, `entries` the `3rd/` entries.
read -r -d '' awk_index <<'AWK'
# `[workspace]` members and exclude entries and in-tree
# `[workspace.dependencies]` paths of a root manifest text, keyed by
# `<prefix><kind> <value>` with their lines.
function root_entries(text, prefix, store,    lines, n, k, line, table, key, array, value, path) {
    n = split(text, lines, "\n")
    table = ""
    array = ""
    for (k = 1; k <= n; k++) {
        line = lines[k]
        sub(/(^|[ \t])#.*$/, "", line)
        if (array == "" && line ~ /^[ \t]*\[/) {
            table = line
            gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", table)
            continue
        }
        if (array == "" && table == "workspace" && match(line, /^[ \t]*(members|exclude)[ \t]*=/)) {
            array = line
            sub(/^[ \t]*/, "", array)
            sub(/[ \t]*=.*/, "", array)
            store[prefix "@" array] = k
            line = substr(line, RSTART + RLENGTH)
        }
        if (array != "") {
            while (match(line, /"[^"]*"/)) {
                value = substr(line, RSTART + 1, RLENGTH - 2)
                store[prefix array " " value] = k
                line = substr(line, RSTART + RLENGTH)
            }
            if (line ~ /\]/) {
                array = ""
            }
            continue
        }
        if (table == "workspace.dependencies" && match(line, /^[ \t]*[A-Za-z0-9_-]+[ \t]*=.*[{,][ \t]*path[ \t]*=[ \t]*"[^"]*"/)) {
            key = line
            sub(/^[ \t]*/, "", key)
            sub(/[ \t]*=.*/, "", key)
            path = line
            sub(/.*[{,][ \t]*path[ \t]*=[ \t]*"/, "", path)
            sub(/".*/, "", path)
            sub(/^\.\//, "", path)
            if (path !~ /^(\.\.\/|3rd\/)/) {
                store[prefix "path " key " " path] = k
            }
        }
    }
}

# Whether the index holds a manifest for a member or exclude glob.
function glob_tracked(glob,    pattern, path) {
    pattern = "^" ignore_regex(glob) "/"
    for (path in tracked) {
        if (path ~ pattern) {
            return 1
        }
    }
    return 0
}

BEGIN {
    count = index_read(root "/.git/index")
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        tracked[path] = k
        if (IMODE[k] == "160000") {
            gitlink[path] = k
        }
        for (up = parent_dir(path); up != "" && !(up in tracked_dir); up = parent_dir(up)) {
            tracked_dir[up] = 1
        }
    }

    # The tree: type, size, modification time, mode and link target.
    rs = RS
    RS = "\0"
    while ((getline record < listing) > 0) {
        getline target < listing
        if (!match(record, /^([a-z]) ([0-9]+) ([0-9.]+) ([0-7]+) /, field)) {
            continue
        }
        path = substr(record, RLENGTH + 1)
        etype[path] = field[1]
        esize[path] = field[2]
        emtime[path] = field[3]
        emode[path] = field[4]
        elink[path] = target
        order[++en] = path
        if (path ~ /(^|\/)CACHEDIR\.TAG$/) {
            build_tree[parent_dir(path)] = 1
        }
    }
    close(listing)
    RS = rs
    sanctuary = "^crates/wasm-direct-(core|http|bindgen|http-bindgen|kernel|utils)/"
    math = "^crates/wasm-direct-core/src/math(/|$)"
    n = split(slurp(root "/.claude/sanctuary-open.txt"), lines, "\n")
    for (k = 1; k <= n; k++) {
        if (lines[k] != "") {
            open_file[lines[k]] = 1
        }
    }

    # Gitlinks for every submodule, under 3rd/ alone.
    rel = ".gitmodules"
    n = split(slurp(root "/.gitmodules"), lines, "\n")
    for (k = 1; k <= n; k++) {
        if (lines[k] ~ /^[ \t]*path[ \t]*=/) {
            path = lines[k]
            sub(/^[^=]*=[ \t]*/, "", path)
            sub(/[ \t]+$/, "", path)
            section[path] = k
            if (!(path in gitlink)) {
                report(k, "submodule-index", sprintf("the root index holds the gitlink of %s (mode 160000)", path))
            }
        }
    }
    n = split(entries, list, "\n")
    for (k = 1; k <= n; k++) {
        rel = list[k]
        if (rel != "" && !(rel in gitlink) && !(rel in section)) {
            report(0, "submodule-index", "every 3rd/ repository enters the root index as one gitlink of a .gitmodules section")
        }
    }
    for (path in gitlink) {
        rel = path
        if (path !~ /^3rd\/[^\/]+$/) {
            report(0, "submodule-index", "gitlinks live at 3rd/<name> alone")
        } else if (!(path in section)) {
            report(0, "submodule-index", "a gitlink holds its .gitmodules section")
        }
    }
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        if (path ~ /^3rd\// && !(path in gitlink)) {
            match(path, /^3rd\/[^\/]+/)
            third_regular[substr(path, 1, RLENGTH)]++
        }
    }
    for (rel in third_regular) {
        report(0, "submodule-index", sprintf("the root index holds %d regular entries here; a 3rd/ repository enters as one gitlink", third_regular[rel]))
    }

    # Index entries the tree lost, collapsed to the highest lost directory.
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        if ((path in gitlink) || ISKIP[k] || path ~ /^3rd\// || (path in etype)) {
            continue
        }
        if (path ~ /(^|\/)(polytime-llvm-aot|polytime-pe-emulate|poolmap|t[e]sts|benches|__pycache__|node_modules)(\/|$)/ || path ~ /\.(pyc|orig|rej|bak|tmp)$/) {
            continue
        }
        rel = path
        while (parent_dir(rel) != "" && !(parent_dir(rel) in etype)) {
            rel = parent_dir(rel)
        }
        if (!(rel in lost)) {
            lost[rel] = 1
            report(0, "tree-removal", sprintf("the tree keeps %s the root index holds; the user names every removal", rel == path ? "this file" : "this directory"))
        }
    }

    # The files the user restored keep their place and kind.
    named["^crates/dynstat/src/main\\.rs$"] = "f"
    named["^ebpf/wasm-direct-ebpf-reuseport/src/main\\.rs$"] = "f"
    named["^models/s3/src/api/get_bucket_v[e]rsioning\\.rs$"] = "f"
    named["^services/s3/bucket-get/src/get_bucket_v[e]rsioning\\.rs$"] = "f"
    named["^crates/wasm-direct-kernel/src/bootloader/uefi2$"] = "d"
    for (pattern in named) {
        found = 0
        for (k = 1; k <= en; k++) {
            if (order[k] ~ pattern && etype[order[k]] == named[pattern]) {
                found = 1
                break
            }
        }
        rel = pattern
        gsub(/^\^|\$$|\\|\[|\]/, "", rel)
        for (up = rel; up != "" && !(up in lost); up = parent_dir(up)) {
        }
        if (!found && up == "") {
            report(0, "tree-removal", sprintf("the user restored this %s; it stays in place", named[pattern] == "d" ? "directory" : "file"))
        }
    }
    rel = "ebpf/wasm-direct-ebpf-reuseport/Cargo.toml"
    if (slurp(root "/" rel) !~ /(^|\n)[ \t]*\[\[bin\]\]/) {
        report(0, "tree-removal", "the reuseport program keeps its [[bin]] target")
    }

    # New package manifests and bin sources, for the main session to sort.
    for (k = 1; k <= en; k++) {
        path = order[k]
        if (etype[path] != "f" || path ~ /^benchmarks\// || (path in tracked)) {
            continue
        }
        for (up = parent_dir(path); up != "" && !(up in build_tree); up = parent_dir(up)) {
        }
        if (up != "") {
            continue
        }
        rel = path
        if (path ~ /(^|\/)Cargo\.toml$/) {
            if (slurp(root "/" path) ~ /(^|\n)[ \t]*\[package\]/) {
                report(0, "new-crate", "a package outside the root index; the main session sorts the user's additions from agent additions")
            }
        } else if (path ~ /(^|\/)src\/(main\.rs|bin\/[^\/]+\.rs)$/) {
            up = path
            sub(/\/src\/.*$/, "", up)
            if ((up "/Cargo.toml") in tracked) {
                report(0, "new-crate", "a bin source outside the root index; the main session sorts the user's additions from agent additions")
            }
        }
    }

    # The sanctuary equals the blobs of the root index.
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        if (path !~ sanctuary || path ~ math || (path in open_file) || !(path in etype)) {
            continue
        }
        state = entry_state(root "/.git", root "/" path, k, etype[path], esize[path], emtime[path], emode[path], elink[path])
        if (state != "") {
            rel = path
            report(0, "sanctuary-edit", sprintf("the %s differs from the blob of the root index; the sanctuary changes under the permanent self-fix rule alone", state == "content" ? "content" : state == "mode" ? "executable bit" : "file type"))
        }
    }
    for (k = 1; k <= en; k++) {
        path = order[k]
        if (path !~ sanctuary || path ~ math || (path in open_file) || (path in tracked) || etype[path] == "d") {
            continue
        }
        if (!ignored(root, root "/.git", path, 0)) {
            rel = path
            report(0, "sanctuary-edit", "every sanctuary file holds an entry of the root index; the sanctuary changes under the permanent self-fix rule alone")
        }
    }

    # The root manifest against the blob the root index names for it.
    if ("Cargo.toml" in tracked) {
        k = tracked["Cargo.toml"]
        root_entries(object(root "/.git", hex(IRAW[k], 1, 20)), "", blob_entry)
        root_entries(slurp(root "/Cargo.toml"), "", work_entry)
        rel = "Cargo.toml"
        for (key in work_entry) {
            if (key ~ /^@/ || (key in blob_entry)) {
                continue
            }
            split(key, part, " ")
            if (part[1] == "path") {
                if ((part[3] "/Cargo.toml") in tracked) {
                    report(work_entry[key], "root-manifest", sprintf("\"%s\" names the existing crate %s; [workspace.dependencies] grows for a brand-new crate or dependency alone", part[2], part[3]))
                }
            } else if (glob_tracked(part[2])) {
                report(work_entry[key], "root-manifest", sprintf("the %s entry \"%s\" names existing crates; the user keeps [workspace] %s", part[1], part[2], part[1]))
            }
        }
        for (key in blob_entry) {
            split(key, part, " ")
            if (key ~ /^@/ || part[1] == "path" || (key in work_entry)) {
                continue
            }
            report(("@" part[1]) in work_entry ? work_entry["@" part[1]] : 0, "root-manifest", sprintf("the indexed manifest holds the %s entry \"%s\"; the user keeps [workspace] %s", part[1], part[2], part[1]))
        }
    }
    exit
}
AWK

# 3rd/ repository kinds: the single signed polyasm commit, the clean work
# tree, and the patches the build reads. `entries` lists the `3rd/` entries
# and `manifests` the manifests outside `3rd/`.
read -r -d '' awk_third <<'AWK'
function third_report(name, line, kind, message) {
    rel = "3rd/" name
    report(line, kind, message)
}

# The upstream remote of a 3rd/ repository in UPSTREAM: the remote named
# `upstream`, else the first remote off github.com/ulagbulag.
function third_remotes(name, gitdir,    k, url) {
    remotes_read(gitdir)
    UPSTREAM = ("upstream" in REMOTE_URL) ? "upstream" : ""
    for (k = 1; k <= REMOTES && UPSTREAM == ""; k++) {
        url = REMOTE_URL[REMOTE_LIST[k]]
        if (url !~ /github\.com[:\/]ulagbulag\//) {
            UPSTREAM = REMOTE_LIST[k]
        }
    }
}

# The single signed polyasm commit of a `feat/polyasm` submodule, and the
# upstream commit of a submodule on an upstream url.
function third_commit(name, gitdir,    head, oid, text, base) {
    head = slurp(gitdir "/HEAD")
    sub(/[ \t\r\n]+$/, "", head)
    oid = head ~ /^ref: / ? ref_oid(gitdir, substr(head, 6)) : head
    text = object(gitdir, oid)
    if (OTYPE != "commit") {
        third_report(name, 0, "third-commit", "HEAD names a commit of the repository's object store")
        return
    }
    commit_read(text)
    HEAD_SUBJECT[name] = substr(CMESSAGE, 1, index(CMESSAGE "\n", "\n") - 1)
    third_remotes(name, gitdir)
    if (sub_branch[name] != "feat/polyasm") {
        if (HEAD_SUBJECT[name] == subject) {
            third_report(name, 0, "third-commit", "a submodule on an upstream url sits on the upstream commit; the polyasm commit lives on its ulagbulag fork")
        }
        return
    }
    if (head != "ref: refs/heads/feat/polyasm") {
        third_report(name, 0, "third-commit", "HEAD reads ref: refs/heads/feat/polyasm")
    }
    if (CPARENTS != 1) {
        third_report(name, 0, "third-commit", sprintf("the polyasm commit holds one parent, the upstream base (%d parents)", CPARENTS))
    }
    if (CAUTHOR != user || CCOMMITTER != user) {
        third_report(name, 0, "third-commit", sprintf("author and committer read %s", user))
    }
    if (issuer(CSIG) != signer) {
        third_report(name, 0, "third-commit", sprintf("the commit carries the signature of key %s", signer))
    }
    if (CMESSAGE != message) {
        third_report(name, 0, "third-commit", "the message reads \"feat: add support for polyasm\" and the user's Signed-off-by alone")
    }
    if (CPARENTS >= 1) {
        commit_read(object(gitdir, CPARENT[1]))
        if (substr(CMESSAGE, 1, index(CMESSAGE "\n", "\n") - 1) == subject) {
            third_report(name, 0, "third-commit", "one polyasm commit sits over the upstream base; the polyasm changes squash into it")
        }
    }

    # The directory carries the original name of its upstream repository.
    if (UPSTREAM != "") {
        base = REMOTE_URL[UPSTREAM]
        sub(/\/+$/, "", base)
        sub(/\.git$/, "", base)
        sub(/.*[\/:]/, "", base)
        if (base != name) {
            third_report(name, 0, "third-commit", sprintf("the directory carries the original name \"%s\" of its upstream remote", base))
        }
    }
}

# The work tree against the repository's own index and ignore patterns.
function third_clean(name, gitdir,    tree, count, k, path, up, prune, command, rs, record, target, field, type, skip, open_dir, state) {
    tree = root "/3rd/" name
    count = index_read(gitdir "/index")
    delete tracked
    delete tracked_dir
    delete seen
    prune = ""
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        tracked[path] = k
        if (IMODE[k] == "160000") {
            prune = prune " -path " quote(tree "/" path) " -prune -o"
        }
        for (up = parent_dir(path); up != "" && !(up in tracked_dir); up = parent_dir(up)) {
            tracked_dir[up] = 1
        }
    }
    command = "find " quote(tree) " -mindepth 1" prune " -name .git -prune -o -printf '%y %s %T@ %m %P\\0%l\\0' 2>/dev/null"
    rs = RS
    RS = "\0"
    skip = ""
    open_dir = ""
    while ((command | getline record) > 0) {
        command | getline target
        if (!match(record, /^([a-z]) ([0-9]+) ([0-9.]+) ([0-7]+) /, field)) {
            continue
        }
        path = substr(record, RLENGTH + 1)
        type = field[1]
        if (skip != "" && index(path, skip "/") == 1) {
            continue
        }
        skip = ""
        if (open_dir != "" && index(path, open_dir "/") != 1) {
            open_dir = ""
        }
        # The build-disk links of the build directories stand outside the
        # repository's own files.
        if (type == "l" && target ~ /^\/mnt\/build\//) {
            continue
        }
        if (path in tracked) {
            k = tracked[path]
            seen[path] = 1
            if (IMODE[k] == "160000" || ISKIP[k]) {
                continue
            }
            state = entry_state(gitdir, tree "/" path, k, type, field[2], field[3], field[4], target)
            if (state != "") {
                third_report(name "/" path, 0, "third-clean", sprintf("the %s differs from the index of 3rd/%s; the polyasm commit holds every change", state == "content" ? "content" : state == "mode" ? "executable bit" : "file type", name))
            }
            continue
        }
        if (type == "d") {
            if (path in tracked_dir) {
                continue
            }
            if (ignored(tree, gitdir, path, 1)) {
                skip = path
            } else if (open_dir == "") {
                open_dir = path
            }
            continue
        }
        if (ignored(tree, gitdir, path, 0)) {
            continue
        }
        third_report(name "/" (open_dir != "" ? open_dir : path), 0, "third-clean", sprintf("the index of 3rd/%s holds every file outside its ignore patterns; the polyasm commit holds every change", name))
        if (open_dir != "") {
            skip = open_dir
            open_dir = ""
        }
    }
    close(command)
    RS = rs
    for (k = 1; k <= count; k++) {
        path = IPATH[k]
        if (!(path in seen) && IMODE[k] != "160000" && !ISKIP[k]) {
            third_report(name "/" path, 0, "third-clean", sprintf("the work tree of 3rd/%s keeps every file of its index", name))
        }
    }
}

BEGIN {
    subject = "feat: add support for polyasm"
    user = "Ho Kim <ho.kim@ulagbulag.io>"
    message = subject "\n\nSigned-off-by: " user "\n"
    signer = "C1BAF628A05ADA10023CDC7492D99E8FE190A578"

    n = split(slurp(root "/.gitmodules"), lines, "\n")
    for (k = 1; k <= n; k++) {
        if (lines[k] ~ /^[ \t]*\[submodule /) {
            name = ""
        } else if (lines[k] ~ /^[ \t]*path[ \t]*=[ \t]*3rd\//) {
            name = lines[k]
            sub(/^[^=]*=[ \t]*3rd\//, "", name)
            sub(/[ \t]+$/, "", name)
            sub_line[name] = k
            if (branch != "") {
                sub_branch[name] = branch
            }
        } else if (lines[k] ~ /^[ \t]*branch[ \t]*=/) {
            branch = lines[k]
            sub(/^[^=]*=[ \t]*/, "", branch)
            sub(/[ \t]+$/, "", branch)
            if (name != "") {
                sub_branch[name] = branch
            }
        }
        if (lines[k] ~ /^[ \t]*\[submodule /) {
            branch = ""
        }
    }

    # A run with `clean` set walks that one work tree, each in a process
    # of its own; the run without it reads every commit and [patch] entry.
    if (clean != "") {
        third_clean(clean, git_dir(root "/3rd/" clean))
        exit
    }
    n = split(entries, list, "\n")
    for (k = 1; k <= n; k++) {
        name = list[k]
        sub(/^3rd\//, "", name)
        if (name == "") {
            continue
        }
        gitdir = git_dir(root "/3rd/" name)
        HEAD_SUBJECT[name] = ""
        if (name in sub_line) {
            third_commit(name, gitdir)
        }
    }

    # [patch] entries reach repositories that carry the polyasm commit.
    n = split(manifests, list, "\n")
    for (k = 1; k <= n; k++) {
        rel = list[k]
        if (rel == "") {
            continue
        }
        m = split(slurp(root "/" rel), text, "\n")
        table = ""
        for (j = 1; j <= m; j++) {
            if (text[j] ~ /^[ \t]*\[/) {
                table = text[j]
                continue
            }
            if (table ~ /^[ \t]*\[patch\./ && match(text[j], /path[ \t]*=[ \t]*"[^"]*3rd\/[^\/"]+/)) {
                name = substr(text[j], RSTART, RLENGTH)
                sub(/.*3rd\//, "", name)
                if ((name in HEAD_SUBJECT) && HEAD_SUBJECT[name] != subject) {
                    report(j, "third-serve", sprintf("3rd/%s carries zero polyasm commits; an unmodified crate comes from the registry", name))
                }
            }
        }
    }
    exit
}
AWK

# Manifest kinds over the parse of `awk_layout_manifest`, which runs first
# in the same program: workspace membership and use, tracing features, the
# polytime redistribution, Runtime bypasses, model code and vendored copies.
read -r -d '' awk_workspace <<'AWK'
FNR == 1 {
    wsp_table = ""
    wsp_stmt = ""
    wsp_blank = ""
    wsp_depth = 0
}

{
    toml_code($0)
    if (wsp_stmt == "") {
        if (BLANK ~ /^[ \t]*$/) {
            next
        }
        wsp_line = FNR
    }
    wsp_stmt = wsp_stmt " " CODE
    wsp_blank = wsp_blank " " BLANK
    wsp_depth += depth_of(BLANK)
    if (wsp_depth <= 0) {
        wsp_statement(wsp_stmt, wsp_blank, wsp_line)
        wsp_stmt = ""
        wsp_blank = ""
        wsp_depth = 0
    }
}

function wsp_statement(code, blank, line,    eq, key, value, vblank, n, j, path) {
    if (blank ~ /^[ \t]*\[/) {
        wsp_table = blank
        gsub(/^[ \t]*\[+[ \t]*|[ \t]*\]+[ \t]*$/, "", wsp_table)
        table_line[rel, wsp_table] = line
        return
    }
    eq = index(blank, "=")
    if (!eq) {
        return
    }
    key = unquote(substr(code, 1, eq - 1))
    value = trim(substr(code, eq + 1))
    vblank = trim(substr(blank, eq + 1))
    if (wsp_table == "workspace" && key == "members") {
        while (match(value, /"[^"]*"/)) {
            ws_member[dir, ++ws_members[dir]] = substr(value, RSTART + 1, RLENGTH - 2)
            value = substr(value, RSTART + RLENGTH)
        }
    } else if (wsp_table == "features") {
        feature_at[rel, key] = line
        feature_value[rel, key] = value
        feature_list[rel] = feature_list[rel] SUBSEP key
    } else if (wsp_table == "lib" && key == "crate-type") {
        lib_type[rel] = value
    } else if (wsp_table ~ /^patch\./ && vblank ~ /^\{/) {
        n = inline_items(value, vblank)
        for (j = 1; j <= n; j++) {
            if (ITEM_KEY[j] == "path") {
                patches++
                patch_file[patches] = rel
                patch_line[patches] = line
                patch_path[patches] = wsp_join(dir, unstring(ITEM_VALUE[j]))
            }
        }
    }
}

# A path below `base` with `.` and `..` segments resolved.
function wsp_join(base, path,    parts, n, k, stack, depth, joined) {
    if (base != "") {
        path = base "/" path
    }
    n = split(path, parts, "/")
    depth = 0
    for (k = 1; k <= n; k++) {
        if (parts[k] == "" || parts[k] == ".") {
            continue
        }
        if (parts[k] == "..") {
            depth -= depth > 0
            continue
        }
        stack[++depth] = parts[k]
    }
    joined = ""
    for (k = 1; k <= depth; k++) {
        joined = joined (k > 1 ? "/" : "") stack[k]
    }
    return joined
}

# The workspace a package directory belongs to: the nearest workspace root
# whose exclude list leaves it in, or `-`.
function wsp_root(path,    at, below, k, excluded) {
    at = path
    while (1) {
        if (at in isws) {
            below = at == "" ? path : substr(path, length(at) + 2)
            excluded = 0
            for (k = 1; at != path && k <= excl_n[at]; k++) {
                if (below == excl[at, k] || index(below, excl[at, k] "/") == 1) {
                    excluded = 1
                }
            }
            if (!excluded) {
                return at
            }
        }
        if (at == "") {
            return "-"
        }
        at = dirname(at)
    }
}

function wsp_glob(glob) {
    gsub(/\./, "\\.", glob)
    gsub(/\*/, "[^/]*", glob)
    gsub(/\?/, "[^/]", glob)
    return "^" glob "$"
}

# Every line of a file, into WSP_LINE[1..]; returns the count.
function wsp_lines(path,    n, line) {
    delete WSP_LINE
    n = 0
    while ((getline line < path) > 0) {
        WSP_LINE[++n] = line
    }
    close(path)
    return n
}

# A use tree flattened into its paths, appended to WSP_USE[1..WSP_USES].
function wsp_flatten(prefix, tree,    k, c, level, part, inner) {
    gsub(/[ \t]/, "", tree)
    if (!match(tree, /\{.*\}$/)) {
        WSP_USE[++WSP_USES] = prefix tree
        return
    }
    inner = substr(tree, RSTART + 1, RLENGTH - 2)
    prefix = prefix substr(tree, 1, RSTART - 1)
    level = 0
    part = ""
    for (k = 1; k <= length(inner) + 1; k++) {
        c = substr(inner, k, 1)
        if ((c == "," && level == 0) || k > length(inner)) {
            if (part != "") {
                wsp_flatten(prefix, part)
            }
            part = ""
            continue
        }
        level += (c == "{") - (c == "}")
        part = part c
    }
}

END {
    # Package directories, their workspace and membership.
    for (k = 1; k <= fn; k++) {
        rel = files[k]
        if (!haspkg[rel]) {
            continue
        }
        path = dirname(rel)
        pkg_file[path] = rel
        pkg_ws[path] = wsp_root(path)
    }
    for (k = 1; k <= wn; k++) {
        ws_path[wroot[k], wname[k]] = wpath[k]
    }
    for (path in pkg_ws) {
        w = pkg_ws[path]
        below = w == "" ? path : substr(path, length(w) + 2)
        for (k = 1; k <= ws_members[w]; k++) {
            if (below ~ wsp_glob(ws_member[w, k])) {
                member[path] = 1
            }
        }
    }
    do {
        grew = 0
        for (k = 1; k <= dn; k++) {
            path = dirname(dfile[k])
            w = pkg_ws[path]
            if (!member[path] || !dws[k] || ws_path[w, dname[k]] == "") {
                continue
            }
            target = wsp_join(w, ws_path[w, dname[k]])
            if ((target in pkg_ws) && pkg_ws[target] == w && !member[target]) {
                member[target] = 1
                grew = 1
            }
        }
    } while (grew)

    # Every package directory under the crate trees is a root member.
    for (path in pkg_ws) {
        if (path ~ /^(contrib|crates|examples|models|scenarios|services)\// && pkg_ws[path] == "" && !member[path]) {
            rel = pkg_file[path]
            report(pkgline[rel], "workspace-member", "the root [workspace] members holds this package, by a glob or a path dependency of a member")
        }
    }

    # The restored crates stay members.
    split("contrib/polytime-frontend-cranelift contrib/polytime-frontend-c contrib/polytime-frontend-polyasm contrib/polytime-plugin-cost contrib/polytime-backend-pulley contrib/wasm-direct-store contrib/wasm-direct-tls crates/wasm-direct-utils crates/dynstat", restored, " ")
    for (k in restored) {
        path = restored[k]
        if ((path in pkg_ws) && (pkg_ws[path] != "" || !member[path])) {
            rel = pkg_file[path]
            report(pkgline[rel], "tree-removal", "the user restored this crate as a root member; it stays one")
        }
    }
    path = "ebpf/wasm-direct-ebpf-reuseport"
    if ((path in pkg_ws) && (pkg_ws[path] != "ebpf" || !member[path])) {
        rel = pkg_file[path]
        report(pkgline[rel], "tree-removal", "the reuseport program stays a member of the ebpf workspace")
    }

    # Names each workspace's members spell, and every manifest's names.
    for (k = 1; k <= dn; k++) {
        path = dirname(dfile[k])
        w = pkg_ws[path]
        if (haspkg[dfile[k]] && w != "-") {
            ws_used[w, dname[k]] = 1
            if (dpkg[k] != "") {
                ws_used[w, dpkg[k]] = 1
            }
        }
        spelled_any[dname[k]] = 1
        spelled_any[dpkg[k]] = 1
    }
    for (k = 1; k <= wn; k++) {
        spelled_any[wname[k]] = 1
        spelled_any[wspkg[wroot[k], wname[k]]] = 1
    }
    for (rel in pn) {
        for (k = 1; k <= pn[rel]; k++) {
            spelled_any[pname[rel, k]] = 1
        }
    }

    # External workspace entries serve a member.
    for (k = 1; k <= wn; k++) {
        if (wpath[k] != "") {
            continue
        }
        w = wroot[k]
        alias = wspkg[w, wname[k]]
        if (!((w, wname[k]) in ws_used) && !(alias != "" && (w, alias) in ws_used)) {
            rel = wfile[k]
            report(wline[k], "unused-dependency", sprintf("a member of this workspace depends on \"%s\"; an unused entry signals a duplicate implementation", wname[k]))
        }
    }

    # Sources: every Rust and Python file below the crate trees.
    command = "cd " quote(root) " && find contrib crates ebpf examples models scenarios services -type f \\( -name '*.rs' -o -name '*.py' \\) -print 2>/dev/null"
    while ((command | getline path) > 0) {
        source[path] = 1
    }
    close(command)

    # Library members serve a manifest, a loaded target or a toolchain script.
    toolchain = output("cat " quote(root) "/hack/polytime/*.sh 2>/dev/null")
    for (path in pkg_ws) {
        rel = pkg_file[path]
        name = pkgname[rel]
        if (pkg_ws[path] != "" || !member[path] || !((path "/src/lib.rs") in source) || path ~ /^(examples|scenarios|services)\// || path ~ /(^|\/)(runner|guest)(\/|$)/) {
            continue
        }
        if (name ~ /^(polytime-backend-pulley|wasm-direct-store|wasm-direct-utils)$/ || lib_type[rel] ~ /cdylib|staticlib/ || (name in spelled_any) || index(toolchain, name)) {
            continue
        }
        command = "find " quote(root "/3rd/rust/compiler") " " quote(root "/3rd/rust/library") " " quote(root "/3rd/rust/src/tools") " -name Cargo.toml -print0 2>/dev/null | xargs -0 -r grep -l -F -w -e " quote(name) " -- 2>/dev/null"
        if (output(command) != "") {
            continue
        }
        report(pkgline[rel], "unused-member", "a manifest, a cdylib or staticlib load or a toolchain script names this crate; an unused crate signals a duplicate implementation")
    }

    # Sources that gate on tracing, import component traits or compose
    # polytime::Runtime.
    command = "cd " quote(root) " && find contrib crates ebpf examples models scenarios services -type f -name '*.rs' -print0 2>/dev/null | xargs -0 -r grep -l -E -e 'feature[[:space:]]*=[[:space:]]*\"tracing' -e polytime -- 2>/dev/null"
    while ((command | getline path) > 0) {
        for (up = dirname(path); up != "" && !(up in pkg_file); up = dirname(up)) {
        }
        n = wsp_lines(root "/" path)
        use_text = ""
        for (j = 1; j <= n; j++) {
            line = WSP_LINE[j]
            sub(/\/\/.*/, "", line)
            text = line
            while (match(text, /feature[ \t]*=[ \t]*"tracing[A-Za-z0-9_-]*"/)) {
                feature = substr(text, RSTART, RLENGTH)
                sub(/^[^"]*"/, "", feature)
                sub(/"$/, "", feature)
                gated[up, feature] = 1
                text = substr(text, RSTART + RLENGTH)
            }
            if (up ~ /(^|\/)runner$/ && path ~ /^examples\//) {
                if (line ~ /(^|[^A-Za-z0-9_])polytime::(\{[^}]*)?Runtime([^A-Za-z0-9_]|$)/) {
                    runner_runtime[up] = 1
                }
                text = line
                while (match(text, /polytime_[a-z_]+/)) {
                    runner_names[up, substr(text, RSTART + 9, RLENGTH - 9)] = 1
                    text = substr(text, RSTART + RLENGTH)
                }

                # The re-exports of contrib/polytime name a component by
                # its kind and name below `polytime::`.
                text = index(line, "polytime::") ? line : ""
                while (match(text, /(^|[^A-Za-z0-9_])(backend|frontend|machine|plugin)_[a-z0-9_]+/)) {
                    name = substr(text, RSTART, RLENGTH)
                    sub(/^[^a-z]/, "", name)
                    runner_names[up, name] = 1
                    text = substr(text, RSTART + RLENGTH)
                }
            }
            if (use_text == "" && line ~ /^[ \t]*(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
                use_text = line
                use_line = j
            } else if (use_text != "") {
                use_text = use_text " " line
            }
            if (use_text != "" && index(line, ";")) {
                if (path !~ /^contrib\/(polytime|polytime-[^\/]+|polylogy-[^\/]+)\// && index(use_text, "polytime_core")) {
                    sub(/^[ \t]*(pub(\([^)]*\))?[ \t]+)?use[ \t]+/, "", use_text)
                    sub(/;.*/, "", use_text)
                    WSP_USES = 0
                    wsp_flatten("", use_text)
                    for (m = 1; m <= WSP_USES; m++) {
                        if (WSP_USE[m] ~ /^(::)?polytime_core::(machine::Machine|backend::Backend|frontend::Frontend|plugin::Plugin|placement::Placement)(as[A-Za-z0-9_]+)?$/) {
                            rel = path
                            trait = WSP_USE[m]
                            sub(/^.*::/, "", trait)
                            sub(/as.*/, "", trait)
                            for (at = use_line; at < j && WSP_LINE[at] !~ ("(^|[^A-Za-z0-9_])" trait "([^A-Za-z0-9_]|$)"); at++) {
                            }
                            report(at, "runtime-bypass", sprintf("components reach a consumer through polytime::Runtime; this crate imports polytime_core's %s trait", trait))
                        }
                    }
                }
                use_text = ""
            }
        }
    }
    close(command)

    # Tracing features gate items.
    for (path in pkg_ws) {
        rel = pkg_file[path]
        if (pkg_ws[path] == "-" || path ~ /^crates\/wasm-direct-(core|http|bindgen|http-bindgen|kernel|utils)$/) {
            continue
        }
        n = split(feature_list[rel], keys, SUBSEP)
        for (k = 2; k <= n; k++) {
            if (keys[k] ~ /^tracing(-|$)/ && !((path, keys[k]) in gated)) {
                report(feature_at[rel, keys[k]], "tracing-feature", sprintf("zero sources of this crate gate items on feature \"%s\"; a crate keeps a tracing feature for its subscriber items alone", keys[k]))
            }
        }
    }

    # contrib/polytime redistributes every component, and a runner composes
    # each one in polytime::Runtime; polytime-backend-pulley stands free of
    # the use rule, as the user ruled.
    host = "contrib/polytime/Cargo.toml"
    library = slurp(root "/contrib/polytime/src/lib.rs")
    for (path in pkg_file) {
        if (path !~ /^contrib\/polytime-[^\/]+$/ || path == "contrib/polytime-backend-pulley") {
            continue
        }
        rel = pkg_file[path]
        name = pkgname[rel]
        crate = name
        gsub(/-/, "_", crate)
        missing = ""
        found = 0
        for (k = 1; k <= dn; k++) {
            if (dfile[k] == host && dname[k] == name) {
                found = 1
                if (name == "polytime-core" ? dopt[k] : !dopt[k] || !dws[k]) {
                    missing = missing ", " (name == "polytime-core" ? "a plain" : "an optional") " { workspace = true } dependency"
                }
            }
        }
        if (!found) {
            missing = missing ", " (name == "polytime-core" ? "a plain" : "an optional") " { workspace = true } dependency"
        }
        if (name != "polytime-core") {
            n = split(feature_list[host], keys, SUBSEP)
            found = 0
            for (k = 2; k <= n; k++) {
                if (index(feature_value[host, keys[k]], "\"dep:" name "\"")) {
                    found = 1
                }
            }
            if (!found) {
                missing = missing ", a feature naming dep:" name
            }
        }
        if (missing != "") {
            rel = host
            report(table_line[host, "dependencies"], "redistribution", sprintf("contrib/polytime redistributes %s: %s", name, substr(missing, 3)))
        }
        if (library !~ ("(^|\n)[ \t]*pub[ \t]+use[ \t]+(::)?" crate "[ \t]*(;|as[ \t])")) {
            rel = "contrib/polytime/src/lib.rs"
            report(0, "redistribution", sprintf("contrib/polytime re-exports %s through pub use ::%s", name, crate))
        }
        composed = (name == "polytime-core")
        for (key in runner_runtime) {
            if ((key, substr(crate, 10)) in runner_names) {
                composed = 1
            }
        }
        if (!composed) {
            rel = pkg_file[path]
            report(pkgline[rel], "redistribution", "an examples/**/runner composes this component in polytime::Runtime and its clap run puts it to work")
        }
        for (k = 1; k <= dn; k++) {
            crate_dep = dpkg[k] != "" ? dpkg[k] : dname[k]
            if (dfile[k] == pkg_file[path] && crate_dep == "polytime") {
                rel = dfile[k]
                report(dline[k], "redistribution", "contrib/polytime redistributes this crate, and this dependency on polytime closes a cycle; the user rules on the direction")
            }
        }
    }

    # Consumers reach components through polytime::Runtime.
    for (path in pkg_file) {
        if (path ~ /^contrib\/(polytime|polytime-[^\/]+|polylogy-[^\/]+)$/) {
            continue
        }
        rel = pkg_file[path]
        holds = 0
        for (k = 1; k <= dn; k++) {
            if (dfile[k] == rel && (dpkg[k] != "" ? dpkg[k] : dname[k]) == "polytime") {
                holds = 1
            }
        }
        if (holds) {
            continue
        }
        for (k = 1; k <= dn; k++) {
            crate_dep = dpkg[k] != "" ? dpkg[k] : dname[k]
            if (dfile[k] == rel && crate_dep ~ /^polytime-(frontend|plugin|backend|machine)-/) {
                report(dline[k], "runtime-bypass", sprintf("a consumer composes %s in polytime::Runtime through a polytime dependency", crate_dep))
            }
        }
    }

    # Model code lives in services/ai-inference/<model> alone: its
    # tokenizer, checkpoint and template modules stay out of every other
    # example and contrib crate, the model guests of examples/ai-inference
    # and the checkpoint import of contrib/dynmodel aside.
    for (path in pkg_file) {
        rel = pkg_file[path]
        if (path ~ /^services\/ai-inference\/(front|chat|models)$/) {
            report(pkgline[rel], "model-crate", "services/ai-inference/<model> holds one model crate each; a shared front stays out")
            continue
        }
        if (path !~ /^(examples|contrib)\// || path == "contrib/dynmodel" || path ~ /^examples\/ai-inference\//) {
            continue
        }
        found = ""
        for (file in source) {
            if (index(file, path "/src/") == 1 && file ~ /\/(checkpoint|tokenizer|harmony)(\.rs|\/)/) {
                module = file
                sub(/.*\/src\//, "", module)
                sub(/\/.*/, "", module)
                sub(/\.rs$/, "", module)
                if (!((path, module) in model_module)) {
                    model_module[path, module] = 1
                    found = found ", " module
                }
            }
        }
        if (found != "") {
            report(pkgline[rel], "model-crate", sprintf("model code lives in services/ai-inference/<model> alone (%s)", substr(found, 3)))
        }
    }

    # Vendored copies live in their upstream clone under 3rd/.
    command = "cd " quote(root) " && find . -path ./3rd -prune -o -path ./.git -prune -o -name target -prune -o \\( -name .cargo_vcs_info.json -o -type d \\( -name vendor -o -name 'vendor-*' \\) \\) -printf '%y %P\\n' 2>/dev/null"
    while ((command | getline line) > 0) {
        path = substr(line, 3)
        if (substr(line, 1, 1) == "f") {
            vendored[dirname(path)] = 1
        } else if (output("find " quote(root "/" path) " -maxdepth 2 -name Cargo.toml -print -quit 2>/dev/null") != "") {
            vendored[path] = 1
        }
    }
    close(command)
    for (path in vendored) {
        for (up = dirname(path); up != "" && !(up in vendored); up = dirname(up)) {
        }
        if (up == "") {
            rel = path
            report(0, "vendored-crate", "a vendored crate lives in its upstream clone under 3rd/<original_name>")
        }
    }
    for (k = 1; k <= patches; k++) {
        for (path in vendored) {
            if (patch_path[k] == path || index(patch_path[k], path "/") == 1) {
                rel = patch_file[k]
                report(patch_line[k], "vendored-crate", sprintf("the patch reaches the vendored copy %s; it reads the upstream clone under 3rd/<original_name>", path))
            }
        }
    }
}
AWK

# Build trees, build products, experiments, retired scripts, hooks, the
# polyasm targets and unused patches. `listing` names the record file of the
# repository's own tree (as for the root index kinds), `builds` the
# `<type> <path>` and link target records of the build markers, x.py files
# and links of the whole tree, and `binaries` the binary files under
# `benchmarks/`.
read -r -d '' awk_artifacts <<'AWK'
function artifact_lines(path,    n, line) {
    delete ART_LINE
    n = 0
    while ((getline line < path) > 0) {
        ART_LINE[++n] = line
    }
    close(path)
    return n
}

# The first word of the AGENTS.md list a name carries.
function artifact_word(name) {
    name = tolower(name)
    if (match(name, "(^|[^a-z])(t[e]st(s|ing)?|f[i]xtures?|v[a]lidat[a-z]*|v[e]rif[a-z]*|p[r]oofs?|e[v]idences?|t[o]dos?|r[e]produc[a-z]*|c[o]ntracts?|l[i]neages?|h[i]stor(y|ies)|v[e]rsioning|d[i]gests?|h[a]sh(es|ing)?|s[h]a)([^a-z]|$)")) {
        name = substr(name, RSTART, RLENGTH)
        gsub(/^[^a-z]+|[^a-z]+$/, "", name)
        return name
    }
    return ""
}

# An x.py build tree: `bootstrap/` with its cache tag beside `cache/` or a
# host triple.
function xpy_tree(path) {
    return system("[ -f " quote(path "/bootstrap/CACHEDIR.TAG") " ] && { [ -d " quote(path "/cache") " ] || ls -d " quote(path) "/*-unknown-linux-gnu >/dev/null 2>&1; }") == 0
}

BEGIN {
    rs = RS
    RS = "\0"

    # Build trees and x.py roots of the whole tree.
    while ((getline record < builds) > 0) {
        getline target < builds
        type = substr(record, 1, 1)
        path = substr(record, 3)
        base = path
        sub(/.*\//, "", base)
        if (type == "l") {
            link_target[path] = target
        } else if (base == "x.py") {
            rust_root[parent_dir(path)] = 1
        } else if (base == "CACHEDIR.TAG" || base == ".rustc_info.json") {
            path = parent_dir(path)
            if (path ~ /(^|\/)bootstrap$/ && xpy_tree(root "/" parent_dir(path))) {
                path = parent_dir(path)
            }
            marked[path] = 1
        }
    }
    close(builds)
    for (path in marked) {
        for (up = parent_dir(path); up != "" && !(up in marked); up = parent_dir(up)) {
        }
        if (up == "") {
            rel = path
            report(0, "build-disk", sprintf("the build tree lives at /mnt/build/connected-data-lake/artifacts/%s with a symlink here", path))
        }
    }
    for (path in link_target) {
        target = link_target[path]
        if (target !~ /^\/mnt\/build\//) {
            continue
        }
        rel = path
        if (target != "/mnt/build/connected-data-lake/artifacts/" path) {
            report(0, "build-disk", sprintf("the link resolves to /mnt/build/connected-data-lake/artifacts/%s", path))
        }
        # The link names the build directory of the repository path, so an
        # x.py build tree shows by its `build` name beside a missing x.py.
        if (path ~ /(^|\/)build$/ && !(parent_dir(path) in rust_root)) {
            report(0, "build-disk", "an x.py build tree sits at <directory holding x.py>/build alone; x.py runs from its rust source root")
        }
    }

    # The repository's own tree.
    while ((getline record < listing) > 0) {
        getline target < listing
        if (match(record, /^[a-z] [0-9]+ [0-9.]+ [0-7]+ /)) {
            path = substr(record, RLENGTH + 1)
            entry_type[path] = substr(record, 1, 1)
            entry_order[++entries] = path
        }
    }
    close(listing)
    RS = rs
    n = split(binaries, list, "\n")
    for (k = 1; k <= n; k++) {
        binary[list[k]] = 1
    }

    # Build products and editor leftovers.
    for (k = 1; k <= entries; k++) {
        path = entry_order[k]
        base = path
        sub(/.*\//, "", base)
        rel = path
        if (entry_type[path] == "d" && base == "__pycache__") {
            report(0, "build-product", "build products stay out of the repository; __pycache__/ leaves")
        } else if (entry_type[path] != "d" && base ~ /\.(pyc|orig|rej|bak|tmp)$/ && path !~ /(^|\/)__pycache__\//) {
            report(0, "build-product", "build products and editor leftovers stay out of the repository")
        }
    }

    # Experiments: benchmarks/<kind>-<datetime> with one minimal script.
    script_names = "r[e]produce.sh or r[e]produce.py"
    gsub(/\[|\]/, "", script_names)
    for (k = 1; k <= entries; k++) {
        path = entry_order[k]
        if (path !~ /^benchmarks\/[^\/]+$/) {
            continue
        }
        base = substr(path, 12)
        rel = path
        if (base == "stat.csv" && entry_type[path] == "f") {
            continue
        }
        if (entry_type[path] != "d" || base !~ /^[a-z0-9]+(-[a-z0-9]+)*-[0-9]{8}T?[0-9]{6}$/) {
            report(0, "benchmark-layout", "benchmarks/ holds stat.csv and <kind>-<datetime> directories alone")
            continue
        }
        experiment[base] = 1
        kind = base
        sub(/-[0-9]{8}T?[0-9]{6}$/, "", kind)
        if (kind ~ /(^|-)round[0-9]+(-|$)/) {
            report(0, "benchmark-layout", "the kind names the experiment; round numbers stay out")
        } else if (artifact_word(kind) != "") {
            report(0, "benchmark-layout", sprintf("the kind stays clear of the AGENTS.md word list (\"%s\")", artifact_word(kind)))
        }
    }
    for (k = 1; k <= entries; k++) {
        path = entry_order[k]
        if (path !~ /^benchmarks\/[^\/]+\/[^\/]+$/) {
            continue
        }
        split(path, part, "/")
        if (!(part[2] in experiment)) {
            continue
        }
        base = part[3]
        rel = path
        if (entry_type[path] == "d") {
            continue
        }
        if (base ~ /\.(sh|py|bash|zsh|pl|rb)$/) {
            scripts[part[2]]++
            if (base !~ /^r[e]produce\.(sh|py)$/) {
                report(0, "benchmark-layout", "an experiment holds one script, " script_names)
            } else {
                script[part[2]] = path
            }
        }
        if ((path in binary) || base ~ /\.(pyc|o|so|a|rlib|wasm|poly|fxb|edf|ptx|cubin|elf)$/) {
            report(0, "benchmark-layout", "an experiment keeps its script and text results; binaries and build products leave")
        }
    }
    for (base in experiment) {
        if (!(base in scripts)) {
            rel = "benchmarks/" base
            report(0, "benchmark-layout", "an experiment holds one script, " script_names)
        }
    }
    # Each script stands alone: it reads zero other experiments. Comments
    # and docstrings name related runs as knowledge.
    for (base in script) {
        rel = script[base]
        n = artifact_lines(root "/" rel)
        delete spelled
        others = ""
        others_line = 0
        docstring = ""
        for (j = 1; j <= n; j++) {
            line = ART_LINE[j]
            if (docstring != "") {
                if (index(line, docstring)) {
                    docstring = ""
                }
                continue
            }
            if (rel ~ /\.py$/ && match(line, /^[ \t]*[rRbBuU]?("""|''')/)) {
                quote_mark = substr(line, RSTART + RLENGTH - 3, 3)
                if (!index(substr(line, RSTART + RLENGTH), quote_mark)) {
                    docstring = quote_mark
                }
                continue
            }
            if (line ~ /^[ \t]*#/) {
                continue
            }
            text = line
            while (match(text, /[a-z0-9]+(-[a-z0-9]+)*-[0-9]{8}T?[0-9]{6}/)) {
                name = substr(text, RSTART, RLENGTH)
                text = substr(text, RSTART + RLENGTH)
                if (name != base && (("benchmarks/" name) in entry_type) && !spelled[name]++) {
                    others = others ", " name
                    others_line = others_line ? others_line : j
                }
            }
        }
        if (others != "") {
            report(others_line, "benchmark-layout", sprintf("the script stands alone; it names the experiments %s", substr(others, 3)))
        }
    }

    # Retired checkers and NPU tools.
    for (k = 1; k <= entries; k++) {
        path = entry_order[k]
        rel = path
        if (entry_type[path] != "d" && path ~ /^hack\/(docs|hygiene)\//) {
            report(0, "checker-script", "the alignment script holds every check; this script duplicates its kinds and waits for the user's naming")
        }
        if (entry_type[path] != "d" && path ~ /^(examples\/furiosa-npu-driver-rngd|contrib\/polytime-machine-npu)\// && path ~ /\.py$/) {
            report(0, "npu-tool", "node work lives in the NPU runner's experiment command; Python harnesses stay retired")
        }
    }

    # Every hook runs from the settings.
    settings = slurp(root "/.claude/settings.json")
    for (k = 1; k <= entries; k++) {
        path = entry_order[k]
        if (path ~ /^\.claude\/hooks\/[^\/]+\.sh$/ && !index(settings, path "\"")) {
            rel = path
            report(0, "hook-registration", "every hook runs as a command of .claude/settings.json")
        }
    }

    # The polyasm family of the compiler.
    spec = root "/3rd/rust/compiler/rustc_target/src/spec"
    text = slurp(spec "/mod.rs")
    n = split("polyasm polyasm32 polyasm64", list, " ")
    for (k = 1; k <= n; k++) {
        name = list[k] "_unknown_unknown"
        rel = "3rd/rust/compiler/rustc_target/src/spec/targets/" name ".rs"
        slurp(spec "/targets/" name ".rs")
        if (!FOUND) {
            report(0, "polyasm-target", sprintf("rustc_target carries the %s-unknown-unknown target", list[k]))
        }
        if (!index(text, "\"" list[k] "-unknown-unknown\", " name ")")) {
            rel = "3rd/rust/compiler/rustc_target/src/spec/mod.rs"
            report(0, "polyasm-target", sprintf("supported_targets! lists (\"%s-unknown-unknown\", %s)", list[k], name))
        }
    }

    # Cargo.lock files hold zero unused patches.
    split("Cargo.lock ebpf/Cargo.lock examples/lakehouse-q6/Cargo.lock", list, " ")
    for (k = 1; k <= 3; k++) {
        rel = list[k]
        n = artifact_lines(root "/" rel)
        for (j = 1; j <= n; j++) {
            if (ART_LINE[j] ~ /^\[\[patch\.unused\]\]/) {
                name = ART_LINE[j + 1]
                sub(/^name = "/, "", name)
                sub(/".*/, "", name)
                report(j, "unused-dependency", sprintf("cargo leaves the patch of \"%s\" unused; every patch serves the build", name))
            }
        }
    }
    exit
}
AWK

# benchmarks/stat.csv: the header, four RFC 4180 fields per row, a UTC
# stamp, an owner and a task, rows ascending by stamp.
read -r -d '' awk_stat <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    home = (rel == "benchmarks/stat.csv")
    if (!home) {
        report(0, "stat-row", "task efficiency rows live in benchmarks/stat.csv alone")
        nextfile
    }
    if ($0 != "utc,owner,task,outcome") {
        report(1, "stat-row", "the file opens with the header utc,owner,task,outcome")
    }
    previous = ""
    pending = ""
    next
}

{
    if (pending == "") {
        start = FNR
    }
    pending = pending (pending == "" ? "" : "\n") $0
    copy = pending
    if (gsub(/"/, "", copy) % 2) {
        next
    }
    row = pending
    pending = ""
    count = 0
    field = ""
    quoted = 0
    for (k = 1; k <= length(row); k++) {
        c = substr(row, k, 1)
        if (quoted) {
            if (c == "\"" && substr(row, k + 1, 1) == "\"") {
                field = field c
                k++
            } else if (c == "\"") {
                quoted = 0
            } else {
                field = field c
            }
        } else if (c == "\"") {
            quoted = 1
        } else if (c == ",") {
            cell[++count] = field
            field = ""
        } else {
            field = field c
        }
    }
    cell[++count] = field
    if (count != 4) {
        report(start, "stat-row", sprintf("a row holds four fields, utc,owner,task,outcome (%d fields)", count))
        next
    }
    if (cell[1] !~ /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$/) {
        report(start, "stat-row", "utc reads YYYY-MM-DDTHH:MM:SS with an optional fraction and Z or +00:00")
        next
    }
    if (cell[2] == "" || cell[3] == "") {
        report(start, "stat-row", "every row names its owner and its task")
    }
    stamp = cell[1]
    sub(/(Z|\+00:00)$/, "", stamp)
    if (stamp !~ /\./) {
        stamp = stamp "."
    }
    stamp = substr(stamp "000000000", 1, 30)
    if (previous != "" && stamp < previous) {
        report(start, "stat-row", "rows ascend by utc")
    }
    previous = stamp
}
AWK

# Reports the tree, manifest and version control kinds, kept to the scanned
# paths.
tree_reports() {
    local scratch entry
    local -a manifests=() entries=() named=() nested=()
    scratch="$(mktemp -d -p "$work")"

    # Work trees of other repositories inside the repository (worktrees
    # among them) stay outside its own tree.
    while IFS= read -r -d '' entry; do
        nested+=(-o -path "$entry")
    done < <(find "$root" -mindepth 1 \( -path "${root}/3rd" -o -path "${root}/.git" \) -prune -o -name .git -printf '%h\0' 2>/dev/null)

    # The repository's own tree outside `3rd/` and `.git/`, and the build
    # markers, x.py roots and links of the whole tree.
    find "$root" -mindepth 1 \( -path "${root}/3rd" -o -name .git "${nested[@]}" \) -prune -o \
        -printf '%y %s %T@ %m %P\0%l\0' >"${scratch}/tree" 2>/dev/null
    find "$root" -mindepth 1 \( -name .git "${nested[@]}" \) -prune -o \
        \( -type l -o -name CACHEDIR.TAG -o -name .rustc_info.json -o -name x.py \) \
        -printf '%y %P\0%l\0' >"${scratch}/builds" 2>/dev/null
    while IFS= read -r -d '' entry; do
        manifests+=("${root}/${entry}")
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' "${nested[@]}" \
            \) -prune \) -o -name Cargo.toml -printf '%P\0'
    )
    for entry in "${root}"/3rd/* "${root}"/3rd/.[!.]*; do
        [ -d "$entry" ] || continue
        [ "${entry##*/}" != .forks ] || continue
        entries+=("${entry#"${root}/"}")
    done

    printf '%s\n' "${entries[@]}" >"${scratch}/entries"
    printf '%s\n' "${manifests[@]#"${root}/"}" >"${scratch}/manifests"
    awk_list tree-manifests "${manifests[@]}"

    {
        awk -v root="$root" -v input_files="${work}/tree-manifests.list" -f "${work}/workspace.awk" |
            awk '$2 ~ /^(unused-dependency|unused-member|workspace-member|tree-removal|tracing-feature|redistribution|runtime-bypass|model-crate|vendored-crate):$/' \
                >"${scratch}/workspace" &
        LC_ALL=C awk -v root="$root" -v listing="${scratch}/tree" \
            -v input_lists="entries=${scratch}/entries" -f "${work}/index.awk" >"${scratch}/index" &
        LC_ALL=C awk -v root="$root" \
            -v input_lists="entries=${scratch}/entries manifests=${scratch}/manifests" \
            -f "${work}/third.awk" >"${scratch}/third" &
        for entry in "${entries[@]}"; do
            scope_reaches "$entry" "$@" || continue
            LC_ALL=C awk -v root="$root" -v clean="${entry#3rd/}" \
                -f "${work}/third.awk" >"${scratch}/third-${entry#3rd/}" &
        done
        (cd -- "$root" && find benchmarks -type f -size +0 -print0 2>/dev/null | xargs -0 -r grep -I -L '' -- 2>/dev/null) >"${scratch}/binaries"
        LC_ALL=C awk -v root="$root" -v listing="${scratch}/tree" -v builds="${scratch}/builds" \
            -v input_lists="binaries=${scratch}/binaries" -f "${work}/artifacts.awk" >"${scratch}/artifacts" &
        mapfile -t named < <(
            find "$root" -mindepth 1 \( -path "${root}/3rd" -o -name .git -o -name target "${nested[@]}" \) -prune -o \
                -name stat.csv -print 2>/dev/null
        )
        if [ "${#named[@]}" -gt 0 ]; then
            awk_list tree-stat "${named[@]}"
            awk -v root="$root" -v input_files="${work}/tree-stat.list" -f "${work}/stat.awk" >"${scratch}/stat" &
        fi
        wait
        cat "${scratch}/workspace" "${scratch}/index" "${scratch}"/third* \
            "${scratch}/artifacts" "${scratch}/stat" 2>/dev/null
    } | layout_scope "$@"
    rm -rf -- "$scratch"
}

###########################################################
#   Repository Text                                       #
###########################################################

# The node IPMI password as its s[h]a256 and its length: the third-secret
# scan compares the s[h]a256 of each quoted token of that length, so the
# script carries zero copies of it.
node_secret_sum='4c105b4f2a8809e742c4691d20b117d03353cf79f46f489c1e17495efaeb22ed'
node_secret_length=9

# Shared by the text programs: source text by role, the word list and the
# names a line defines.
read -r -d '' awk_text_common <<'AWK'
# Source text split by role, line by line: LEX_CODE keeps the code with
# string contents and comments removed (quotes stay), LEX_STRINGS the string
# contents, LEX_COMMENT the comment text and LEX_DOC marks a doc comment or
# docstring. Strings, block comments, heredocs and YAML block scalars carry
# over lines.
function lex_reset(language) {
    lang = language
    lex_quote = ""
    lex_raw = 0
    lex_fstring = 0
    lex_block = 0
    lex_heredoc = ""
    lex_pending = ""
    lex_scalar = -1
    lex_doc_string = 0
}

# The language of file `name` by its name.
function lex_language(name,    base) {
    base = name
    sub(/.*\//, "", base)
    if (base ~ /\.(sh|bash|zsh)$/) return "shell"
    if (base ~ /\.py$/) return "python"
    if (base ~ /\.toml$/) return "toml"
    if (base ~ /\.ya?ml$/) return "yaml"
    if (base ~ /\.json$/) return "json"
    if (base ~ /^(Justfile|justfile)$|\.just$/) return "just"
    if (base ~ /^(Containerfile|Dockerfile)(\..*)?$|\.(Containerfile|Dockerfile)$/) return "container"
    if (base ~ /^\.(gitignore|containerignore|containerinclude|dockerignore|gitattributes|ignore|npmignore|prettierignore)$/) return "pattern"
    if (base ~ /\.rs$/) return "rust"
    if (base ~ /\.(c|h|cc|cpp|cxx|hpp|hh|js|ts|go|java|swift|zig)$/) return "c"
    if (base ~ /\.(md|markdown)$/) return "markdown"
    return "text"
}

function lex(s,    n, i, c, d, t, close_at, marks, word) {
    LEX_CODE = ""
    LEX_STRINGS = ""
    LEX_COMMENT = ""
    LEX_DOC = 0
    if (lang == "markdown" || lang == "text") {
        LEX_COMMENT = s
        return
    }
    if (lex_heredoc != "") {
        t = s
        sub(/^\t+/, "", t)
        if (t == lex_heredoc) {
            lex_heredoc = ""
            LEX_CODE = s
        } else {
            LEX_STRINGS = s
        }
        return
    }
    if (lang == "pattern") {
        if (s ~ /^[ \t]*#/) {
            LEX_COMMENT = s
            sub(/^[ \t]*#+/, "", LEX_COMMENT)
        } else {
            LEX_STRINGS = s
        }
        return
    }
    if (lang == "yaml") {
        lex_yaml(s)
        return
    }
    if (lang == "container" && lex_quote == "" && s ~ /^[ \t]*#/) {
        LEX_COMMENT = s
        sub(/^[ \t]*#+/, "", LEX_COMMENT)
        return
    }
    # Lines free of quotes and block comment marks split at once.
    if (lex_quote == "" && !lex_block && index(s, "\"") == 0 && index(s, "'") == 0) {
        if (lang == "rust" || lang == "c") {
            if (index(s, "/*") == 0) {
                i = index(s, "//")
                if (i == 0) {
                    LEX_CODE = s
                    return
                }
                LEX_CODE = substr(s, 1, i - 1)
                LEX_COMMENT = substr(s, i + 2)
                LEX_DOC = (LEX_COMMENT ~ /^[\/!]/ && LEX_COMMENT !~ /^\/\//)
                sub(/^[\/!]/, "", LEX_COMMENT)
                return
            }
        } else if (index(s, "#") == 0 && index(s, "<<") == 0) {
            LEX_CODE = s
            return
        }
    }
    n = length(s)
    i = 1
    while (i <= n) {
        if (lex_block) {
            close_at = index(substr(s, i), "*/")
            if (close_at == 0) {
                LEX_COMMENT = LEX_COMMENT " " substr(s, i)
                break
            }
            LEX_COMMENT = LEX_COMMENT " " substr(s, i, close_at - 1)
            i += close_at + 1
            lex_block = 0
            continue
        }
        if (lex_quote != "") {
            LEX_DOC = LEX_DOC || lex_doc_string
            while (i <= n) {
                c = substr(s, i, 1)
                if (!lex_raw && c == "\\") {
                    LEX_STRINGS = LEX_STRINGS substr(s, i, 2)
                    i += 2
                    continue
                }
                if (substr(s, i, length(lex_quote)) == lex_quote) {
                    break
                }
                if (lex_fstring && c == "{") {
                    if (substr(s, i + 1, 1) == "{") {
                        i += 2
                        continue
                    }
                    close_at = index(substr(s, i), "}")
                    if (close_at) {
                        LEX_CODE = LEX_CODE " " substr(s, i + 1, close_at - 2) " "
                        i += close_at
                        continue
                    }
                }
                LEX_STRINGS = LEX_STRINGS c
                i++
            }
            if (i > n) {
                LEX_STRINGS = LEX_STRINGS " "
                break
            }
            i += length(lex_quote)
            LEX_CODE = LEX_CODE "\""
            LEX_STRINGS = LEX_STRINGS " "
            lex_quote = ""
            lex_raw = 0
            lex_fstring = 0
            lex_doc_string = 0
            continue
        }
        c = substr(s, i, 1)
        d = substr(s, i, 2)
        if (lang == "rust" || lang == "c") {
            if (d == "//") {
                LEX_COMMENT = substr(s, i + 2)
                LEX_DOC = (LEX_COMMENT ~ /^[\/!]/ && LEX_COMMENT !~ /^\/\//)
                sub(/^[\/!]/, "", LEX_COMMENT)
                break
            }
            if (d == "/*") {
                lex_block = 1
                LEX_DOC = (substr(s, i + 2, 1) ~ /[*!]/ && substr(s, i + 2, 2) != "*/")
                i += 2
                continue
            }
            if (lang == "rust" && (c == "r" || c == "b") && match(substr(s, i), /^b?r#*"/) && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
                marks = substr(s, i, RLENGTH)
                gsub(/[^#]/, "", marks)
                lex_quote = "\"" marks
                lex_raw = 1
                LEX_CODE = LEX_CODE "\""
                i += RLENGTH
                continue
            }
            if (c == "'") {
                if (match(substr(s, i), /^'(\\.[^']*|[^\\'])'/)) {
                    LEX_CODE = LEX_CODE "' '"
                    i += RLENGTH
                    continue
                }
                LEX_CODE = LEX_CODE c
                i++
                continue
            }
            if (c == "\"") {
                lex_quote = "\""
                LEX_CODE = LEX_CODE "\""
                i++
                continue
            }
            LEX_CODE = LEX_CODE c
            i++
            continue
        }
        if (c == "#" && lang != "json" && (i == 1 || substr(s, i - 1, 1) ~ /[ \t;|&(]/ || lang != "shell" && lang != "just")) {
            LEX_COMMENT = substr(s, i + 1)
            break
        }
        if (lang == "python" && match(substr(s, i), /^([rRbBuUfF]{1,2})?('''|"""|'|")/) && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
            word = substr(s, i, RLENGTH)
            lex_quote = word
            sub(/^[rRbBuUfF]+/, "", lex_quote)
            lex_raw = (word ~ /^[bBuUfF]?[rR]|^[rR]/)
            lex_fstring = (word ~ /^[rRbB]?[fF]|^[fF]/)
            lex_doc_string = (length(lex_quote) == 3 && LEX_CODE ~ /^[ \t]*$/)
            LEX_CODE = LEX_CODE "\""
            i += RLENGTH
            continue
        }
        if (lang == "toml" && (d == "\"\"" || d == "''") && substr(s, i + 2, 1) == c) {
            lex_quote = c c c
            lex_raw = (c == "'")
            LEX_CODE = LEX_CODE "\""
            i += 3
            continue
        }
        if (c == "\"" || c == "'" && lang != "json") {
            lex_quote = c
            lex_raw = (c == "'" && lang != "python")
            LEX_CODE = LEX_CODE "\""
            i++
            continue
        }
        if ((lang == "shell" || lang == "just" || lang == "container") && d == "<<" && match(substr(s, i), /^<<-?[ \t]*(['"]?)[A-Za-z_][A-Za-z0-9_]*['"]?/)) {
            t = substr(s, i, RLENGTH)
            sub(/^<<-?[ \t]*['"]?/, "", t)
            sub(/['"]$/, "", t)
            lex_pending = t
            LEX_CODE = LEX_CODE substr(s, i, RLENGTH)
            i += RLENGTH
            continue
        }
        LEX_CODE = LEX_CODE c
        i++
    }
    if (lex_pending != "") {
        lex_heredoc = lex_pending
        lex_pending = ""
    }
}

# YAML by lines: `#` comments outside quotes, mapping keys and their scalar
# values, and block scalars (`|`, `>`) over the more indented lines below.
function lex_yaml(s,    indent, rest, at) {
    match(s, /^[ \t]*/)
    indent = RLENGTH
    if (lex_scalar >= 0) {
        if (s ~ /^[ \t]*$/ || indent > lex_scalar) {
            LEX_STRINGS = s
            return
        }
        lex_scalar = -1
    }
    rest = s
    if (match(rest, /(^|[ \t])#/)) {
        LEX_COMMENT = substr(rest, RSTART + RLENGTH)
        rest = substr(rest, 1, RSTART - 1)
        while (gsub(/"/, "\"", rest) % 2 == 1 || gsub(/'/, "'", rest) % 2 == 1) {
            at = index(substr(s, length(rest) + 2), "#")
            if (!at) {
                break
            }
            rest = substr(s, 1, length(rest) + at)
            LEX_COMMENT = substr(s, length(rest) + 2)
        }
    }
    if (match(rest, /^[ \t]*(-[ \t]+)*("[^"]*"|'[^']*'|[^ \t"'#:{}\[\],][^:#]*)[ \t]*:([ \t]|$)/)) {
        LEX_CODE = substr(rest, 1, RLENGTH)
        rest = substr(rest, RLENGTH + 1)
    }
    if (rest ~ /^[ \t]*[|>][-+0-9]*[ \t]*$/) {
        lex_scalar = indent
        return
    }
    LEX_STRINGS = rest
}

# The AGENTS.md word list as words or identifier parts: `form_text` reads a
# lowercased text with identifiers split at `_`, `-`, `.` and case changes,
# `form_text_macro` the raw lowercased text.
BEGIN {
    form_text = form_word "|(^|[^a-z])(s[h]a|d[i]gest(s|ed|ing)?)([^a-z]|$)"
    form_text_macro = "include_(s[t]r|b[y]tes)"
}

# Splits identifiers into lowercased words. Algorithm names such as
# `s[h]a256` and `s[h]a256sum` serve external data, the case AGENTS.md
# admits, and the h[a]shing API of the standard library keeps its names,
# its methods included.
function words_of(text) {
    gsub(/(Fx|Index|A)?H[a]sh(Map|Set)s?|(Build|Default)?H[a]sher|h[a]sh_(map|set|builder)|(with_capacity_and_|with_|build_)h[a]sher|rustc[-_]h[a]sh|SipH[a]sh|RandomState/, " ", text)
    text = gensub(/([a-z0-9])([A-Z])/, "\\1 \\2", "g", text)
    text = tolower(gensub(/([A-Z])([A-Z][a-z])/, "\\1 \\2", "g", text))
    gsub(/s[h]a-?(1|2|224|256|384|512|3-?256|3-?512)(sum)?/, " ", text)
    gsub(/_/, " ", text)
    return text
}

# Reports each AGENTS.md word of `text` as `<label> "<word>"; <rule>`.
function words_scan(text, line, kind, label, rule,    lower, found) {
    if (rel SUBSEP line != words_line) {
        delete WORDS_SEEN
        words_line = rel SUBSEP line
    }
    lower = tolower(text)
    while (lower ~ form_text_macro && match(lower, form_text_macro)) {
        found = substr(lower, RSTART, RLENGTH)
        lower = substr(lower, RSTART + RLENGTH)
        if (!WORDS_SEEN[label, found]++) {
            report(line, kind, sprintf("%s \"%s\"; %s", label, found, rule))
        }
    }
    lower = words_of(text)
    while (lower ~ form_text && match(lower, form_text)) {
        found = substr(lower, RSTART, RLENGTH)
        lower = substr(lower, RSTART + RLENGTH)
        gsub(/^[^[:alnum:]가-힣]+|[^[:alnum:]가-힣]+$/, "", found)
        if (found ~ /^[a-z0-9]/) {
            sub(/[^a-z0-9]+$/, "", found)
        } else if (found ~ /[가-힣]$/) {
            sub(/^[^가-힣]+/, "", found)
        }
        if (!WORDS_SEEN[label, found]++) {
            report(line, kind, sprintf("%s \"%s\"; %s", label, found, rule))
        }
    }
}

# Names a shell line defines: functions, variables and loop or read
# targets.
function shell_names(code,    names, rest, name) {
    names = ""
    if (match(code, /^[ \t]*(function[ \t]+)?[A-Za-z_][A-Za-z0-9_:-]*[ \t]*\(\)/)) {
        name = substr(code, RSTART, RLENGTH)
        sub(/^[ \t]*(function[ \t]+)?/, "", name)
        sub(/[ \t]*\(\)$/, "", name)
        names = names " " name
    } else if (match(code, /^[ \t]*function[ \t]+[A-Za-z_][A-Za-z0-9_:-]*/)) {
        name = substr(code, RSTART, RLENGTH)
        sub(/^[ \t]*function[ \t]+/, "", name)
        names = names " " name
    }
    rest = code
    while (match(rest, /(^|[ \t;&|({])[A-Za-z_][A-Za-z0-9_]*(\[[^]=]*\])?\+?=([^=]|$)/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[ \t;&|({]/, "", name)
        sub(/(\[.*)?\+?=.?$/, "", name)
        names = names " " name
    }
    rest = code
    while (match(rest, /(^|[ \t;&|(])(local|declare|typeset|readonly|export)([ \t]+-[A-Za-z]+)*([ \t]+[A-Za-z_][A-Za-z0-9_]*)+[ \t]*([;&|)]|$)/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[ \t;&|(]*(local|declare|typeset|readonly|export)([ \t]+-[A-Za-z]+)*/, "", name)
        names = names " " name
    }
    rest = code
    while (match(rest, /(^|[ \t;&|(])(for|select)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]+in([ \t]|$)/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[ \t;&|(]*(for|select)[ \t]+/, "", name)
        sub(/[ \t]+in[ \t]*$/, "", name)
        names = names " " name
    }
    rest = code
    while (match(rest, /(^|[ \t;&|(])read([ \t]+-[A-Za-z]+([ \t]+"[^"]*")?)*([ \t]+[A-Za-z_][A-Za-z0-9_]*)+/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[ \t;&|(]*read([ \t]+-[A-Za-z]+([ \t]+"[^"]*")?)*/, "", name)
        names = names " " name
    }
    return names
}

# Names a Python line defines: functions and their parameters, classes,
# assignment, loop, `with`, `except` and import alias targets.
function python_names(code,    names, rest, name, open, head) {
    names = ""
    if (params) {
        rest = code
        open = gsub(/\(/, "(", rest) - gsub(/\)/, ")", rest)
        params += open
        names = names " " python_params(code)
        if (params <= 0) {
            params = 0
        }
        return names
    }
    if (match(code, /^[ \t]*(async[ \t]+)?def[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/.*def[ \t]+/, "", head)
        names = names " " head
        rest = substr(code, RSTART + RLENGTH)
        names = names " " python_params(rest)
        open = gsub(/\(/, "(", rest) - gsub(/\)/, ")", rest)
        params = open > 0 ? open : 0
        return names
    }
    if (match(code, /^[ \t]*class[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/.*class[ \t]+/, "", head)
        return " " head
    }
    if (match(code, /^[ \t]*[A-Za-z_][A-Za-z0-9_.,* \t()\[\]]*(:[^=]*)?[ \t]*([-+*\/%&|^@]|\/\/|>>|<<|\*\*)?=([^=]|$)/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/(:[^=]*)?[ \t]*([-+*\/%&|^@]|\/\/|>>|<<|\*\*)?=.?$/, "", head)
        gsub(/\[[^]]*\]/, "", head)
        gsub(/[A-Za-z_][A-Za-z0-9_]*\./, "", head)
        gsub(/[(),*]/, " ", head)
        names = names " " head
    }
    rest = code
    while (match(rest, /(^|[^A-Za-z0-9_])(for|as|global|nonlocal|lambda)[ \t]+[A-Za-z_][A-Za-z0-9_, \t]*/)) {
        head = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[^A-Za-z]*(for|as|global|nonlocal|lambda)[ \t]+/, "", head)
        sub(/[ \t]+in([ \t].*)?$/, "", head)
        gsub(/,/, " ", head)
        names = names " " head
    }
    rest = code
    while (match(rest, /[A-Za-z_][A-Za-z0-9_]*[ \t]*:=/)) {
        head = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/[ \t]*:=$/, "", head)
        names = names " " head
    }
    return names
}

# Parameter names of a parameter list text.
function python_params(text,    names, n, k, parts, name) {
    gsub(/=[^,()]*|:[^,()=]*/, "", text)
    n = split(text, parts, /[(),*\/ \t]+/)
    names = ""
    for (k = 1; k <= n; k++) {
        name = parts[k]
        if (name ~ /^[A-Za-z_][A-Za-z0-9_]*$/ && name != "self" && name != "cls") {
            names = names " " name
        }
    }
    return names
}

# Variable references inside a shell string name a variable defined
# elsewhere, where it reports.
function shell_text(text) {
    gsub(/\$\{[#!]?[A-Za-z_][A-Za-z0-9_]*|\$[A-Za-z_][A-Za-z0-9_]*/, " ", text)
    return text
}

# External command words keep their spelling: the `t[e]st` builtin of a shell
# command line, and the `d[i]gest` of an algorithm on its line.
function external_text(text, code) {
    gsub(/(^|[;&|(!{`]|(^|[ \t])(then|do|if|elif|while|until|-))[ \t]*t[e]st[ \t]+([-!"'$]|$)/, " ", text)
    if (code ~ /s[h]a-?(1|2|224|256|384|512)|blake[23]|md5/) {
        gsub(/(hex)?d[i]gest/, " ", text)
    }
    return text
}
AWK

# Configuration, scripts, manifests and hooks (`text-word`).
read -r -d '' awk_text_word <<'AWK'
# The AGENTS.md word list in the comments, strings and defined names of
# scripts, manifests and configuration. Names other tools define keep their
# spelling: cargo's manifest keys, external packages and their features,
# Ansible module parameters and external commands.
BEGIN {
    # Packages of the root `[workspace.dependencies]`: a `path` entry is a
    # crate of this repository, every other entry an external package.
    manifest = root "/Cargo.toml"
    section = ""
    while ((getline text < manifest) > 0) {
        if (text ~ /^[ \t]*\[/) {
            section = text
            continue
        }
        if (section ~ /^\[workspace\.dependencies\]/ && match(text, /^[ \t]*[A-Za-z0-9_-]+[ \t]*=/)) {
            name = substr(text, RSTART, RLENGTH)
            gsub(/[ \t=]/, "", name)
            if (text !~ /(^|[{,][ \t]*)path[ \t]*=/) {
                EXTERNAL[name] = 1
            }
        }
    }
    close(manifest)
}

FNR == 1 {
    rel = relpath(FILENAME)
    lex_reset(lex_language(rel))
    file_lang = lang
    cargo = (rel ~ /(^|\/)Cargo(\.[^\/]*)?\.toml$/)
    ansible = (rel ~ /^(inventory|playbook)\.ya?ml$|^roles\//)
    table = ""
    params = 0
    cases = 0
    yaml_depth = 0
    editor = (rel ~ /^\.(vscode|claude)\//)
}

function word_report(text, what) {
    words_scan(text, FNR, "text-word", "banned word in a " what, "AGENTS.md bans it at the source; a bracket class spells a functional pattern")
}

# A dependency table of a Cargo manifest, and its package.
function dependency_table(name) {
    return name ~ /(^|\.)(dev-|build-)?dependencies$/ || name ~ /(^|\.)workspace\.dependencies$/
}

# Strings of a TOML line: values of an external package and the external
# entries of a feature list keep their spelling.
function toml_strings(code, strings,    key, n, k, parts, entry, kept) {
    key = code
    sub(/[ \t]*=.*/, "", key)
    gsub(/[ \t"']/, "", key)
    if (cargo && dependency_table(table) && key in EXTERNAL) {
        return ""
    }
    if (cargo && table ~ /^(.*\.)?dependencies\.[^.]+$/) {
        key = table
        sub(/.*\./, "", key)
        if (key in EXTERNAL) {
            return ""
        }
    }
    n = split(strings, parts, /[ \t]+/)
    kept = ""
    for (k = 1; k <= n; k++) {
        entry = parts[k]
        if (cargo && entry ~ /^(dep:)?[A-Za-z0-9_-]+\??\//) {
            sub(/^dep:/, "", entry)
            sub(/\??\/.*/, "", entry)
            if (entry in EXTERNAL) {
                continue
            }
        } else if (cargo && entry ~ /^dep:/ && substr(entry, 5) in EXTERNAL) {
            continue
        }
        kept = kept " " parts[k]
    }
    return kept
}

# Keys of a TOML line; cargo's own keys and external packages keep their
# spelling.
function toml_keys(code,    header, keys, name, n, k, parts) {
    if (match(code, /^[ \t]*\[\[?[^]]*\]/)) {
        header = substr(code, RSTART, RLENGTH)
        gsub(/[][ \t]/, "", header)
        table = header
        if (cargo && header ~ /^profile\.(t[e]st|bench)$/) {
            return ""
        }
        if (cargo && header ~ /dependencies\.[^.]+$/) {
            name = header
            sub(/.*\./, "", name)
            if (name in EXTERNAL) {
                return ""
            }
        }
        return header
    }
    keys = ""
    n = split(code, parts, /[{,]/)
    for (k = 1; k <= n; k++) {
        if (parts[k] !~ /=/) {
            continue
        }
        name = parts[k]
        sub(/=.*/, "", name)
        gsub(/[ \t"']/, "", name)
        if (cargo && k == 1 && name ~ /^(autot[e]sts|autobenches|t[e]st|harness|bench)$/ && table ~ /^(lib|bin|t[e]st|bench|example|package)$/) {
            continue
        }
        if (cargo && k == 1 && dependency_table(table) && name in EXTERNAL) {
            continue
        }
        keys = keys " " name
    }
    return keys
}

# Recipes, parameters and variables of a Justfile line outside a recipe
# body.
function just_names(code,    head) {
    if (match(code, /^(export[ \t]+)?[A-Za-z_][A-Za-z0-9_-]*[ \t]*:=/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/^export[ \t]+/, "", head)
        sub(/[ \t]*:=$/, "", head)
        return " " head
    }
    if (match(code, /^@?[A-Za-z_][A-Za-z0-9_-]*([ \t]+[*+$]?[A-Za-z_][A-Za-z0-9_-]*(=("[^"]*"|'[^']*'|[^ \t:]+))?)*[ \t]*:([^=]|$)/)) {
        head = substr(code, RSTART, RLENGTH)
        gsub(/=("[^"]*"|'[^']*'|[^ \t:]+)/, "", head)
        gsub(/[@*+$:]/, " ", head)
        return " " head
    }
    return ""
}

# Variables a Containerfile line declares.
function container_names(code,    head) {
    if (match(code, /^[ \t]*(ARG|ENV)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/^[ \t]*(ARG|ENV)[ \t]+/, "", head)
        return " " head
    }
    return ""
}

# The keys of a YAML mapping above the current line, by indent.
function yaml_parent(code,    indent, key) {
    match(code, /^[ \t]*(-[ \t]+)*/)
    indent = RLENGTH
    key = code
    sub(/^[ \t]*(-[ \t]+)*/, "", key)
    sub(/[ \t]*:[ \t]*$/, "", key)
    gsub(/^["']|["']$/, "", key)
    while (yaml_depth > 0 && yaml_indent[yaml_depth] >= indent) {
        yaml_depth--
    }
    YAML_PARENT = yaml_depth ? yaml_key[yaml_depth] : ""
    yaml_indent[++yaml_depth] = indent
    yaml_key[yaml_depth] = key
    return key
}

{
    line = $0
    if (file_lang == "just" || file_lang == "container") {
        if (file_lang == "just" && lex_quote == "" && lex_heredoc == "") {
            lang = (line ~ /^[ \t]+[^ \t]/) ? "shell" : "just"
        }
        if (file_lang == "container" && lex_quote == "" && lex_heredoc == "" && line !~ /^[ \t]/) {
            container_run = (line ~ /^[ \t]*RUN[ \t]/)
        }
    }
    lex(line)
    names = ""
    strings = LEX_STRINGS
    comment = LEX_COMMENT
    if (lang == "shell" || file_lang == "container" && container_run) {
        names = shell_names(LEX_CODE)
        strings = shell_text(strings)

        # Patterns of a `case` item are the script's own globs.
        if (LEX_CODE ~ /(^|[ \t;])case[ \t].*[ \t]in([ \t]|$)/) {
            cases++
        } else if (cases && LEX_CODE ~ /(^|[ \t;])esac([ \t;)]|$)/) {
            cases--
        } else if (cases && match(LEX_CODE, /^[ \t]*\(?[^ \t()|;]+([ \t]*\|[ \t]*[^ \t()|;]+)*\)/)) {
            names = names " " substr(LEX_CODE, RSTART, RLENGTH)
        }
    } else if (lang == "python") {
        names = python_names(LEX_CODE)
    } else if (lang == "toml") {
        names = toml_keys(LEX_CODE)
        strings = toml_strings(LEX_CODE, strings)
    } else if (lang == "yaml") {
        if (LEX_CODE != "") {
            names = yaml_parent(LEX_CODE)

            # The `v[a]lidate` parameter of an Ansible file module.
            if (ansible && names ~ /^v[a]lidate$/ && YAML_PARENT ~ /^((ansible\.builtin|community\.general)\.)?(copy|template|lineinfile|blockinfile|replace|assemble|ini_file)$/) {
                names = ""
            }
        }
    } else if (lang == "json") {
        names = ""
        if (editor) {
            # Editor and agent settings name their keys and extensions.
            strings = line
            gsub(/"([^"\\]|\\.)*"[ \t]*:/, " ", strings)
            if (rel ~ /(^|\/)extensions\.json$/) {
                strings = ""
            }
        }
    } else if (lang == "just") {
        names = just_names(LEX_CODE)
    } else if (file_lang == "container") {
        names = container_names(LEX_CODE)
        if (LEX_CODE !~ /^[ \t]*(ARG|ENV|FROM)[ \t]/) {
            strings = strings " " LEX_CODE
        }
    }
    if (cargo && names ~ /^[ \t]*(t[e]st|bench)[ \t]*$/ && line ~ /^[ \t]*\[\[/) {
        names = ""
    }
    strings = external_text(strings, LEX_CODE " " strings)
    names = external_text(names, LEX_CODE " " strings)
    if (comment != "") {
        word_report(comment, "comment")
    }
    if (strings ~ /[A-Za-z가-힣]/) {
        word_report(strings, "string")
    }
    if (names ~ /[A-Za-z]/) {
        word_report(names, "name")
    }
}
AWK

# The line rules (`python-env`, `gpu-node`, `cluster-name`, `npu-cards`,
# `toolchain-pin`, `build-disk`, `diary-file`, `open-list`,
# `node-measurement`, `hardware-control`, `sanctuary-text`).
read -r -d '' awk_text_rules <<'AWK'
# The line rules of the standing orders, each file read by the kinds its
# path and language name.
BEGIN {
    control_files = "bind|unbind|driver_override|remove|rescan|reset|new_id|remove_id|sriov_numvfs"
    module_tools = "insmod|rmmod|modprobe|setpci|ipmitool"
}

FNR == 1 {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    lex_reset(lex_language(rel))
    file_lang = lang
    user = (rel ~ /^(AGENTS|CLAUDE|PROMPT|_PROMPT|_USER_FEEDBACK)\.md$/)
    markdown = (lang == "markdown")
    code_file = (lang ~ /^(shell|python|rust|toml|yaml|just|container|c)$/)
    script = (lang ~ /^(shell|python|just)$/)
    bench = (rel ~ /^benchmarks\//)
    bench_script = (rel ~ /^benchmarks\/[^\/]+\/r[e]produce\.[^\/]+$/)

    # Kinds by path.
    python_env = (lang == "python" && rel ~ /^(examples\/python-[^\/]+\/guest|contrib\/wasm-direct-python\/lib)\//)
    openai_lib = (rel ~ /^contrib\/wasm-direct-python\/lib\/openai\//)
    cluster = (lang ~ /^(shell|python|rust)$/ && !bench)
    cards = (lang ~ /^(shell|python|rust|just)$/)
    hardware = (lang ~ /^(shell|python|rust|just)$/ && !bench && rel !~ /^(contrib\/polylogy-[^\/]+|crates\/wasm-direct-core|examples\/furiosa-npu-driver-rngd\/guest)\//)
    node = (script && !bench && rel !~ /^examples\/furiosa-npu-driver-rngd\/runner\//)
    pin = (lang ~ /^(shell|python|just|container|toml|yaml)$/ && !bench)
    xpy = (lang ~ /^(shell|just)$/ && !bench)
    delete CD_DIRS
    toolchain = (base ~ /^rust-toolchain(\.toml)?$/)
    diary = (rel ~ /\.(txt|rst|adoc)$/ && !bench)
    open_list = (rel ~ /^\.claude\/(sanctuary|keep-tree)-open\.txt$/)
    sanctuary = ((code_file || markdown) && !user && !bench)
    gpu = ((code_file || markdown) && !user && !bench)

    # Per-file state.
    delete VARS
    block_start = 0
    block_text = ""
    block_lines = 0
    fence = 0
    node_vfio = ""
    node_npu = 0
    bench_line = 0
    bench_runner = 0
    statement = ""
    statement_line = 0
    power_lines = ""
    power_lock = 0
}

# Sanctuary text: a comment block or a Markdown paragraph that names the
# sanctuary keeps clear of permission phrasing.
function sanctuary_block(    text, lower, n, k, lines) {
    if (block_lines == 0) {
        return
    }
    text = block_text
    lower = tolower(text)
    block_lines = 0
    block_text = ""
    if (lower !~ /sanctuary|성역|crates\/wasm-direct-(core|http|bindgen|http-bindgen|kernel|utils)/) {
        return
    }
    n = split(text, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (tolower(lines[k]) ~ /(^|[^a-z])(permission|permit(s|ted)?|approv(al|e|es|ed)|consent|authori[sz](e|es|ed|ation))([^a-z]|$)|허가|허락|승인/) {
            report(block_start + k - 1, "sanctuary-text", "the sanctuary takes the permanent self-fix rule (nine conditions, zero permission requests); this text ties it to permission")
        }
    }
}

function sanctuary_line(text) {
    if (block_lines == 0) {
        block_start = FNR
    }
    block_text = block_text (block_lines ? "\n" : "") text
    block_lines++
}

# The first string literal of `text` after column `at`.
function literal_after(text, at) {
    text = substr(text, at)
    if (match(text, /"[^"]*"|'[^']*'/)) {
        return substr(text, RSTART + 1, RLENGTH - 2)
    }
    return ""
}

# A shell word with the variables this file assigned expanded.
function expand(word,    k, name, rest, out) {
    for (k = 0; k < 4 && word ~ /\$/; k++) {
        out = ""
        rest = word
        while (match(rest, /\$\{[A-Za-z_][A-Za-z0-9_]*\}|\$[A-Za-z_][A-Za-z0-9_]*/)) {
            name = substr(rest, RSTART, RLENGTH)
            gsub(/[${}]/, "", name)
            out = out substr(rest, 1, RSTART - 1) (name in VARS ? VARS[name] : "${" name "}")
            rest = substr(rest, RSTART + RLENGTH)
        }
        word = out rest
    }
    return word
}

# Whether a write target is a PCI control file of sysfs.
function control_target(target,    last) {
    target = expand(target)
    gsub(/["']/, "", target)
    last = target
    sub(/.*\//, "", last)
    if (last !~ "^(" control_files ")$") {
        return 0
    }
    return target ~ /^\/sys\/bus\/pci\// || last ~ /^(bind|unbind|driver_override|new_id|remove_id|sriov_numvfs|rescan)$/
}

function hardware_report(line, what) {
    report(line, "hardware-control", sprintf("%s; every hardware control goes through contrib/polylogy-*", what))
}

{
    line = $0
    if (file_lang == "just" && lex_quote == "" && lex_heredoc == "") {
        lang = (line ~ /^[ \t]+[^ \t]/) ? "shell" : "just"
    }
    lex(line)
    code = LEX_CODE
    lower = tolower(line)

    # Comment blocks and Markdown paragraphs about the sanctuary.
    if (sanctuary) {
        if (markdown) {
            if (line ~ /^[ \t]*(```|~~~)/) {
                fence = !fence
                sanctuary_block()
            } else if (fence || line ~ /^[ \t]*$/) {
                sanctuary_block()
            } else {
                sanctuary_line(line)
            }
        } else if (LEX_COMMENT != "" && code ~ /^[ \t]*$/) {
            sanctuary_line(LEX_COMMENT)
        } else {
            sanctuary_block()
            if (LEX_COMMENT != "") {
                sanctuary_line(LEX_COMMENT)
                sanctuary_block()
            }
            if (LEX_STRINGS ~ /[A-Za-z]/) {
                sanctuary_line(LEX_STRINGS)
                sanctuary_block()
            }
        }
    }

    # GPUs live on the NPU node.
    if (gpu && (markdown && !fence || LEX_COMMENT != "")) {
        text = tolower(markdown ? prose(line) : LEX_COMMENT)
        if (text ~ /gpu/ && match(text, /(^|[^a-z])no (nvidia |cuda )?gpus?([^a-z]|$)|(^|[^a-z])gpus? (is |are )?(absent|missing|unavailable)|gpu(가|는|이)? ?없/)) {
            report(FNR, "gpu-node", "GPUs live on the NPU node; the text names the GPU path there")
        }
    }

    # Python guests take their settings as arguments.
    if (python_env && code ~ /environ|getenv/ && match(code, /(^|[^A-Za-z0-9_.])(os\.)?(environb?|getenvb?)([^A-Za-z0-9_]|$)/)) {
        name = literal_after(line, RSTART)
        if (code ~ /^[ \t]*(from|import)[ \t]/) {
            # An import names the reader, which reports where it reads.
        } else if (!(openai_lib && name ~ /^OPENAI_(API_KEY|BASE_URL)$/)) {
            report(FNR, "python-env", sprintf("environment read \"%s\"; a Python guest takes its settings as arguments", name))
        }
    }

    # Cluster names live in configuration.
    if (cluster && lower ~ /mobilex/) {
        text = lower
        while (match(text, /(^|[^a-z0-9_.-])mobilex([^a-z0-9_.-]|$)/)) {
            report(FNR, "cluster-name", "cluster names live in configuration; code names zero clusters")
            break
        }
    }

    # Every NPU card serves runs, chosen by polylogy availability; a chassis
    # power cycle of a script runs under the hardware lock once the card's
    # polylogy lease leaves it vanished.
    if (cards && !bench && lang != "rust") {
        text = code " " LEX_STRINGS
        if (tolower(text) ~ /npu-hw\.lock/) {
            power_lock = 1
        }
        if (tolower(text) ~ /chassis[ \t"',]+power[ \t"',]+(cycle|reset)|ipm[i]tool.*power[ \t"',]+(cycle|reset)/) {
            power_lines = power_lines " " FNR
        }
    }

    # The toolchain follows the nightly channel.
    if (toolchain && match(line, /^[ \t]*channel[ \t]*=[ \t]*"[^"]*"/)) {
        value = substr(line, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", value)
        sub(/"$/, "", value)
        if (value != "nightly") {
            report(FNR, "toolchain-pin", sprintf("channel \"%s\"; the toolchain follows channel = \"nightly\"", value))
        }
    }
    if (pin && line ~ /nightly-(19|20)[0-9][0-9]-[01][0-9]-[0-3][0-9]/) {
        report(FNR, "toolchain-pin", "a dated nightly; the toolchain follows the upgraded nightly with zero date pins")
    }

    # x.py runs from its rust source root, so its build tree lands in
    # `<root>/build` on the build disk: the script changes into the
    # directory of the x.py it runs.
    if (xpy && (code ~ /[^ \t]/ || LEX_STRINGS ~ /[^ \t]/)) {
        rest = line
        while (match(rest, /(^|[;&|(][ \t]*|[ \t])(cd|pushd)[ \t]+["']?[^ \t;&|)"']+/)) {
            target = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            sub(/^.*(cd|pushd)[ \t]+["']?/, "", target)
            sub(/\/+$/, "", target)
            CD_DIRS[target] = 1
        }
        if (match(line, /(^|[;&|(][ \t]*|(python[0-9.]*|exec|timeout[ \t]+[0-9]+[a-z]*)[ \t]+)["']?[A-Za-z0-9_${}.\/-]*\/x\.py["']?([ \t;&|)]|$)/)) {
            target = substr(line, RSTART, RLENGTH)
            sub(/\/x\.py.*$/, "", target)
            sub(/^.*[ \t;&|("']/, "", target)
            if (target != "." && target != "" && !(target in CD_DIRS)) {
                report(FNR, "build-disk", sprintf("x.py runs from its rust source root: the script changes into %s first, so the build lands in %s/build", target, target))
            }
        }
    }

    # Documents of other formats hold present-tense knowledge as well.
    if (diary) {
        scan(line, FNR, "diary-file", "date", "date", "documents hold present-tense knowledge")
        scan(line, FNR, "diary-file", "stamp", "timestamp", "documents name a run by its kind, `<kind>-*`")
        text = tolower(prose(line))
        gsub(/as (it|they) (was|were)|round[ -](trip|robin)/, " ", text)

        # Names joined by `-` or `_` stay outside the prose.
        gsub(/[a-z0-9]+([-_][a-z0-9]+)+/, " ", text)
        scan(text, FNR, "diary-file", "time", "time word", "documents hold present-tense knowledge")
        scan(text, FNR, "diary-file", "diary", "diary form", "documents state what holds in the present tense")
        scan(text, FNR, "diary-file", "section", "change section", "documents hold present-tense knowledge")
    }

    # The hook open lists hold entries during their one edit or removal.
    if (open_list && line ~ /[^ \t]/) {
        report(FNR, "open-list", sprintf("\"%s\" stays listed only during its one edit or removal", line))
    }

    # Node work goes through the NPU runner's experiment command.
    if (node) {
        text = code " " LEX_STRINGS
        if (text ~ /furiosa-npu-sandbox/) {
            report(FNR, "node-measurement", "node measurements run through the NPU runner's experiment command; this script reaches the node")
        }
        if (code ~ /(^|[ \t;&|(]|sudo[ \t]+)ipmitool([ \t]|$)/ || LEX_STRINGS ~ /(^|[ \t])ipmitool([ \t]|$)/) {
            report(FNR, "node-measurement", "node measurements run through the NPU runner's experiment command; this script drives the node's IPMI")
        }
        if (text ~ /furiosa-llm[ \t"',]+serve/) {
            report(FNR, "node-measurement", "node measurements run through the NPU runner's experiment command; this script serves furiosa-llm")
        }
        if (text ~ /vfio/) {
            node_vfio = node_vfio " " FNR
        }
        if (lower ~ /furiosa|rngd|npu/) {
            node_npu = 1
        }
    }
    if (bench_script) {
        text = code " " LEX_STRINGS
        if (!bench_line && text ~ /furiosa-npu-sandbox/) {
            bench_line = FNR
        }
        if (text ~ /wasm-direct-example-furiosa-npu-driver-rngd/ && text ~ /(^|[^A-Za-z0-9_-])experiment([^A-Za-z0-9_-]|$)/) {
            bench_runner = 1
        }
    }

    # Hardware control goes through contrib/polylogy-*.
    if (hardware) {
        if (lang == "rust") {
            if (statement_line || code ~ /fs::write|File::create|\.open[ \t]*\(|read_dir[ \t]*\(|Command::new|Path::new|PathBuf::from/) {
                if (!statement_line) {
                    statement_line = FNR
                    statement = ""
                }
                statement = statement " " line
                depth_copy = statement
                open = gsub(/\(/, "", depth_copy)
                depth_copy = statement
                open -= gsub(/\)/, "", depth_copy)
                if (open <= 0 || index(code, ";")) {
                    if (statement ~ /read_dir[ \t]*\([ \t]*"\/sys\/bus\/pci\/devices\/?"/) {
                        hardware_report(statement_line, "host card enumeration through /sys/bus/pci/devices")
                    }
                    if (statement ~ /(fs::write|File::create)[ \t]*\(/ && (statement ~ /(fs::write|File::create)[ \t]*\([^;]*"\/sys\/bus\/pci\// || statement ~ "(fs::write|File::create)[ \t]*\\([^;]*[\"/](" control_files ")\"")) {
                        hardware_report(statement_line, "a write to a PCI control file of sysfs")
                    }
                    if (statement ~ "Command::new[ \t]*\\([ \t]*\"((/usr)?/s?bin/)?(" module_tools ")\"" || statement ~ "\"(/usr)?/s?bin/(" module_tools ")\"") {
                        hardware_report(statement_line, "a module, PCI or IPMI tool run")
                    }
                    statement_line = 0
                    statement = ""
                }
            }
        } else if (lang == "shell" || lang == "just") {
            # Variables this file assigns, for the write targets below.
            if (match(code, /^[ \t]*(local[ \t]+|export[ \t]+|readonly[ \t]+)?[A-Za-z_][A-Za-z0-9_]*=/)) {
                name = substr(line, RSTART, RLENGTH)
                value = substr(line, RSTART + RLENGTH)
                sub(/^[ \t]*(local[ \t]+|export[ \t]+|readonly[ \t]+)?/, "", name)
                sub(/=$/, "", name)
                if (value ~ /^"\$\((realpath|readlink)[ \t]/ && match(value, /"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?\/[^"]*\/driver/)) {
                    value = "/sys/bus/pci/drivers/${" name "}"
                }
                sub(/[ \t]+#.*$/, "", value)
                gsub(/^["']|["']$/, "", value)
                VARS[name] = value
            }
            if (code ~ "(^|[;&|(]|sudo|then|do|else)[ \t]*(sudo[ \t]+(-[A-Za-z]+[ \t]+)*)?(" module_tools ")([ \t]|$)") {
                hardware_report(FNR, "a module, PCI or IPMI tool run")
            }
            rest = line
            while (match(rest, /(>>?|(^|[ \t|])tee([ \t]+-[A-Za-z]+)*)[ \t]*("[^"]*"|'[^']*'|[^ \t;&|)]+)/)) {
                target = substr(rest, RSTART, RLENGTH)
                rest = substr(rest, RSTART + RLENGTH)
                sub(/^(>>?|[ \t|]*tee([ \t]+-[A-Za-z]+)*)[ \t]*/, "", target)
                if (control_target(target)) {
                    hardware_report(FNR, "a write to a PCI control file of sysfs")
                    break
                }
            }
        } else if (lang == "python") {
            if (LEX_STRINGS ~ /\/sys\/bus\/pci\// && code ~ /open[ \t]*\(|write_(text|bytes)|\.write[ \t]*\(/ && line ~ "[\"']/sys/bus/pci/[^\"']*/(" control_files ")[\"']") {
                hardware_report(FNR, "a write to a PCI control file of sysfs")
            }
            if (line ~ "[\\[(,][ \t]*[\"']((/usr)?/s?bin/)?(" module_tools ")[\"' ]" || line ~ "[\"']sudo[\"'],[ \t]*[\"']((/usr)?/s?bin/)?(" module_tools ")[\"']") {
                hardware_report(FNR, "a module, PCI or IPMI tool run")
            }
        }
    }
}

ENDFILE {
    sanctuary_block()
    if (power_lines != "" && !power_lock) {
        n = split(power_lines, parts, " ")
        for (k = 1; k <= n; k++) {
            if (parts[k] != "") {
                report(parts[k], "npu-cards", "a chassis power cycle runs under /mnt/build/npu-hw.lock, after the card's polylogy lease")
            }
        }
    }
    if (node && node_npu && node_vfio != "") {
        n = split(node_vfio, parts, " ")
        for (k = 1; k <= n; k++) {
            if (parts[k] != "") {
                report(parts[k], "node-measurement", "node measurements run through the NPU runner's experiment command; this script hands NPU functions to VFIO")
            }
        }
    }
    if (bench_script && bench_line && !bench_runner) {
        report(bench_line, "node-measurement", "node measurements run through the NPU runner's experiment command with arguments alone; this script drives the node itself")
    }
}
AWK

# NPU document sizes from `wc -l -c` (`doc-size`).
read -r -d '' awk_text_size <<'AWK'
# `wc -l -c` records of the NPU documents: knowledge files within 200 lines
# and 16384 bytes, index and README files within 40 lines and 3200 bytes,
# and the Markdown of the NPU crates inside the documents directory.
match($0, /^[ \t]*[0-9]+[ \t]+[0-9]+[ \t]+\//) {
    lines = $1
    size = $2
    rel = relpath(substr($0, RLENGTH))
    base = rel
    sub(/.*\//, "", base)
    if (rel !~ /^contrib\/polytime-machine-npu\/docs\/furiosa\/rngd\//) {
        report(0, "doc-size", "NPU documents live in contrib/polytime-machine-npu/docs/furiosa/rngd")
    } else if (base ~ /_INDEX\.md$|^README\.md$/) {
        if (lines > 40 || size > 3200) {
            report(0, "doc-size", sprintf("%d lines and %d bytes; an index or README file stays within 40 lines and 3200 bytes", lines, size))
        }
    } else if (lines > 200 || size > 16384) {
        report(0, "doc-size", sprintf("%d lines and %d bytes; a knowledge file stays within 200 lines and 16384 bytes", lines, size))
    }
}
AWK

# Git storage of the root repository and the 3rd forks (`agents-file`, and
# the file lists and added lines of `third-secret` and `third-word`).
read -r -d '' awk_text_git <<'AWK'
# Git storage read directly, byte-wise under the C locale: the index, loose
# objects and pack files, each object inflated through zlib (`gzip` reads
# the deflate stream behind a gzip header and stops at its end). `mode`
# picks the task:
#
# - `files`: the regular files of the index `index_file`, one per line.
# - `agents`: the root `AGENTS.md` against the blob of its index entry.
# - `walk`: every file the commit at `HEAD` changes against its first
#   parent, as `<path>\t<blob>\t<parent blob>` records; vendored packages
#   keep their upstream text.
# - `blobs`: the text files of the walk records in file `list`, as
#   `<path>\t<copy>\t<added line numbers>` records; the copy of each blob
#   lands in `out`.
BEGIN {
    RS = "^$"
    NUL = sprintf("%c", 0)
    for (byte = 0; byte < 256; byte++) {
        ORD[sprintf("%c", byte)] = byte
        HEX[sprintf("%c", byte)] = sprintf("%02x", byte)
    }
    TYPES[1] = "commit"
    TYPES[2] = "tree"
    TYPES[3] = "blob"
    TYPES[4] = "tag"
    npacks = split(packs, PACK_INDEX, "\n")
    for (k = 1; k <= npacks; k++) {
        PACK_DATA[k] = PACK_INDEX[k]
        sub(/\.idx$/, ".pack", PACK_DATA[k])
    }
}

function quote(text) {
    gsub(/'/, "'\\''", text)
    return "'" text "'"
}

function be32(data, at) {
    return ORD[substr(data, at, 1)] * 16777216 + ORD[substr(data, at + 1, 1)] * 65536 + ORD[substr(data, at + 2, 1)] * 256 + ORD[substr(data, at + 3, 1)]
}

function hexof(data, at, count,    k, out) {
    out = ""
    for (k = 0; k < count; k++) {
        out = out HEX[substr(data, at + k, 1)]
    }
    return out
}

# Output of shell command `cmd`, read whole.
function run(cmd,    data) {
    data = ""
    cmd | getline data
    close(cmd)
    return data
}

# `count` bytes of `path` from byte `offset` on.
function bytes(path, offset, count) {
    return run(sprintf("dd if=%s bs=65536 iflag=skip_bytes,count_bytes skip=%d count=%d status=none", quote(path), offset, count))
}

# The zlib stream at byte `offset` of `path`, inflated; `limit` bounds the
# compressed bytes it spans, and a negative `limit` reads to the end.
function inflate(path, offset, limit) {
    return run(sprintf("{ printf '\\037\\213\\010\\000\\000\\000\\000\\000\\000\\003'; dd if=%s bs=65536 iflag=skip_bytes%s skip=%d%s status=none; } | gzip -dc 2>/dev/null", quote(path), limit < 0 ? "" : ",count_bytes", offset + 2, limit < 0 ? "" : " count=" limit))
}

# Object `id`: its content, with its type in OTYPE.
function object(id,    path, data, cut, k, at) {
    if (id in CACHE) {
        OTYPE = CACHE_TYPE[id]
        return CACHE[id]
    }
    OTYPE = ""
    path = gitdir "/objects/" substr(id, 1, 2) "/" substr(id, 3)
    if ((getline data < path) >= 0) {
        close(path)
        data = inflate(path, 0, -1)
        cut = index(data, NUL)
        OTYPE = substr(data, 1, index(data, " ") - 1)
        data = substr(data, cut + 1)
    } else {
        for (k = 1; k <= npacks; k++) {
            at = pack_find(k, id)
            if (at >= 0) {
                data = pack_object(k, at)
                break
            }
        }
    }
    if (OTYPE == "commit" || OTYPE == "tree") {
        CACHE[id] = data
        CACHE_TYPE[id] = OTYPE
    }
    return data
}

# Fan-out table of pack index `k`.
function pack_open(k,    fan, b) {
    if (k in PACK_COUNT) {
        return
    }
    fan = bytes(PACK_INDEX[k], 8, 1024)
    for (b = 0; b < 256; b++) {
        PACK_FAN[k, b] = be32(fan, b * 4 + 1)
    }
    PACK_COUNT[k] = PACK_FAN[k, 255]
}

# Pack offset of object `id` in pack `k`, or -1; the names and offsets of
# one fan-out bucket are read once.
function pack_find(k, id,    b, lo, hi, key, l, h, m, name, off, big) {
    pack_open(k)
    b = strtonum("0x" substr(id, 1, 2))
    lo = b ? PACK_FAN[k, b - 1] : 0
    hi = PACK_FAN[k, b]
    if (hi <= lo) {
        return -1
    }
    key = k SUBSEP b
    if (!(key in BUCKET_NAMES)) {
        BUCKET_NAMES[key] = bytes(PACK_INDEX[k], 1032 + lo * 20, (hi - lo) * 20)
        BUCKET_OFFSETS[key] = bytes(PACK_INDEX[k], 1032 + PACK_COUNT[k] * 24 + lo * 4, (hi - lo) * 4)
    }
    l = 0
    h = hi - lo - 1
    while (l <= h) {
        m = int((l + h) / 2)
        name = hexof(BUCKET_NAMES[key], m * 20 + 1, 20)
        if (name == id) {
            off = be32(BUCKET_OFFSETS[key], m * 4 + 1)
            if (off >= 2147483648) {
                big = bytes(PACK_INDEX[k], 1032 + PACK_COUNT[k] * 28 + (off - 2147483648) * 8, 8)
                off = be32(big, 1) * 4294967296 + be32(big, 5)
            }
            return off
        }
        if (name < id) {
            l = m + 1
        } else {
            h = m - 1
        }
    }
    return -1
}

# The object at offset `at` of pack `k`, its deltas applied, with its type
# in OTYPE; delta bases stay cached by offset.
function pack_object(k, at,    key, head, n, c, type, size, shift, ofs, base, base_type, data) {
    key = k SUBSEP at
    if (key in BASE) {
        OTYPE = BASE_TYPE[key]
        return BASE[key]
    }
    head = bytes(PACK_DATA[k], at, 32)
    n = 1
    c = ORD[substr(head, n++, 1)]
    type = and(rshift(c, 4), 7)
    size = and(c, 15)
    shift = 4
    while (c >= 128) {
        c = ORD[substr(head, n++, 1)]
        size += and(c, 127) * 2 ^ shift
        shift += 7
    }
    base_type = ""
    if (type == 6) {
        c = ORD[substr(head, n++, 1)]
        ofs = and(c, 127)
        while (c >= 128) {
            c = ORD[substr(head, n++, 1)]
            ofs = (ofs + 1) * 128 + and(c, 127)
        }
        base = pack_object(k, at - ofs)
        base_type = OTYPE
    } else if (type == 7) {
        base = object(hexof(head, n, 20))
        base_type = OTYPE
        n += 20
    }
    data = inflate(PACK_DATA[k], at + n - 1, size + int(size / 1024) + 64)
    if (base_type != "") {
        data = patch(base, data)
        OTYPE = base_type
    } else {
        OTYPE = TYPES[type]
    }
    BASE[key] = data
    BASE_TYPE[key] = OTYPE
    return data
}

# Applies delta `delta` to `base`.
function patch(base, delta,    pos, len, c, off, size, out) {
    pos = 1
    len = length(delta)
    do {
        c = ORD[substr(delta, pos++, 1)]
    } while (c >= 128)
    do {
        c = ORD[substr(delta, pos++, 1)]
    } while (c >= 128)
    out = ""
    while (pos <= len) {
        c = ORD[substr(delta, pos++, 1)]
        if (c >= 128) {
            off = 0
            size = 0
            if (and(c, 1)) off += ORD[substr(delta, pos++, 1)]
            if (and(c, 2)) off += ORD[substr(delta, pos++, 1)] * 256
            if (and(c, 4)) off += ORD[substr(delta, pos++, 1)] * 65536
            if (and(c, 8)) off += ORD[substr(delta, pos++, 1)] * 16777216
            if (and(c, 16)) size += ORD[substr(delta, pos++, 1)]
            if (and(c, 32)) size += ORD[substr(delta, pos++, 1)] * 256
            if (and(c, 64)) size += ORD[substr(delta, pos++, 1)] * 65536
            out = out substr(base, off + 1, size ? size : 65536)
        } else if (c > 0) {
            out = out substr(delta, pos, c)
            pos += c
        }
    }
    return out
}

# Entries of index file `path` into IMODE[name] and IID[name], with the
# names in INAME[1..]; returns their count.
function index_read(path,    data, version, count, at, e, flags, len, n, strip, c, name, prev) {
    data = ""
    getline data < path
    close(path)
    if (substr(data, 1, 4) != "DIRC") {
        return 0
    }
    version = be32(data, 5)
    count = be32(data, 9)
    at = 13
    prev = ""
    for (e = 1; e <= count; e++) {
        flags = ORD[substr(data, at + 60, 1)] * 256 + ORD[substr(data, at + 61, 1)]
        n = at + 62
        if (version >= 3 && and(flags, 16384)) {
            n += 2
        }
        if (version >= 4) {
            c = ORD[substr(data, n++, 1)]
            strip = and(c, 127)
            while (c >= 128) {
                c = ORD[substr(data, n++, 1)]
                strip = (strip + 1) * 128 + and(c, 127)
            }
            len = index(substr(data, n), NUL) - 1
            name = substr(prev, 1, length(prev) - strip) substr(data, n, len)
            next_at = n + len + 1
        } else {
            len = and(flags, 4095)
            if (len == 4095) {
                len = index(substr(data, n), NUL) - 1
            }
            name = substr(data, n, len)
            next_at = at + int((n - at + len + 8) / 8) * 8
        }
        IMODE[name] = be32(data, at + 24)
        IID[name] = hexof(data, at + 40, 20)
        INAME[e] = name
        prev = name
        at = next_at
    }
    return count
}

# Entries of tree `id` into `mode[name]` and `ids[name]`, the names in
# order into `names[1..]`; returns their count.
function tree_read(id, mode, ids, names,    data, len, at, nul, space, n, entry) {
    delete mode
    delete ids
    delete names
    if (id == "") {
        return 0
    }
    data = object(id)
    len = length(data)
    at = 1
    n = 0
    while (at <= len) {
        entry = substr(data, at, 512)
        nul = index(entry, NUL)
        space = index(entry, " ")
        n++
        names[n] = substr(entry, space + 1, nul - space - 1)
        mode[names[n]] = substr(entry, 1, space - 1)
        ids[names[n]] = hexof(data, at + nul, 20)
        at += nul + 20
    }
    return n
}

# The changed files below trees `head` and `parent`, and the files the
# commit removes as `<path>\t\t<parent blob>` records; vendored packages keep
# their upstream text.
function walk(head, parent, prefix,    hmode, hids, names, pmode, pids, pnames, n, m, k, name) {
    n = tree_read(head, hmode, hids, names)
    m = tree_read(parent, pmode, pids, pnames)
    for (k = 1; k <= n; k++) {
        name = names[k]
        if (name in pids && pids[name] == hids[name]) {
            continue
        }
        if (hmode[name] == "40000" && name !~ /^vendor(-.*)?$/) {
            walk(hids[name], pmode[name] == "40000" ? pids[name] : "", prefix name "/")
        } else if (hmode[name] ~ /^100(644|755)$/) {
            printf "%s\t%s\t%s\n", prefix name, hids[name], pmode[name] ~ /^100(644|755)$/ ? pids[name] : ""
        }
    }
    for (k = 1; k <= m; k++) {
        name = pnames[k]
        if (name in hids) {
            continue
        }
        if (pmode[name] == "40000" && name !~ /^vendor(-.*)?$/) {
            walk("", pids[name], prefix name "/")
        } else if (pmode[name] ~ /^100(644|755)$/) {
            printf "%s\t\t%s\n", prefix name, pids[name]
        }
    }
}

# The blob a new file moves from: the removed file of `removed` sharing the
# most lines with `data`, half of its lines at least.
function moved_from(data,    lines, n, k, best, best_count, count, listing, record, old, olds, m, j, own, hit) {
    if (!REMOVED_READ) {
        REMOVED_READ = 1
        listing = ""
        if (removed != "") {
            getline listing < removed
            close(removed)
        }
        REMOVED_COUNT = split(listing, REMOVED_RECORDS, "\n")
    }
    n = split(data, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (lines[k] ~ /[^ \t]/) {
            own[lines[k]] = 1
        }
    }
    best = ""
    best_count = 0
    for (k = 1; k <= REMOVED_COUNT; k++) {
        if (split(REMOVED_RECORDS[k], record, "\t") < 3 || record[3] == "") {
            continue
        }
        old = object(record[3])
        m = split(old, olds, "\n")
        count = 0
        delete hit
        for (j = 1; j <= m; j++) {
            if ((olds[j] in own) && !(olds[j] in hit)) {
                hit[olds[j]] = 1
                count++
            }
        }
        if (count > best_count) {
            best = record[3]
            best_count = count
        }
    }
    return best_count > 0 && best_count * 2 >= length(own) ? best : ""
}

# One changed file: its lines absent from the parent blob, or from the blob
# a moved file leaves; the parent text lands beside the copy, in
# `<out>.base`.
function changed(path, id, parent_id,    data, old, n, k, lines, seen, added, copy, base, folder) {
    data = object(id)
    if (index(substr(data, 1, 8192), NUL)) {
        return
    }
    if (parent_id == "") {
        parent_id = moved_from(data)
    }
    old = ""
    if (parent_id != "") {
        old = object(parent_id)
        n = split(old, lines, "\n")
        for (k = 1; k <= n; k++) {
            seen[lines[k]] = 1
        }
    }
    n = split(data, lines, "\n")
    added = ""
    for (k = 1; k <= n; k++) {
        if (!(lines[k] in seen) && !(k == n && lines[k] == "")) {
            added = added (added == "" ? "" : ",") k
        }
    }
    if (added == "") {
        return
    }
    copy = out "/" path
    folder = copy
    sub(/\/[^\/]*$/, "", folder)
    if (!(folder in FOLDERS)) {
        system("mkdir -p " quote(folder))
        FOLDERS[folder] = 1
    }
    printf "%s", data > copy
    close(copy)
    base = ""
    if (parent_id != "") {
        base = out ".base/" path
        folder = base
        sub(/\/[^\/]*$/, "", folder)
        if (!(folder in FOLDERS)) {
            system("mkdir -p " quote(folder))
            FOLDERS[folder] = 1
        }
        printf "%s", old > base
        close(base)
    }
    printf "%s\t%s\t%s\t%s\n", path, copy, added, base
}

# The commit a ref names, through loose refs and `packed-refs`.
function resolve(ref,    data, line, n, k, lines) {
    data = ""
    if ((getline data < (gitdir "/" ref)) >= 0) {
        close(gitdir "/" ref)
        sub(/[ \t\r\n]+$/, "", data)
        if (data ~ /^ref: /) {
            return resolve(substr(data, 6))
        }
        return data
    }
    data = ""
    getline data < (gitdir "/packed-refs")
    close(gitdir "/packed-refs")
    n = split(data, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (substr(lines[k], 42) == ref) {
            return substr(lines[k], 1, 40)
        }
    }
    return ""
}

function field(data, name,    at) {
    if (match(data, "(^|\n)" name " [0-9a-f]+")) {
        at = substr(data, RSTART, RLENGTH)
        sub(/^\n?[a-z]+ /, "", at)
        return at
    }
    return ""
}

BEGIN {
    if (mode == "files") {
        n = index_read(index_file)
        for (k = 1; k <= n; k++) {
            if (and(IMODE[INAME[k]], 61440) == 32768) {
                print INAME[k]
            }
        }
    } else if (mode == "agents") {
        rel = "AGENTS.md"
        if (index_read(gitdir "/index") && "AGENTS.md" in IID) {
            blob = object(IID["AGENTS.md"])
            text = ""
            getline text < (root "/AGENTS.md")
            close(root "/AGENTS.md")
            if (OTYPE != "blob" || blob != text) {
                report(1, "agents-file", "AGENTS.md holds the user's words exactly as the blob of its index entry")
            }
        }
    } else if (mode == "walk") {
        commit = object(resolve("HEAD"))
        parent = field(commit, "parent")
        walk(field(commit, "tree"), parent == "" ? "" : field(object(parent), "tree"), "")
    } else if (mode == "blobs") {
        data = ""
        getline data < list
        close(list)
        n = split(data, records, "\n")
        for (k = 1; k <= n; k++) {
            if (split(records[k], entry, "\t") >= 2 && entry[2] != "") {
                changed(entry[1], entry[2], entry[3])
            }
        }
    }

    # The task reads its files itself.
    exit
}
AWK

# Sensitive data in the tracked files of a fork (`third-secret`).
read -r -d '' awk_text_secret <<'AWK'
# Sensitive data in the tracked files of a public fork, from `grep -n -H -Z`
# records `<path>\0<line>:<text>`: the NPU node's host name, IPMI command
# lines with their password, the node IPMI password itself (a quoted token
# of `secret_length` bytes whose s[h]a256 reads `secret_sum`), addresses of
# the 10.33 network, paths of this machine, the user's address and GitHub
# tokens. Each report names the kind of data and leaves the data out.
BEGIN {
    NUL = sprintf("%c", 0)
    split("428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2", words, " ")
    for (k = 1; k <= 64; k++) {
        ROUND[k - 1] = strtonum("0x" words[k])
    }
    split("6a09e667 bb67ae85 3c6ef372 a54ff53a 510e527f 9b05688c 1f83d9ab 5be0cd19", words, " ")
    for (k = 1; k <= 8; k++) {
        INITIAL[k - 1] = strtonum("0x" words[k])
    }
    for (byte = 0; byte < 256; byte++) {
        BYTE[sprintf("%c", byte)] = byte
    }
    token = "\"[^\"[:space:]]{" secret_length "}\"|'[^'[:space:]]{" secret_length "}'"
}

# S[H]A-256 of a byte string in hex (FIPS 180-4), rotations in arithmetic so
# every value stays an exact double.
function sum256(text,    M, bits, k, block, t, w, a, b, c, d, e, f, g, h, x, y, s0, s1, ch, maj, t1, t2, hs, out) {
    M = 4294967296
    bits = length(text) * 8
    text = text sprintf("%c", 128)
    while (length(text) % 64 != 56) {
        text = text NUL
    }
    for (k = 7; k >= 0; k--) {
        text = text sprintf("%c", int(bits / 2 ^ (k * 8)) % 256)
    }
    for (k = 0; k < 8; k++) {
        hs[k] = INITIAL[k]
    }
    for (block = 0; block < length(text); block += 64) {
        for (t = 0; t < 16; t++) {
            w[t] = BYTE[substr(text, block + t * 4 + 1, 1)] * 16777216 + BYTE[substr(text, block + t * 4 + 2, 1)] * 65536 + BYTE[substr(text, block + t * 4 + 3, 1)] * 256 + BYTE[substr(text, block + t * 4 + 4, 1)]
        }
        for (t = 16; t < 64; t++) {
            x = w[t - 15]
            y = w[t - 2]
            s0 = xor(int(x / 128) + (x % 128) * 33554432, int(x / 262144) + (x % 262144) * 16384, int(x / 8))
            s1 = xor(int(y / 131072) + (y % 131072) * 32768, int(y / 524288) + (y % 524288) * 8192, int(y / 1024))
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) % M
        }
        a = hs[0]
        b = hs[1]
        c = hs[2]
        d = hs[3]
        e = hs[4]
        f = hs[5]
        g = hs[6]
        h = hs[7]
        for (t = 0; t < 64; t++) {
            s1 = xor(int(e / 64) + (e % 64) * 67108864, int(e / 2048) + (e % 2048) * 2097152, int(e / 33554432) + (e % 33554432) * 128)
            ch = xor(and(e, f), and(4294967295 - e, g))
            t1 = (h + s1 + ch + ROUND[t] + w[t]) % M
            s0 = xor(int(a / 4) + (a % 4) * 1073741824, int(a / 8192) + (a % 8192) * 524288, int(a / 4194304) + (a % 4194304) * 1024)
            maj = xor(and(a, b), and(a, c), and(b, c))
            t2 = (s0 + maj) % M
            h = g
            g = f
            f = e
            e = (d + t1) % M
            d = c
            c = b
            b = a
            a = (t1 + t2) % M
        }
        hs[0] = (hs[0] + a) % M
        hs[1] = (hs[1] + b) % M
        hs[2] = (hs[2] + c) % M
        hs[3] = (hs[3] + d) % M
        hs[4] = (hs[4] + e) % M
        hs[5] = (hs[5] + f) % M
        hs[6] = (hs[6] + g) % M
        hs[7] = (hs[7] + h) % M
    }
    out = ""
    for (k = 0; k < 8; k++) {
        out = out sprintf("%08x", hs[k])
    }
    return out
}

function secret_report(what) {
    report(line, "third-secret", sprintf("%s; a public fork carries zero sensitive data", what))
}

{
    at = index($0, NUL)
    if (!at) {
        next
    }
    rel = relpath(substr($0, 1, at - 1))
    text = substr($0, at + 1)
    line = substr(text, 1, index(text, ":") - 1) + 0
    text = substr(text, index(text, ":") + 1)
    if (text ~ /furiosa-npu-s[a]ndbox/) {
        secret_report("the NPU node's host name")
    }
    if (text ~ /ipm[i]tool/ && text ~ /(^|[ \t])-P([ \t"'=]|$)/) {
        secret_report("an IPMI command line with its password")
    }
    if (text ~ /(^|[^0-9.])10\.33\.[0-9]+\.[0-9]+/) {
        secret_report("an address of the 10.33 network")
    }
    if (index(text, "/home/h/")) {
        secret_report("a home directory path of this machine")
    }
    if (index(text, "/mnt/build/connected-data-lake")) {
        secret_report("a build directory path of this machine")
    }
    if (index(text, "ho.kim.p3@")) {
        secret_report("the user's e-mail address")
    }
    if (text ~ /gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}/) {
        secret_report("a GitHub token")
    }
    rest = text
    while (match(rest, token)) {
        found = substr(rest, RSTART + 1, RLENGTH - 2)
        rest = substr(rest, RSTART + RLENGTH)
        if (!(found in SUMS)) {
            SUMS[found] = sum256(found)
        }
        if (SUMS[found] == secret_sum) {
            secret_report("the node IPMI password")
        }
    }
}
AWK

# The forms over the lines a fork commit adds (`third-word`).
read -r -d '' awk_text_third <<'AWK'
# The lines one 3rd commit adds, read through the cleanup forms: records
# `<path>\t<copy>\t<line numbers>\t<parent copy>` name each changed file of
# repository `repo`, the copy of its blob, its added lines and the copy of
# the blob it changes. The words and comments of the parent stay upstream's:
# a line the commit changes answers for its own words alone.
function third_report(line, form, label, text) {
    report(line, "third-word", sprintf("%s: %s \"%s\"", form, label, text))
}

# The names and words of `text` that the parent blob spells, blanked.
function third_own(text,    out, rest, token) {
    if (!BASE_SIZE) {
        return text
    }
    out = ""
    rest = text
    while (match(rest, /[A-Za-z_][A-Za-z0-9_-]*/)) {
        token = substr(rest, RSTART, RLENGTH)
        out = out substr(rest, 1, RSTART - 1) ((token in BASE_TOKEN) ? " " : token)
        rest = substr(rest, RSTART + RLENGTH)
    }
    return out rest
}

# A comment the parent blob already carries, reflowed or moved: its words
# run in the parent's text with the comment marks and line breaks dropped.
function third_upstream(comment,    text) {
    text = comment
    gsub(/^[ \t\/!*#-]+|[ \t]+$/, "", text)
    gsub(/[ \t]+/, " ", text)
    return BASE_SIZE && text != "" && index(BASE_FLAT, text) > 0
}

# The r[e]fus family; the errno names keep their spelling.
function third_arrogant(text, line,    n, k, words, gaps, word, seen) {
    if (text !~ /[Rr][Ee][Ff][Uu][Ss]/) {
        return
    }
    n = patsplit(text, words, /[[:alnum:]_]*[Rr][Ee][Ff][Uu][Ss][[:alnum:]_]*/, gaps)
    for (k = 1; k <= n; k++) {
        word = tolower(words[k])
        if (word ~ /^(econnr[e]fused|connectionr[e]fused(error)?)$/) {
            continue
        }
        if (word ~ /^r[e]fused$/ && tolower(substr(gaps[k - 1], length(gaps[k - 1]) - 10)) == "connection ") {
            continue
        }
        if (!seen[words[k]]++) {
            report(line, "third-word", sprintf("arrogant-word: \"%s\"; a positive verb names what happens", words[k]))
        }
    }
}

# Wording forms of a comment or doc text.
function third_wording(text, line, form,    lower) {
    lower = tolower(prose(text))
    while (form_match(lower, "negative")) {
        third_found(substr(lower, RSTART, RLENGTH), line, form, "negative form")
        lower = substr(lower, RSTART + RLENGTH)
    }
    lower = tolower(prose(text))
    while (form_match(lower, "hedged")) {
        third_found(substr(lower, RSTART, RLENGTH), line, form, "hedged form")
        lower = substr(lower, RSTART + RLENGTH)
    }
}

function third_found(found, line, form, label) {
    gsub(/^[^[:alnum:]가-힣]+|[^[:alnum:]가-힣]+$/, "", found)
    if (found ~ /^[A-Za-z0-9]/) {
        sub(/[^A-Za-z0-9]+$/, "", found)
    } else if (found ~ /[가-힣]$/) {
        sub(/^[^가-힣]+/, "", found)
    }
    third_report(line, form, label, found)
}

# Names a Rust line defines: items, bindings, parameters and fields.
function rust_names(code,    names, rest, head) {
    names = ""
    rest = code
    while (match(rest, /(^|[^A-Za-z0-9_])(fn|struct|enum|union|trait|type|mod|const|static|macro_rules!|macro)[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*/)) {
        head = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/.*[ \t]/, "", head)
        if (head != "fn" && head != "unsafe" && head != "extern") {
            names = names " " head
        }
    }
    rest = code
    while (match(rest, /(^|[^A-Za-z0-9_])let[ \t]+[^=;:]+/)) {
        head = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/^[^A-Za-z0-9_]?let[ \t]+/, "", head)
        gsub(/(^|[^A-Za-z0-9_])(mut|ref)[ \t]/, " ", head)
        gsub(/[A-Za-z_][A-Za-z0-9_]*::|[A-Z][A-Za-z0-9_]*[ \t]*[({]/, " ", head)
        names = names " " head
    }
    if (rust_params || code ~ /(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*[^(]*\(/) {
        head = code
        if (!rust_params) {
            sub(/^[^(]*\(/, "", head)
        }
        rest = head
        rust_params += gsub(/\(/, "(", rest) - gsub(/\)/, ")", rest) + (rust_params ? 0 : 1)
        if (rust_params < 0) {
            rust_params = 0
        }
        while (match(head, /(^|[(, \t])(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*:[^:]/)) {
            rest = substr(head, RSTART, RLENGTH)
            head = substr(head, RSTART + RLENGTH)
            sub(/^[(, \t]*(mut[ \t]+)?/, "", rest)
            sub(/[ \t]*:.$/, "", rest)
            names = names " " rest
        }
    } else if (rust_fields && match(code, /^[ \t]*(pub(\([^)]*\))?[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*:[^:]/)) {
        head = substr(code, RSTART, RLENGTH)
        sub(/^[ \t]*(pub(\([^)]*\))?[ \t]+)?/, "", head)
        sub(/[ \t]*:.$/, "", head)
        names = names " " head
    }
    if (code ~ /(^|[^A-Za-z0-9_])(struct|union)[ \t]+[A-Za-z_][A-Za-z0-9_<>, \t:']*\{[ \t]*$/) {
        rust_fields = 1
    } else if (rust_fields && code ~ /^[ \t]*\}/) {
        rust_fields = 0
    }
    return names
}

# One added line through the forms of its language.
function third_line(text, line,    names, strings, kept) {
    third_arrogant(third_own(text), line)
    if (file_lang == "markdown") {
        if (third_upstream(text)) {
            return
        }
        if (!fence) {
            third_wording(text, line, "doc-wording")
        }
        text = third_own(text)
        scan(tolower(text), line, "third-word", "macro", "md-word: banned word", "AGENTS.md bans it at the source")
        kept = tolower(gensub(/([a-z])([A-Z])/, "\\1 \\2", "g", text))
        gsub(/_/, " ", kept)
        scan(kept, line, "third-word", "word", "md-word: banned word", "AGENTS.md bans it at the source")
        return
    }
    if (file_lang == "text") {
        return
    }
    if (LEX_COMMENT != "" && !third_upstream(LEX_COMMENT)) {
        third_wording(LEX_COMMENT, line, LEX_DOC ? "doc-wording" : "comment-wording")
        words_scan(third_own(LEX_COMMENT), line, "third-word", "code-word: banned word in a comment", "AGENTS.md bans it at the source")
    }
    strings = third_own(LEX_STRINGS)
    if (LEX_DOC && LEX_STRINGS ~ /[^ \t]/ && !third_upstream(LEX_STRINGS)) {
        third_wording(LEX_STRINGS, line, "doc-wording")
    }
    names = ""
    if (lang == "rust") {
        names = rust_names(LEX_CODE)

        # Format captures name variables, and an implementation of `H[a]sh`
        # names the trait's methods.
        gsub(/\{[A-Za-z_][A-Za-z0-9_]*(:[^}]*)?\}/, " ", strings)
        if (LEX_CODE ~ /H[a]sher/) {
            gsub(/(^|[ \t])h[a]sh(_slice)?([ \t]|$)/, " ", names)
        }
    } else if (lang == "python") {
        names = python_names(LEX_CODE)
    } else if (lang == "shell") {
        names = shell_names(LEX_CODE)
        strings = shell_text(strings)
    } else if (lang == "toml") {
        names = third_toml(LEX_CODE)
        if (third_dependency) {
            strings = ""
        }
        gsub(/(^|[ \t])(dep:)?[A-Za-z0-9_-]+\??\/[^ \t]*/, " ", strings)
    } else if (lang == "yaml") {
        names = LEX_CODE
        sub(/:[ \t]*$/, "", names)
        sub(/^[ \t]*(-[ \t]+)*/, "", names)
    }
    strings = external_text(strings, LEX_CODE " " strings)
    names = third_own(external_text(names, LEX_CODE " " strings))
    if (strings ~ /[A-Za-z가-힣]/) {
        words_scan(strings, line, "third-word", "code-word: banned word in a string", "AGENTS.md bans it at the source")
    }
    if (names ~ /[A-Za-z]/) {
        words_scan(names, line, "third-word", "code-word: banned word in a name", "AGENTS.md bans it at the source")
    }
}

# TOML keys a fork defines; cargo's own keys and the packages of
# dependency tables keep their spelling.
function third_toml(code,    header, name) {
    third_dependency = 0
    if (match(code, /^[ \t]*\[\[?[^]]*\]/)) {
        header = substr(code, RSTART, RLENGTH)
        gsub(/[][ \t]/, "", header)
        third_table = header
        if (header ~ /(^|\.)(dev-|build-)?dependencies(\.|$)|^profile\.(t[e]st|bench)$|^(t[e]st|bench)$/) {
            return ""
        }
        return header
    }
    if (third_table ~ /(^|\.)(dev-|build-)?dependencies(\.|$)/) {
        third_dependency = 1
        return ""
    }
    name = code
    if (name !~ /=/) {
        return ""
    }
    sub(/=.*/, "", name)
    gsub(/[ \t"']/, "", name)
    if (name ~ /^(autot[e]sts|autobenches|t[e]st|harness|bench)$/) {
        return ""
    }
    return name
}

{
    split($0, field, "\t")
    rel = repo "/" field[1]
    copy = field[2]
    delete added
    n = split(field[3], numbers, ",")
    for (k = 1; k <= n; k++) {
        added[numbers[k]] = 1
    }

    # The parent blob: its text and its names.
    delete BASE_TOKEN
    BASE_TEXT = ""
    BASE_FLAT = ""
    BASE_SIZE = 0
    if (field[4] != "") {
        while ((getline text < field[4]) > 0) {
            BASE_TEXT = BASE_TEXT text "\n"
            sub(/^[ \t]*(\/\/+[\/!]?|#+|\/?\*+\/?|--)?[ \t]*/, "", text)
            gsub(/[ \t]+/, " ", text)
            BASE_FLAT = BASE_FLAT text " "
        }
        close(field[4])
        BASE_SIZE = length(BASE_TEXT)
        n = patsplit(BASE_TEXT, tokens, /[A-Za-z_][A-Za-z0-9_-]*/)
        for (k = 1; k <= n; k++) {
            BASE_TOKEN[tokens[k]] = 1
        }
    }

    # Harness files: a file the commit adds reports as a whole, and in a
    # harness file it changes, every item the commit names anew.
    harness = (field[1] ~ /(^|\/)(t[e]sts?|benches)\// || field[1] ~ /(^|\/|_)t[e]sts?\.[a-z]+$/)
    if (harness && field[4] == "") {
        report(0, "third-word", "harness: harness code stays out of the polyasm commit (AGENTS.md)")
        next
    }
    lex_reset(lex_language(rel))
    file_lang = lang
    fence = 0
    params = 0
    rust_params = 0
    rust_fields = 0
    third_table = ""
    number = 0
    while ((getline text < copy) > 0) {
        number++
        if (file_lang == "markdown" && text ~ /^[ \t]*(```|~~~)/) {
            fence = !fence
        }
        lex(text)
        if ((number in added) && harness) {
            if (lang == "rust" && third_own(rust_names(LEX_CODE)) ~ /[A-Za-z]/) {
                report(number, "third-word", "harness: harness code stays out of the polyasm commit (AGENTS.md)")
            }
        } else if (number in added) {
            third_line(text, number)
        } else if (lang == "rust") {
            rust_names(LEX_CODE)
        } else if (lang == "python") {
            python_names(LEX_CODE)
        } else if (lang == "toml") {
            third_toml(LEX_CODE)
        }
    }
    close(copy)
}
AWK

# rustfmt over the sources a fork commit changes (`third-word`).
read -r -d '' awk_text_rustfmt <<'AWK'
# `rustfmt --check` output over the copies of one fork's changed sources:
# a hunk reports when a line it rewrites is one the commit adds. The walk
# records come first, then the rustfmt output.
FNR == NR {
    split($0, field, "\t")
    COPY_PATH[field[2]] = field[1]
    n = split(field[3], numbers, ",")
    for (k = 1; k <= n; k++) {
        ADDED[field[2], numbers[k]] = 1
    }
    next
}

function hunk_end() {
    if (hunk_copy != "" && hunk_line) {
        rel = repo "/" COPY_PATH[hunk_copy]
        report(hunk_line, "third-word", "rustfmt: rustfmt rewrites this added line under the fork's own rustfmt configuration")
    }
    hunk_copy = ""
    hunk_line = 0
}

/^Diff in .*:[0-9]+:$/ {
    hunk_end()
    match($0, /:[0-9]+:$/)
    current = substr($0, RSTART + 1, RLENGTH - 2) + 0
    copy = substr($0, 9, RSTART - 9)
    hunk_copy = (copy in COPY_PATH) ? copy : ""
    next
}

hunk_copy != "" && /^ / {
    current++
    next
}

hunk_copy != "" && /^-/ {
    if (!hunk_line && (hunk_copy, current) in ADDED) {
        hunk_line = current
    }
    current++
    next
}

END {
    hunk_end()
}
AWK

# The object directory of 3rd repository `path`: `.git` itself or the target of
# its `gitdir:` line.
third_gitdir() {
    local path="$1" link
    if [ -f "${path}/.git" ]; then
        link="$(sed -n 's/^gitdir: //p' "${path}/.git")"
        case "$link" in
        /*) realpath -m -- "$link" ;;
        *) realpath -m -- "${path}/${link}" ;;
        esac
    else
        printf '%s\n' "${path}/.git"
    fi
}

# The edition of the manifest nearest to a directory, read once per
# directory of a 3rd repository.
declare -A third_editions=()

# Sets `edition` for directory `dir` of 3rd repository `top`: the
# `[package]` edition of its nearest manifest, the `[workspace.package]`
# edition above it for an inherited one, and cargo's 2015 for none.
third_edition() {
    local dir="$1" top="$2" value seen
    local -a visited=()
    edition=''
    while :; do
        if [ -n "${third_editions[$dir]+set}" ]; then
            edition="${third_editions[$dir]}"
            break
        fi
        visited+=("$dir")
        if [ -f "${dir}/Cargo.toml" ]; then
            # A package that inherits its edition reads the
            # `[workspace.package]` of its own manifest first, then the
            # manifests above it.
            value="$(awk '
                /^[ \t]*\[/ {
                    table = $0
                    gsub(/[][ \t]/, "", table)
                    package = package || table == "package"
                    next
                }
                (table == "package" || table == "workspace.package") && /^[ \t]*edition[ \t]*=[ \t]*"/ {
                    sub(/^[^"]*"/, "")
                    sub(/".*/, "")
                    found[table] = $0
                    next
                }
                table == "package" && /^[ \t]*edition[ \t]*(\.|=[ \t]*\{)/ {
                    inherit = 1
                }
                END {
                    if ("package" in found) {
                        print "package=" found["package"]
                    } else if ("workspace.package" in found && (inherit || !package)) {
                        print "workspace.package=" found["workspace.package"]
                    } else if (inherit) {
                        print "inherit"
                    } else if (package) {
                        print "default"
                    }
                }
            ' "${dir}/Cargo.toml")"
            case "$value" in
            package=* | workspace.package=*)
                edition="${value#*=}"
                break
                ;;
            default)
                edition='2015'
                break
                ;;
            esac
        fi
        if [ "$dir" = "$top" ]; then
            edition='2015'
            break
        fi
        dir="${dir%/*}"
    done
    for seen in "${visited[@]}"; do
        third_editions[$seen]="$edition"
    done
}

# One fork: its tracked files through the third-secret scan, and the lines
# its single commit adds through the third-word forms and rustfmt under its
# own configuration, by edition and configuration file. The secret scan,
# each slice of 16 changed files and each rustfmt batch run in processes of
# their own.
third_repository() {
    local path="$1" scratch="$2" gitdir copies file copy dir probe name config key slice
    local -a sources=()
    local -A groups=()
    gitdir="$(third_gitdir "${root}/${path}")"
    [ -f "${gitdir}/index" ] || return 0
    copies="${scratch}/${path#3rd/}"
    mkdir -p -- "$copies" "${copies}.fmt"
    find "${gitdir}/objects/pack" -maxdepth 1 -name '*.idx' >"${copies}.packs" 2>/dev/null

    LC_ALL=C awk -v root="$root" -v mode=files -v index_file="${gitdir}/index" -f "${work}/text-git.awk" |
        awk -v prefix="${root}/${path}/" '{ printf "%s%s%c", prefix, $0, 0 }' |
        LC_ALL=C xargs -0 -r grep -n -H -Z -I -E \
            "furiosa-npu-s[a]ndbox|ipm[i]tool|10\\.33\\.[0-9]|/home/h/|/mnt/build/connected-data-lake|ho\\.kim\\.p3@|gh[pousr]_[A-Za-z0-9]{30}|github_pat_|\"[^\"[:space:]]{${node_secret_length}}\"|'[^'[:space:]]{${node_secret_length}}'" \
            -- 2>/dev/null |
        LC_ALL=C awk -v root="$root" -v secret_sum="$node_secret_sum" -v secret_length="$node_secret_length" \
            -f "${work}/text-secret.awk" >"${copies}.secret" &

    # The files the commit removes stand as the parents of the files it
    # moves.
    LC_ALL=C awk -v root="$root" -v mode=walk -v gitdir="$gitdir" \
        -v input_lists="packs=${copies}.packs" -f "${work}/text-git.awk" >"${copies}.walk"
    awk -F '\t' '$2 == ""' "${copies}.walk" >"${copies}.removed"
    awk -F '\t' '$2 != ""' "${copies}.walk" | split -l 16 -d -a 4 - "${copies}.list."
    for slice in "${copies}".list.*; do
        [ -f "$slice" ] || continue
        {
            LC_ALL=C awk -v root="$root" -v mode=blobs -v list="$slice" -v gitdir="$gitdir" -v out="$copies" \
                -v removed="${copies}.removed" \
                -v input_lists="packs=${copies}.packs" -f "${work}/text-git.awk" >"${slice}.tsv"
            awk -v root="$root" -v repo="$path" -f "${work}/text-third.awk" "${slice}.tsv" >"${slice}.words"
        } &
    done
    wait
    cat -- "${copies}".list.*.tsv >"${copies}.tsv" 2>/dev/null

    while IFS=$'\t' read -r file copy _; do
        case "$file" in
        *.rs) ;;
        *) continue ;;
        esac
        dir="${root}/${path}/${file}"
        dir="${dir%/*}"
        third_edition "$dir" "${root}/${path}"

        # The nearest `rustfmt.toml` of the fork joins the copies, so its
        # `ignore` paths name them.
        config=/dev/null
        probe="$dir"
        while [ "$config" = /dev/null ]; do
            for name in rustfmt.toml .rustfmt.toml; do
                if [ -f "${probe}/${name}" ]; then
                    config="${copies}${probe#"${root}/${path}"}/${name}"
                    [ -f "$config" ] || cp -- "${probe}/${name}" "$config"
                    break
                fi
            done
            [ "$probe" != "${root}/${path}" ] || break
            probe="${probe%/*}"
        done

        # A fork without a rustfmt configuration keeps its upstream layout.
        [ "$config" != /dev/null ] || continue
        groups["${edition} ${config}"]+="${copy}"$'\n'
    done <"${copies}.tsv"
    for key in "${!groups[@]}"; do
        mapfile -t sources < <(printf '%s' "${groups[$key]}")
        printf '%s\0' "${sources[@]}" |
            xargs -0 -r -n 16 -P "$(nproc)" sh -c '
                out="$(mktemp -p "$1")"
                edition="$2"
                config="$3"
                shift 3
                rustfmt --edition "$edition" --unstable-features --skip-children \
                    --config-path "$config" --check "$@" >"$out" 2>&1
            ' sh "${copies}.fmt" "${key%% *}" "${key#* }"
    done
    cat -- "${copies}.secret" "${copies}".list.*.words 2>/dev/null
    cat -- "${copies}.fmt"/* 2>/dev/null |
        awk -v root="$root" -v repo="$path" -f "${work}/text-rustfmt.awk" "${copies}.tsv" -
}

# Reports the text kinds over the whole repository, kept to the scanned
# paths; every stage runs in parallel into a file of its own.
text_reports() {
    local entry rel base scratch chunk k path
    local -a word_files=() rule_files=() size_files=() forks=()
    scratch="$(mktemp -d -p "$work")"
    while IFS= read -r -d '' entry; do
        rel="${entry#"${root}/"}"
        base="${rel##*/}"
        harness_file "$rel" && continue
        case "/${rel}" in
        /hack/v[a]lidate-alignment.sh) continue ;;
        /.claude/hooks/*.sh)
            word_files+=("$entry")
            rule_files+=("$entry")
            continue
            ;;
        /.claude/settings.json)
            word_files+=("$entry")
            continue
            ;;
        /.claude/sanctuary-open.txt | /.claude/keep-tree-open.txt)
            rule_files+=("$entry")
            continue
            ;;
        /.claude/*) continue ;;
        /benchmarks/*/r[e]produce.*)
            rule_files+=("$entry")
            continue
            ;;
        /benchmarks/*/*) continue ;;
        esac

        # Journals and other diaries by name.
        case "${base,,}" in
        *.log | journal* | diary* | changelog* | worklog* | progress*)
            printf '%s:0: diary-file: documents hold present-tense knowledge; the repository keeps zero journal, log or change files\n' "$rel"
            ;;
        esac
        case "/${rel}" in
        /contrib/polytime-machine-npu/docs/furiosa/rngd/*) size_files+=("$entry") ;;
        /contrib/polytime-machine-npu/*.md | /examples/furiosa-npu-driver-rngd/*.md)
            [ "$base" = README.md ] || size_files+=("$entry")
            ;;
        esac
        case "$base" in
        *.sh | *.bash | *.zsh | *.py | *.toml | *.yaml | *.yml | Justfile | justfile | *.just | \
            Containerfile* | *.Containerfile | Dockerfile* | *.Dockerfile)
            word_files+=("$entry")
            rule_files+=("$entry")
            ;;
        *.json | .gitignore | .containerignore | .containerinclude | .dockerignore | \
            .gitattributes | .ignore | .npmignore | .prettierignore)
            word_files+=("$entry")
            ;;
        *.rs | *.md | *.txt | *.rst | *.adoc | rust-toolchain) rule_files+=("$entry") ;;
        esac
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/data" -o -path "${root}/build" \
            -o -path "${root}/.claude/worktrees" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -type f -print0
    ) >"${scratch}/names.out"

    text_awk() {
        local out="$1" name="$2"
        shift 2
        if [ "$#" -gt 0 ]; then
            printf '%s\n' "$@" >"${scratch}/${out}.list"
            awk -v root="$root" -v input_files="${scratch}/${out}.list" -f "${work}/${name}.awk" >"${scratch}/${out}.out"
        fi
    }
    text_awk word text-word "${word_files[@]}" &
    chunk=$(((${#rule_files[@]} + 7) / 8))
    for ((k = 0; k < ${#rule_files[@]}; k += chunk)); do
        text_awk "rules-${k}" text-rules "${rule_files[@]:k:chunk}" &
    done
    if [ "${#size_files[@]}" -gt 0 ]; then
        printf '%s\0' "${size_files[@]}" |
            xargs -0 -r -n 64 wc -l -c -- |
            awk -v root="$root" -f "${work}/text-size.awk" >"${scratch}/size.out" &
    fi

    # AGENTS.md against the blob of its index entry.
    if [ -f "${root}/.git/index" ]; then
        find "${root}/.git/objects/pack" -maxdepth 1 -name '*.idx' >"${scratch}/packs" 2>/dev/null
        LC_ALL=C awk -v root="$root" -v mode=agents -v gitdir="${root}/.git" \
            -v input_lists="packs=${scratch}/packs" -f "${work}/text-git.awk" >"${scratch}/agents.out" &
    fi

    # The forks of `.gitmodules`.
    if [ -f "${root}/.gitmodules" ]; then
        mapfile -t forks < <(awk '
            /^[ \t]*\[/ {
                if (fork && path != "") {
                    print path
                }
                path = ""
                fork = 0
            }
            /^[ \t]*path[ \t]*=/ {
                path = $0
                sub(/^[^=]*=[ \t]*/, "", path)
            }
            /^[ \t]*url[ \t]*=.*ulagbulag/ {
                fork = 1
            }
            END {
                if (fork && path != "") {
                    print path
                }
            }
        ' "${root}/.gitmodules")
    fi
    for path in "${forks[@]}"; do
        [ -d "${root}/${path}" ] || continue
        scope_reaches "$path" "$@" || continue
        third_repository "$path" "$scratch" >"${scratch}/third-${path#3rd/}.out" &
    done
    wait
    cat "$scratch"/*.out | layout_scope "$@"
    rm -rf -- "$scratch"
}

###########################################################
#   Rust Practices                                        #
###########################################################

# The sanctuary crates, the open math module of wasm-direct-core aside, and
# the route their reports take: kind `sanctuary`, the breached kind leading
# the message, for the permanent sanctuary rule to settle.
read -r -d '' awk_sanctuary <<'AWK'
function sanctuary(path) {
    return path ~ /^crates\/wasm-direct-(core|http|bindgen|http-bindgen|kernel|utils)\// && path !~ /^crates\/wasm-direct-core\/src\/math\//
}

function breach(line, kind, message) {
    if (sanctuary(rel)) {
        report(line, "sanctuary", kind ": " message)
    } else {
        report(line, kind, message)
    }
}

# The lines of a list as the keys of `set`.
function name_set(list, set,    n, parts, k) {
    n = split(list, parts, "\n")
    for (k = 1; k <= n; k++) {
        if (parts[k] != "") {
            set[parts[k]] = 1
        }
    }
}

# The package directory of a repository path, among `package_dir`.
function package_of(path) {
    while (path != "" && !(path in package_dir)) {
        if (!sub(/\/[^\/]*$/, "", path)) {
            path = ""
        }
    }
    return path
}

# Lowercase words of an identifier: `_` and case changes split it.
function segments(name) {
    name = gensub(/([a-z0-9])([A-Z])/, "\\1_\\2", "g", name)
    name = gensub(/([A-Z])([A-Z][a-z])/, "\\1_\\2", "g", name)
    return tolower(name)
}
AWK

# The practices of the Rust sources that ride the awk_rust pass: it reads
# `clean`, `text`, `item`, `runner`, `core` and `depth` the way awk_rust
# leaves them, and splits each line once more into code with its literals
# (`SRC`), the literal contents (`LIT[1..NLIT]` at `LITPOS[]` of `SRC`) and
# the comment text (`NOTE`, a doc comment when `NOTE_DOC`). The repository
# name sets arrive from `rust_names`.
read -r -d '' awk_rust_bans <<'AWK'
BEGIN {
    name_set(packages, package_dir)
    n = split(defined, parts, "\n")
    for (k = 1; k <= n; k++) {
        if (split(parts[k], entry, " ") == 3) {
            if (entry[1] == "F") {
                fn_local[entry[2], entry[3]] = 1
                fn_any[entry[3]] = 1
            } else {
                value_local[entry[2], entry[3]] = 1
                value_any[entry[3]] = 1
            }
        }
    }
    name_set(traits, trait_names)
    name_set(externs, extern_roots)
    name_set(envs, env_names)
    name_set(hosts, host_names)
    n = split(emitted, parts, "\n")
    for (k = 1; k <= n; k++) {
        if (split(parts[k], pair, " ") == 2) {
            emitted_name[pair[1], pair[2]] = 1
        }
    }
    word_segment = "^(t[e]st(s|ed|ing|er|ers)?|f[i]xtures?|v[a]lidat[a-z]*|v[e]rif[a-z]*|p[r]oofs?|e[v]idences?|t[o]dos?|r[e]produc[a-z]*|c[o]ntracts?|l[i]neages?|h[i]stor(y|ies|ic|ical)|v[e]rsioning|d[i]gests?|h[a]sh(es|ed|ing|er|ers)?|s[h]a)$"
    word_korean = "검[증]|테[스]트|시[험]|증[명]|증[거]|재[현]|이[력]|해[시]|계[약]|계[보]|픽[스]처|할 [일]"
    model_segment = "^(qwen[a-z0-9]*|llama[a-z0-9]*|gpt|exaone[a-z0-9]*|mistral[a-z0-9]*|mixtral[a-z0-9]*|gemma[a-z0-9]*|deepseek[a-z0-9]*|doom)$"
}

FNR == 1 {
    sanctum = sanctuary(rel)
    build_script = (rel ~ /(^|\/)build\.rs$/ && rel !~ /(^|\/)src\//)
    driver = (rel ~ /^examples\/furiosa-npu-driver-rngd\/guest\//)
    guest = !driver && (rel ~ /^examples\/(.+\/)?guest\// || rel ~ /^(scenarios\/[^\/]+|services|contrib\/polydoom\/guest)\//)
    serving = (rel ~ /^services\/ai-inference\//)
    dynmodel = (rel ~ /^contrib\/dynmodel\//)
    math = (rel ~ /^crates\/wasm-direct-core\/src\/math\//)
    polylogy = (rel ~ /^contrib\/polylogy[^\/]*\//)
    s3 = (rel ~ /^(models\/s3|services\/s3|crates\/wasm-direct-s3v4)\//)
    model_home = (rel ~ /^(contrib\/(polytime-|polylogy|polyasm)|crates\/)/)
    card_home = !sanctum && rel !~ /^(contrib\/polylogy-|benchmarks\/|docs?\/)/ && rel !~ /\/docs?\//
    home = ""
    if (match(rel, /^contrib\/polytime-(frontend|plugin|backend|machine)-/)) {
        home = substr(rel, 18, RLENGTH - 18)
    } else if (rel ~ /^contrib\/polylogy-/) {
        home = "placement"
    }
    bc = 0
    bq = 0
    braw = -1
    bdoc = 0
    gate = 0
    gattr = ""
    gattr_line = 0
    pair_attr = ""
    pair_pred = ""
    pair_line = 0
    pair_open = 0
    pair_depth = 0
    pair_paren = 0
    delete pair_last
    delete pair_seen
    delete define_pred
    delete pair_block
    delete pair_field
    delete pair_base
    pair_blocks = 0
    impl_text = ""
    impl_body = 0
    impl_external = 0
    keying_body = 0
    delete bound
    msg_depth = 0
    attr_open = 0
    use_join = ""
    delete ext_bound
    file_bound = 0
    fs_bound = 0
    delete program
    chain = ""
    env_pending = 0
    own_trait = ""
    card_pending = 0
    card_list = 0
    if (model_home && match(base, /[A-Za-z0-9_]+/)) {
        model_words(substr(base, 1, length(base) - 3), 0, "the file name")
    }
    if (rel ~ /^(contrib\/polytime-|examples\/furiosa-)/ && base ~ /^(edf|bundle|fxb[^\/]*)\.rs$/) {
        breach(0, "edf-route", sprintf("%s carries the own EDF/FXB output route; official EDF task binaries serve as the reference", base))
    }
}

# Splits one source line into `SRC`, `LIT[]` and `NOTE`, carrying block
# comments (`bc`, a doc comment when `bdoc`) and literals (`bq`, raw `#` marks
# `braw`) across lines.
function split_source(s,    i, n, c, j, start, closer) {
    SRC = ""
    NLIT = 0
    NOTE = ""
    NOTE_DOC = 0
    if (!bc && !bq && index(s, "\"") == 0 && index(s, "/") == 0) {
        SRC = s
        return
    }
    n = length(s)
    i = 1
    while (i <= n) {
        if (bc) {
            j = index(substr(s, i), "*/")
            NOTE_DOC = bdoc
            if (j == 0) {
                NOTE = NOTE " " substr(s, i)
                return
            }
            NOTE = NOTE " " substr(s, i, j - 1)
            bc = 0
            i += j + 1
            continue
        }
        if (bq) {
            closer = "\""
            for (j = 0; j < braw; j++) {
                closer = closer "#"
            }
            start = i
            while (i <= n) {
                c = substr(s, i, 1)
                if (braw < 0 && c == "\\") {
                    i += 2
                    continue
                }
                if (substr(s, i, length(closer)) == closer) {
                    break
                }
                i++
            }
            LIT[++NLIT] = substr(s, start, i - start)
            LITPOS[NLIT] = length(SRC) + 1
            LITBYTES[NLIT] = bbytes
            SRC = SRC substr(s, start, i - start)
            if (i > n) {
                return
            }
            SRC = SRC closer
            bq = 0
            i += length(closer)
            continue
        }
        c = substr(s, i, 1)
        if (c == "/" && substr(s, i + 1, 1) == "/") {
            NOTE = substr(s, i + 2)
            NOTE_DOC = (NOTE ~ /^(\/[^\/]|\/$|!)/)
            sub(/^[\/!]/, "", NOTE)
            return
        }
        if (c == "/" && substr(s, i + 1, 1) == "*") {
            bc = 1
            bdoc = (substr(s, i + 2, 1) ~ /[*!]/ && substr(s, i + 2, 2) != "*/")
            i += 2 + bdoc
            continue
        }
        if (c == "\"") {
            bq = 1
            braw = -1

            # Byte and C strings (`b"..."`, `c"..."`) carry data.
            bbytes = (SRC ~ /(^|[^A-Za-z0-9_])[bc]$/)
            SRC = SRC c
            i++
            continue
        }
        if ((c == "r" || c == "b" || c == "c") && match(substr(s, i), /^[bc]?r#*"/) && (i == 1 || substr(s, i - 1, 1) !~ /[A-Za-z0-9_]/)) {
            bq = 1
            braw = RLENGTH - (substr(s, i, 1) ~ /[bc]/ ? 3 : 2)
            bbytes = (substr(s, i, 1) ~ /[bc]/)
            SRC = SRC substr(s, i, RLENGTH)
            i += RLENGTH
            continue
        }
        if (c == "'") {
            if (substr(s, i + 1, 1) == "\\" && (j = index(substr(s, i + 2), "'"))) {
                SRC = SRC substr(s, i, j + 2)
                i += j + 2
                continue
            }
            if (substr(s, i + 2, 1) == "'") {
                SRC = SRC substr(s, i, 3)
                i += 3
                continue
            }
        }
        SRC = SRC c
        i++
    }
}

# Model and workload names as words of `text`: identifier segments, or the
# words of prose.
function model_words(text, line, where,    n, words, k, parts, m, j, seen) {
    n = patsplit(text, words, /[A-Za-z][A-Za-z0-9_]*/)
    for (k = 1; k <= n; k++) {
        m = split(segments(words[k]), parts, "_")
        for (j = 1; j <= m; j++) {
            if (parts[j] ~ model_segment && !seen[parts[j]]++) {
                breach(line, "model-name", sprintf("\"%s\" in %s; compiler, runtime and shared model code key on operation kind, shape and dtype", parts[j], where))
            }
        }
    }
}

# AGENTS.md words in the prose of a comment or a literal: the s[h]a
# algorithms of external data, the names external specifications define
# (`external`) and, under the S3 crates, the S3 operation names keep their
# spelling.
function prose_words(text, line, where,    n, words, k, parts, m, j, word, algorithmic, seen, korean) {
    text = prose(text)
    algorithmic = (tolower(text) ~ /s[h]a-?[0-9]+/)
    n = patsplit(text, words, /[A-Za-z][A-Za-z0-9_]*/)
    for (k = 1; k <= n; k++) {
        if (words[k] ~ external) {
            continue
        }
        m = split(segments(words[k]), parts, "_")
        for (j = 1; j <= m; j++) {
            word = parts[j]
            if (word !~ word_segment || (algorithmic && word ~ /^(d[i]gests?|h[a]sh(es|ed|ing)?|s[h]a)$/) || (s3 && word ~ /^v[e]rsioning$/)) {
                continue
            }
            if (!seen[word]++) {
                breach(line, "code-word", sprintf("\"%s\" in %s; AGENTS.md bans it at the source", word, where))
            }
        }
    }
    korean = text
    while (match(korean, word_korean)) {
        word = substr(korean, RSTART, RLENGTH)
        korean = substr(korean, RSTART + RLENGTH)
        if (!seen[word]++) {
            breach(line, "code-word", sprintf("\"%s\" in %s; AGENTS.md bans it at the source", word, where))
        }
    }
}

# Identifiers of repository-defined names that carry an AGENTS.md word. A
# name or path counts against the definitions of the whole tree; `.name(`
# and `.name` count against the functions and bindings of the file's own
# package, a compound name against the whole tree's. Paths rooted at a crate
# outside the workspace, the names a use item of such a crate binds, std's
# H[a]sh family, the methods of external trait impls, the names external
# specifications define and the t[e]st predicates of attributes keep their
# spelling.
function code_words(s, line, attribute,    rest, path, lead, after, name, n, segs, k, seen, root, compound, found) {
    rest = s
    while (match(rest, /[.$]?(::)?[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*/)) {
        path = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        lead = substr(path, 1, 1)
        if (lead == "$") {
            continue
        }
        after = rest
        sub(/^[ \t]+/, "", after)
        if (lead == ".") {
            name = substr(path, 2)
            sub(/::.*/, "", name)
            compound = (index(name, "_") > 1 || name ~ /[a-z0-9][A-Z]/)
            if (substr(after, 1, 1) == "(" || index(path, "::")) {
                found = ((package, name) in fn_local || (compound && name in fn_any))
            } else {
                found = ((package, name) in value_local || (compound && name in value_any))
            }
            if (found) {
                word_check(name, line, seen)
            }
            continue
        }
        n = split(path, segs, "::")
        root = segs[1] == "" ? segs[2] : segs[1]
        if (root in ext_bound || ((n > 1 || substr(after, 1, 2) == "::") && (root in extern_roots || root ~ /^t[e]st$/))) {
            continue
        }
        for (k = 1; k <= n; k++) {
            name = segs[k]
            if (name == "" || name ~ external || name ~ /^(H[a]sh(er|Map|Set)?|BuildH[a]sher|DefaultH[a]sher|RandomState|h[a]sh_(map|set))$/ || (keying_body && name ~ /^h[a]sh$/) || name == impl_fn || (attribute && name ~ /^t[e]sts?$/)) {
                continue
            }
            if (name in fn_any || name in value_any) {
                word_check(name, line, seen)
            }
        }
    }
}

# The names a use tree of a crate outside the workspace binds.
function bind_external(tree,    rest, name, n, leaf) {
    rest = tree
    while (match(rest, /[A-Za-z_][A-Za-z0-9_]*[ \t]*([,}]|$)/)) {
        name = substr(rest, RSTART, RLENGTH)
        leaf = substr(rest, 1, RSTART - 1)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/[ \t,}]*$/, "", name)
        if (name == "self") {
            if (match(leaf, /[A-Za-z_][A-Za-z0-9_]*::\{[^{}]*$/)) {
                name = substr(leaf, RSTART, RLENGTH)
                sub(/::.*/, "", name)
            } else {
                continue
            }
        }
        ext_bound[name] = 1
    }
}

function word_check(name, line, seen,    parts, m, j, word, algorithm) {
    m = split(segments(name), parts, "_")
    algorithm = 0
    for (j = 1; j <= m; j++) {
        if (parts[j] ~ /^s[h]a[0-9]+$/) {
            algorithm = 1
        }
    }
    for (j = 1; j <= m; j++) {
        word = parts[j]
        if (word !~ word_segment || (algorithm && word ~ /^(d[i]gests?|h[a]sh(es|ed|ing)?|s[h]a)$/) || (s3 && word ~ /^v[e]rsioning$/)) {
            continue
        }
        if (!seen[name]++) {
            breach(line, "code-word", sprintf("\"%s\" carries \"%s\"; AGENTS.md bans it at the source", name, word))
        }
        return 1
    }
    return 0
}

# A message for people: the literals of a tracing event, a panic, an error
# detail or a clap help text.
function message_calls(mask,    rest, at, k) {
    at = 0
    if (msg_depth <= 0) {
        msg_depth = 0
        probe = mask
        offset = 0
        while (match(probe, /(^|[^A-Za-z0-9_])(trace|debug|info|warn|error|event|panic|unreachable|unimplemented|bail|ensure|anyhow|format_err|assert|assert_eq|assert_ne|debug_assert|debug_assert_eq|debug_assert_ne)![ \t]*[(\[{]|\.(expect|expect_err|context|with_context|ok_or|ok_or_else)[ \t]*\(|(^|[^A-Za-z0-9_])Err[ \t]*\(|Error::(new|other|custom|msg)[ \t]*\(|#\[[ \t]*error[ \t]*\(|(^|[^A-Za-z0-9_])(help|about|long_help|long_about)[ \t]*=/)) {
            opener = substr(probe, RSTART, RLENGTH)
            rest = substr(probe, RSTART + RLENGTH)
            # An `Err(..)` pattern of a match arm or a `let` binds; it says
            # nothing.
            if (opener ~ /Err[ \t]*\($/ && (rest ~ /^([^()]|\([^()]*\))*\)[ \t]*(=>|\|[^|]|if[ \t]|=[^=>])/ || substr(probe, 1, RSTART) ~ /(let|Some|Ok)[ \t(]*$/)) {
                offset += RSTART + RLENGTH - 1
                probe = rest
                continue
            }
            at = offset + RSTART
            break
        }
        if (!at) {
            return
        }
    }
    for (k = 1; k <= NLIT; k++) {
        if (LITPOS[k] >= at) {
            wording(LIT[k], FNR, "message-wording")
        }
    }
    if (mask ~ /(help|about|long_help|long_about)[ \t]*=/ && msg_depth == 0) {
        return
    }
    rest = substr(mask, at > 0 ? at : 1)
    msg_depth += gsub(/[(\[]/, "", rest)
    rest = substr(mask, at > 0 ? at : 1)
    msg_depth -= gsub(/[)\]]/, "", rest)
    if (msg_depth < 0) {
        msg_depth = 0
    }
}

# The predicate of a `#[cfg(..)]` attribute, its whitespace removed.
function cfg_pred(attr) {
    if (attr !~ /^#\[[ \t]*cfg[ \t]*\(/) {
        return ""
    }
    sub(/^#\[[ \t]*cfg[ \t]*\(/, "", attr)
    sub(/\)[ \t]*\][ \t]*$/, "", attr)
    gsub(/[ \t]/, "", attr)
    return attr
}

function cfg_negation(pred) {
    if (pred ~ /^n[o]t\(.*\)$/) {
        return substr(pred, 5, length(pred) - 5)
    }
    return "not(" pred ")"
}

# Name a definition line binds: an item, the leaf of a single use or a let.
function define_name(line,    name) {
    sub(/^(pub(\([^)]*\))?[ \t]+)?((unsafe|async|const|default|extern([ \t]+"[^"]*")?)[ \t]+)*/, "", line)
    if (match(line, /^(fn|struct|enum|union|trait|type|const|static|mod|macro)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        name = substr(line, 1, RLENGTH)
        sub(/^[a-z]+[ \t]+/, "", name)
        return "item " name
    }
    if (line ~ /^use[ \t]/ && line !~ /[{*]/ && match(line, /[A-Za-z_][A-Za-z0-9_]*[ \t]*;[ \t]*$/)) {
        name = substr(line, RSTART, RLENGTH)
        sub(/[ \t]*;.*/, "", name)
        return "item " name
    }
    if (match(line, /^let[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*[:=;]/)) {
        name = substr(line, 1, RLENGTH - 1)
        sub(/^let[ \t]+(mut[ \t]+)?/, "", name)
        gsub(/[ \t]/, "", name)
        return name == "_" ? "" : "let " name
    }
    return ""
}

# Keyword and name of an item or statement line.
function item_key(line,    key) {
    sub(/^(pub(\([^)]*\))?[ \t]+)?((unsafe|async|const|default|extern([ \t]+"[^"]*")?)[ \t]+)*/, "", line)
    if (match(line, /^(fn|struct|enum|union|trait|type|const|static|mod|macro_rules!|macro)[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        key = substr(line, 1, RLENGTH)
        gsub(/[ \t]+/, " ", key)
        return key
    }
    if (match(line, /^(use|impl|let)[ \t<]/)) {
        key = line
        gsub(/[ \t]/, "", key)
        sub(/[;{=].*/, "", key)
        return key
    }
    return ""
}

{
    split_source($0)
    lower = tolower(clean)

    # Attributes, and use items joined up to their semicolon (`tree`, its
    # whitespace removed, from line `tree_at`); a use item of a crate
    # outside the workspace binds external names.
    if (attr_open || text ~ /^#!?\[/) {
        attribute = 1
        copy = clean
        attr_open += gsub(/\[/, "", copy)
        copy = clean
        attr_open -= gsub(/\]/, "", copy)
        if (attr_open < 0) {
            attr_open = 0
        }
    } else {
        attribute = 0
    }
    tree = ""
    if (use_join != "" || item ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        if (use_join == "") {
            use_at = FNR
        }
        use_join = use_join " " clean
        if (index(clean, ";")) {
            tree = use_join
            gsub(/[ \t]/, "", tree)
            sub(/^(pub(\([^)]*\))?)?use/, "", tree)
            sub(/;.*/, "", tree)
            tree_at = use_at
            use_join = ""
            tree_root = tree
            sub(/^::/, "", tree_root)
            sub(/[^A-Za-z0-9_].*/, "", tree_root)
            if (tree_root in extern_roots || tree_root ~ /^t[e]st$/) {
                bind_external(substr(tree, index(tree, tree_root) + length(tree_root)))
            }
        }
    }
    in_use = (use_join != "" || tree != "")

    # Facade events run with zero cfg gate around them.
    if (!core) {
        if (gattr != "" || text ~ /^#\[/) {
            gattr = gattr " " SRC
            copy = gattr
            balance = gsub(/\[/, "", copy)
            copy = gattr
            balance -= gsub(/\]/, "", copy)
            if (gattr_line == 0) {
                gattr_line = FNR
            }
            if (balance <= 0) {
                if (gattr ~ /^[ \t]*#\[[ \t]*cfg(_attr)?[ \t]*\([ \t]*feature[ \t]*=[ \t]*"tracing"[ \t]*[),]/) {
                    gate = gattr_line
                }
                gattr = ""
                gattr_line = 0
            }
        } else if (SRC ~ /^[ \t]*feature[ \t]*=[ \t]*"tracing"[ \t]*=>/) {
            gate = FNR
            arm = SRC
            sub(/.*=>[ \t]*\{?[ \t]*/, "", arm)
            if (arm != "") {
                if (arm ~ /^((::)?([A-Za-z_][A-Za-z0-9_]*::)*tracing::)?(trace|debug|info|warn|error|event|span|[a-z]+_span)![ \t]*[(\[{]/) {
                    breach(gate, "tracing-gate", "facade events run with zero cfg gate around them")
                }
                gate = 0
            }
        } else if (gate && text != "") {
            event = text
            if (event ~ /^((::)?([A-Za-z_][A-Za-z0-9_]*::)*tracing::)(trace|debug|info|warn|error|event|span|[a-z]+_span)![ \t]*[(\[{]/ || (match(event, /^(trace|debug|info|warn|error|event|span|[a-z]+_span)!/) && substr(event, 1, RLENGTH - 1) in bound)) {
                breach(gate, "tracing-gate", "facade events run with zero cfg gate around them")
            }
            gate = 0
        }
        if (index(tree, "tracing::")) {
            names = tree
            sub(/.*tracing::/, "", names)
            gsub(/[{}]/, "", names)
            m = split(names, parts, ",")
            for (k = 1; k <= m; k++) {
                bound[parts[k]] = 1
            }
        }
    }

    # cfg_select! replaces paired #[cfg(P)] / #[cfg(n[o]t(P))] items,
    # statements and match arms; struct fields stay apart.
    start_depth = pair_depth
    pair_depth = depth
    if (text != "") {
        if (pair_attr != "" || (pair_paren == pair_base[start_depth] && text ~ /^#\[/)) {
            if (pair_attr == "") {
                pair_attr_line = FNR
            }
            pair_attr = pair_attr " " SRC
            copy = pair_attr
            balance = gsub(/\[/, "", copy)
            copy = pair_attr
            balance -= gsub(/\]/, "", copy)
            if (balance <= 0) {
                sub(/^[ \t]+/, "", pair_attr)
                pred = cfg_pred(pair_attr)
                if (pred != "") {
                    pair_pred = pred
                    pair_line = pair_attr_line
                }
                pair_attr = ""
                pair_open = 0
            }
        } else if (pair_paren == pair_base[start_depth] && !pair_open) {
            key = item_key(text)
            field = pair_field[start_depth] || (text ~ /^(pub(\([^)]*\))?[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*:([^:]|$)/ && !index(text, "=>"))
            if (!field) {
                block = pair_block[start_depth]
                name = define_name(text)
                if (pair_pred != "" && pair_last[start_depth] != "" && pair_last[start_depth] == cfg_negation(pair_pred)) {
                    breach(pair_line, "cfg-pair", sprintf("cfg(%s) beside cfg(%s); cfg_select! chooses between them", pair_pred, pair_last[start_depth]))
                } else if (pair_pred != "" && key != "" && (block, key, cfg_negation(pair_pred)) in pair_seen) {
                    breach(pair_line, "cfg-pair", sprintf("%s under cfg(%s) and cfg(%s); cfg_select! chooses between them", key, pair_pred, cfg_negation(pair_pred)))
                } else if (pair_pred != "" && name != "" && (block, name) in define_pred && define_pred[block, name] != pair_pred) {
                    breach(pair_line, "cfg-define", sprintf("%s under cfg(%s) and cfg(%s); one cfg_select! defines it", name, define_pred[block, name], pair_pred))
                }
                if (pair_pred != "" && key != "") {
                    pair_seen[block, key, pair_pred] = 1
                }
                if (pair_pred != "" && name != "") {
                    define_pred[block, name] = pair_pred
                }
            }
            pair_last[start_depth] = field ? "" : pair_pred
            pair_pred = ""
            pair_kind = (key ~ /^(struct|enum|union) /)
        }
        if (pair_attr == "") {
            copy = clean
            level = start_depth
            while (match(copy, /[][(){}]/)) {
                c = substr(copy, RSTART, 1)
                copy = substr(copy, RSTART + 1)
                if (c == "(" || c == "[") {
                    pair_paren++
                } else if (c == ")" || c == "]") {
                    pair_paren -= (pair_paren > 0)
                } else if (c == "{") {
                    level++
                    pair_base[level] = pair_paren
                    pair_block[level] = ++pair_blocks
                    pair_last[level] = ""
                    pair_field[level] = pair_kind
                    pair_kind = 0
                } else if (level > 0) {
                    level--
                }
            }
            pair_open = (pair_paren > pair_base[depth] || text !~ /([;{},]|^#.*\])$/)
        }
    }

    # The open math module and guests bind by zero symbol names.
    if ((math || guest) && text ~ /^#!?\[/ && SRC ~ /[[(, \t](inline[ \t]*\([ \t]*never[ \t]*\)|used|no_mangle|export_name|link_name)([^A-Za-z0-9_]|$)/) {
        breach(FNR, "placement-attr", "the open math module and guests bind by zero symbol names; the compiler places each call")
    }

    # Plain comments state what holds in direct positive form.
    if (NOTE != "" && !sanctum) {
        note = NOTE
        sub(/^[ \t]+/, "", note)
        sub(/[ \t]+$/, "", note)
        if (!NOTE_DOC && note !~ /[;{}]$/ && !(FNR <= 4 && note ~ /Copyright|governed by|LICENSE/)) {
            wording(gensub(/(^|[^[:alnum:]_])(n[o]t|all|any)[ \t]*\(/, "\\1 ", "g", note), FNR, "comment-wording")
        }

        # Comments of every form hold zero dates, timestamps and calendar
        # words; the Unix epoch `1970-01-01` names a format.
        copy = note
        gsub(/1970-01-01/, " ", copy)
        scan(copy, FNR, "doc-time", "date", "date", "comments hold present-tense knowledge")
        scan(note, FNR, "doc-time", "stamp", "timestamp", "comments name a run by its kind, `<kind>-*`")
        scan(tolower(prose(note)), FNR, "doc-time", "clock", "time word", "comments hold present-tense knowledge")
    }

    # Messages for people state what holds in direct positive form.
    if (!sanctum && (msg_depth > 0 || NLIT > 0 || index(clean, "("))) {
        mask = SRC
        for (k = NLIT; k >= 1; k--) {
            mask = substr(mask, 1, LITPOS[k] - 1) sprintf("%*s", length(LIT[k]), "") substr(mask, LITPOS[k] + length(LIT[k]))
        }
        message_calls(mask)
    }

    # Card counts and positions come from configuration and the polylogy
    # graph.
    if (card_home) {
        for (k = 1; k <= NLIT; k++) {
            if (LIT[k] ~ /(^|[^0-9a-fA-F:])[0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f][.][0-7]([^0-9]|$)/ || LIT[k] ~ /(^|[^0-9a-fA-F:])(0000:)?(9d|9e|e3|e4):00[.][0-7]([^0-9]|$)/) {
                breach(FNR, "card-literal", sprintf("\"%s\"; card positions come from configuration, availability and the polylogy graph", LIT[k]))
            }
        }
        if (match(item, /^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*:[^=]*=[ \t]*[0-9][0-9_]*([iu](8|16|32|64|128|size))?[ \t]*;/)) {
            name = item
            sub(/^(pub(\([^)]*\))?[ \t]+)?(const|static)[ \t]+/, "", name)
            sub(/[ \t]*:.*/, "", name)
            if (("_" segments(name) "_") ~ /_(npus?|cards?|chips?)_/ && ("_" segments(name) "_") ~ /_(count|counts|num|total)_/) {
                breach(FNR, "card-literal", sprintf("%s holds a fixed card count; counts come from configuration and availability", name))
            }
        }
        if (text ~ /^#\[[ \t]*(arg|clap)[ \t]*\(.*default_value(_t)?[ \t]*=[ \t]*"?[0-9]+"?/) {
            card_pending = FNR
            card_list = (text ~ /default_value(_t)?[ \t]*=[ \t]*"[0-9]+([ \t]*,[ \t]*[0-9]+)+"/)
        } else if (card_pending && text !~ /^#/ && text != "") {
            name = text
            sub(/^(pub(\([^)]*\))?[ \t]+)?/, "", name)
            sub(/[ \t]*:.*/, "", name)
            if (("_" segments(name) "_") ~ /_(npus?|cards?|chips?)_/ && ("_" segments(name) "_") ~ /_(count|counts|num|total)_/) {
                breach(card_pending, "card-literal", sprintf("%s defaults to a fixed card count; counts come from configuration and availability", name))
            }

            # Every NPU card serves runs: the card list defaults to every
            # card polylogy offers.
            if (card_list && ("_" segments(name) "_") ~ /_(available|npus?|cards?)_/) {
                breach(card_pending, "npu-cards", sprintf("%s defaults to a fixed card list; every NPU card polylogy offers serves runs", name))
            }
            card_pending = 0
        }
    }

    # Polylogy crates reach the host through wasm-direct-core operations.
    if (polylogy) {
        if (tree != "" && tree ~ /^(::)?((std|tokio)::(\{(.*[{,])?)?(fs|process|net)([:,};]|$)|(libc|nix)([:;]|$))/) {
            breach(tree_at, "polylogy-host", "polylogy is a guest; it reaches the host through wasm_direct_core operations")
        } else if (!in_use && clean ~ /(^|[^A-Za-z0-9_:])(::)?((std|tokio)::(fs|process|net)([^A-Za-z0-9_]|$)|(libc|nix)::)|extern[ \t]+crate[ \t]+(libc|nix)/) {
            breach(FNR, "polylogy-host", "polylogy is a guest; it reaches the host through wasm_direct_core operations")
        }
    }

    # A guest is plain device-agnostic Rust: its code, literals and comments
    # name zero device; the placement markers of polyasm::property await
    # the placement-hint ruling. A serving guest's comments name the device
    # and the accelerator command of each call (the serving comment rule).
    if (guest || dynmodel) {
        named = SRC " " (serving ? "" : NOTE)
        gsub(/(polyasm::property::)?(marker|require_always)::<[^>]*>|polyasm::property(::[A-Za-z_{}, ]*)?|arch::[A-Z][A-Za-z0-9]*/, " ", named)
        n = patsplit(named, words, /[A-Za-z_][A-Za-z0-9_]*/)
        delete seen
        for (k = 1; k <= n; k++) {
            word = words[k]
            found = ""
            if (word ~ /^(bpf_[A-Za-z0-9_]*|BPF_PROG_LOAD|cuModule[A-Za-z]*|cuLaunch[A-Za-z]*|cuCtx[A-Za-z]*|cuMem[A-Za-z]*|TucExec|DmaW|LoadSfr|SetSfr|LOADSFR|SETSFR|DMA_W|GpuMachine|run_cuda)$/) {
                found = word
            } else {
                m = split(segments(word), parts, "_")
                for (j = 1; j <= m; j++) {
                    if (parts[j] ~ /^(ptx|cubin|cuda[a-z0-9]*|nvrtc[a-z0-9]*|rngd[a-z0-9]*|npus?|tuc|ebpf|vfio|polylogy[a-z0-9]*)$/) {
                        found = word
                    }
                }
            }
            if (found != "" && !seen[found]++) {
                breach(FNR, "guest-device", sprintf("\"%s\"; a guest is plain device-agnostic Rust and the runtime places it", found))
            }
        }
        if (named ~ /(^|[^A-Za-z0-9_])polytime(_[a-z_]+)?::|core::polyasm::intrinsics|\/sys\/bus\/pci|\.ptx([^A-Za-z0-9_]|$)/) {
            breach(FNR, "guest-device", "a guest reaches PolyASM through wasm_direct_core::math and names zero device or runtime internals")
        }
    }

    # Guest storage goes through wasm-direct-fs: std::fs, wasm_direct_core::fs
    # and its builtins stay outside the guest.
    if ((guest || dynmodel) && (tree != "" || clean ~ /fs|File/)) {
        if (tree ~ /^(::)?(std|wasm_direct_core)::(builtins::)?(\{(.*[{,])?)?fs([:,};]|$)/) {
            breach(tree_at, "guest-storage", "guest storage goes through wasm-direct-fs")
            fs_bound = fs_bound || (tree ~ /(^|[:{,])fs([,};]|$)|fs::\{([^}]*,)?self[,}]/)
            file_bound = file_bound || (tree ~ /fs::(\{[^}]*)?File([,}]|$)/)
        } else if (!in_use && (clean ~ /(^|[^A-Za-z0-9_:])(::)?(std|wasm_direct_core)::(builtins::)?fs::/ || (file_bound && clean ~ /(^|[^A-Za-z0-9_:])File::(open|create)[a-z_]*[ \t]*\(/) || (fs_bound && clean ~ /(^|[^A-Za-z0-9_:])fs::[a-z_]+[ \t]*\(/))) {
            breach(FNR, "guest-storage", "guest storage goes through wasm-direct-fs")
        }
    }

    # Runners pass availability and settings; machine crates lower, assemble,
    # load and launch.
    if (runner && (tree != "" || (!in_use && SRC != ""))) {
        found = ""
        probe = tree != "" ? tree : SRC
        line = tree != "" ? tree_at : FNR
        if (match(probe, /(^|[^A-Za-z0-9_])(ptxas|cuModuleLoad[A-Za-z]*|cuLaunchKernel|nvrtc[A-Za-z_]*|TucExec|DmaW|Loadsfr|Setsfr|LoadSfr|SetSfr|run_cuda|CudaRun|CudaTools|PtxAssemble|run_dpu|RunDpu|AssembleDpu|LinkDpu|program_fpga|ProgramFpga|build_bitstream|BitstreamBuild|run_custom|compile_custom|RunP4Custom|CompileP4[A-Za-z]*)([^A-Za-z0-9_]|$)/)) {
            found = substr(probe, RSTART, RLENGTH)
        } else if (match(probe, /"[^"]*(\.ptx|\.cubin|\.version [0-9]|\.target sm_|endmodule|\$readmemh|\$finish)[^"]*"/)) {
            found = substr(probe, RSTART, RLENGTH)
        } else if (match(probe, /(^|[^A-Za-z0-9_])[A-Z][A-Za-z0-9]*Machine([ \t]*\{|::(new|open|default|from[a-z_]*|with[a-z_]*|builder|connect|probe)[ \t]*\()/)) {
            found = substr(probe, RSTART, RLENGTH)
        } else if (match(probe, /_guest::(\{([^{}]*,)?)?kernels([^A-Za-z0-9_]|$)|polytime_machine_[a-z]+::(\{([^{}]*,)?)?(runtime|compiler|lower|lift|arch|kmod)::/)) {
            found = substr(probe, RSTART, RLENGTH)
        }
        if (found != "") {
            gsub(/^[^A-Za-z0-9_".$]+|[^A-Za-z0-9_".$]+$/, "", found)
            breach(line, "runner-device", sprintf("\"%s\"; a runner passes availability and settings and the machine crate lowers, assembles, loads and launches", found))
        }
    }

    # Component boundaries exist once, as polytime-core traits.
    if (item ~ /trait/ && match(item, /^(pub(\([^)]*\))?[ \t]+)?(unsafe[ \t]+)?trait[ \t]+(Frontend|Plugin|Backend|Placement|Machine)([^A-Za-z0-9_]|$)/)) {
        own_trait = item
        sub(/^(pub(\([^)]*\))?[ \t]+)?(unsafe[ \t]+)?trait[ \t]+/, "", own_trait)
        sub(/[^A-Za-z0-9_].*/, "", own_trait)
        if (rel !~ /^contrib\/polytime-core\//) {
            breach(FNR, "component-copy", sprintf("trait %s; the boundary is polytime-core's trait and its crate kind implements it", own_trait))
        }
    }

    # Impl headers, joined up to their brace: component trait impls live in
    # their kind's crates, and the methods of external trait impls keep
    # their names.
    if (impl_text != "" || item ~ /^((unsafe|default)[ \t]+)*impl([ \t<]|$)/) {
        if (impl_text == "") {
            impl_line = FNR
        }
        impl_text = impl_text " " clean
        if (impl_text ~ /[{;]/) {
            impl_head = impl_text
            sub(/[{;].*/, "", impl_head)
            gsub(/[ \t]+/, " ", impl_head)
            impl_text = ""
            impl_trait = ""
            if (match(impl_head, /[A-Za-z_][A-Za-z0-9_]*(<[^ ]*>)? for /)) {
                impl_trait = substr(impl_head, RSTART, RLENGTH)
                sub(/[< ].*/, "", impl_trait)
            } else if (match(impl_head, /[A-Za-z_][A-Za-z0-9_]*[ \t]*<.*>[ \t]+for[ \t]/)) {
                impl_trait = substr(impl_head, RSTART, RLENGTH)
                sub(/[< \t].*/, "", impl_trait)
            }
            if (impl_trait ~ /^(Frontend|Plugin|Backend|Placement|Machine)$/ && impl_trait != own_trait) {
                kind_home = tolower(impl_trait)
                target = impl_head
                sub(/.* for /, "", target)
                sub(/ where .*/, "", target)
                gsub(/ /, "", target)
                generics = impl_head
                if (match(generics, /^ ?((unsafe|default) )*impl ?<[^ ]*>/)) {
                    generics = substr(generics, RSTART, RLENGTH)
                } else {
                    generics = ""
                }
                if (rel ~ /^contrib\/polytime-core\//) {
                    forward = (target == "()" || target ~ /^(Box<[A-Z][A-Za-z0-9]*>|&[A-Z][A-Za-z0-9]*|&mut[A-Z][A-Za-z0-9]*)$/)
                    if (!forward && match(target, /<.*>$/)) {
                        forward = 1
                        args = substr(target, RSTART + 1, RLENGTH - 2)
                        m = split(args, parts, ",")
                        for (k = 1; k <= m; k++) {
                            if (!match(generics, "[<, ]" parts[k] "[:,> ]")) {
                                forward = 0
                            }
                        }
                    }
                    if (!forward) {
                        breach(impl_line, "component-impl", sprintf("%s for %s; polytime-core holds traits, shared types, () identity impls and generic forwarders", impl_trait, target))
                    }
                } else if (home != kind_home) {
                    breach(impl_line, "component-impl", sprintf("%s for %s; the impl lives in a %s crate", impl_trait, target, kind_home == "placement" ? "contrib/polylogy-*" : "contrib/polytime-" kind_home "-*"))
                }
            }
            if (index(impl_head, " for ") && impl_trait != "" && depth > start_depth) {
                impl_body = depth
                impl_external = !(impl_trait in trait_names)
                keying_body = (impl_trait ~ /^H[a]sh$/)
            }
        }
    }
    impl_fn = ""
    if (impl_external && match(item, /^((pub(\([^)]*\))?|unsafe|async|const|extern([ \t]+"[^"]*")?)[ \t]+)*fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        impl_fn = substr(item, RSTART, RLENGTH)
        sub(/.*fn[ \t]+/, "", impl_fn)
    }

    # Consumers compose polytime::Runtime from component crates.
    if (index(clean, "Runtime") && rel !~ /^contrib\/polytime(-core)?\//) {
        copy = clean
        gsub(/[ \t]/, "", copy)
        if (copy ~ /(^|[^A-Za-z0-9_])Runtime(::)?<\(\),\(\),\(\),\(\)>/) {
            breach(FNR, "runtime-unit", "Runtime<(), (), (), ()> beside hand-run components bypasses the composition; compose Runtime from component crates")
        }
    }

    # The compiler, the runtime and the polytime, polylogy and polyasm crates
    # carry zero model names.
    if (model_home) {
        model_words(clean, FNR, "code")
        for (k = 1; k <= NLIT; k++) {
            model_words(LIT[k], FNR, "a literal")
        }
        if (NOTE != "") {
            model_words(NOTE, FNR, "a comment")
        }
    }

    # The own EDF/FXB output route stays out of the tree.
    if (index(tolower($0), "fxb") || index(tolower($0), "edf")) {
        if ($0 ~ /(^|[^A-Za-z0-9_-])(o[w]n-fxb|o[w]n_fxb|o[w]n-edf|o[w]n_edf|O[W]N_EDF|O[W]N_FXB|O[w]nFxb|O[w]nEdf)([^A-Za-z0-9_-]|$)/ || SRC ~ /"-[-]fxb"/ || item ~ /^(pub(\([^)]*\))?[ \t]+)?fxb[ \t]*:/ || (SRC ~ /File::create|fs::write|OpenOptions/ && SRC ~ /"[^"]*\.(fxb|edf)"/)) {
            breach(FNR, "edf-route", "the own EDF/FXB output route stays out of the tree; official EDF task binaries serve as the reference")
        }
    }

    # Host interfaces outside the sanctuary build on namespaces it declares.
    if (!sanctum && index(SRC, "wasm-direct::")) {
        for (k = 1; k <= NLIT; k++) {
            if (match(LIT[k], /wasm-direct::[a-z0-9-]+/)) {
                space = substr(LIT[k], RSTART + 13, RLENGTH - 13)
                if (!(space in host_names)) {
                    breach(FNR, "host-interface", sprintf("\"%s\"; the sanctuary declares zero wasm-direct::%s interface", LIT[k], space))
                }
            }
        }
    }

    # The environment reaches code as clap env fields alone.
    if (!build_script && index(SRC, "env!")) {
        copy = SRC
        while (match(copy, /(^|[^A-Za-z0-9_])(option_)?env![ \t]*\([ \t]*"[^"]*"/)) {
            name = substr(copy, RSTART, RLENGTH)
            copy = substr(copy, RSTART + RLENGTH)
            sub(/^[^"]*"/, "", name)
            sub(/"$/, "", name)
            if (name ~ /^(CARGO_|OUT_DIR$)/) {
                continue
            }
            allowed = 0
            dir = rel
            while (sub(/\/[^\/]*$/, "", dir)) {
                if ((dir, name) in emitted_name) {
                    allowed = 1
                }
            }
            if (!allowed) {
                breach(FNR, "env-macro", sprintf("\"%s\" reaches code through a clap env field of the runner and travels as a parameter", name))
            }
        }
    }

    # Values reach our own programs as arguments and stdin.
    if (index(clean, "Command") && match(clean, /(let[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*)?(::)?(std::process::)?Command::new[ \t]*\(/)) {
        chain = SRC
        variable = ""
        if (match(clean, /let[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*/)) {
            variable = substr(clean, RSTART, RLENGTH)
            sub(/.*[ \t]/, "", variable)
        }
        if (variable != "") {
            program[variable] = SRC
        }
    } else if (text ~ /^\./ && chain != "") {
        chain = chain " " SRC
    } else if (match(text, /^[A-Za-z_][A-Za-z0-9_]*[ \t]*\./) && substr(text, 1, RLENGTH - 1) in program) {
        name = substr(text, 1, RLENGTH - 1)
        gsub(/[ \t]/, "", name)
        chain = program[name] " " SRC
    } else if (!env_pending) {
        chain = ""
    }
    if (chain != "" && (env_pending || SRC ~ /\.envs?[ \t]*\(/)) {
        copy = SRC
        if (env_pending) {
            copy = ".env(" copy
        }
        env_pending = 0
        while (match(copy, /\.envs?[ \t]*\([ \t]*(\[[ \t]*\([ \t]*)?("[^"]*"|$)/)) {
            name = substr(copy, RSTART, RLENGTH)
            copy = substr(copy, RSTART + RLENGTH)
            if (name !~ /"/) {
                env_pending = 1
                break
            }
            sub(/^[^"]*"/, "", name)
            sub(/"$/, "", name)
            own = (chain ~ /current_exe[ \t]*\(|CARGO_BIN_EXE_|"wasm-direct"|_guest|\/guest\// || (chain ~ /"cargo"/ && chain ~ /"run"/))
            if (own || name in env_names) {
                breach(FNR, "guest-env", sprintf("%s reaches %s as an argument or stdin; child environment variables stay toolchain-only", name, own ? "our own program" : "repository code"))
            }
        }
    }

    # AGENTS.md words in identifiers, comments and literals; the `mod t[e]sts`
    # items and T[O]DO lines of the harness kind stay with it.
    if (!(item ~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+t[e]sts?([ \t;{]|$)/ || $0 ~ /(^|[^A-Za-z0-9_])[Tt][Oo][Dd][Oo]([^A-Za-z0-9_]|$)/)) {
        if (lower ~ /t[e]st|f[i]xture|v[a]lidat|v[e]rif|p[r]oof|e[v]idence|t[o]do|r[e]produc|c[o]ntract|l[i]neage|h[i]stor|v[e]rsioning|d[i]gest|h[a]sh|s[h]a/) {
            code_words(clean, FNR, attribute)
        }
        if (NOTE != "") {
            prose_words(NOTE, FNR, "a comment")
        }
        # Byte and C strings carry data, and external names keep their
        # spelling: rustc's `commit-h[a]sh` field, Cranelift's
        # `enable_v[e]rifier` setting, and a bare `t[e]st` of a list or a
        # match pattern (cargo's profile, the utility, CPython's package).
        for (k = 1; k <= NLIT; k++) {
            if (LITBYTES[k] || LIT[k] ~ /^(commit-h[a]sh|enable_v[e]rifier)$/ || (LIT[k] ~ /^t[e]sts?$/ && text ~ /^(""[ \t]*[,|]?[ \t]*)+(=>.*)?$/)) {
                continue
            }
            prose_words(LIT[k], FNR, "a literal")
        }
    }

    if (impl_body && depth < impl_body) {
        impl_body = 0
        impl_external = 0
        keying_body = 0
    }
}
AWK

# Definitions of the whole tree for `rust_names`: `T <trait>` for every
# trait, and `F <package> <name>` for functions, `V <package> <name>` for
# every other binding and `M <trait> <package> <name>` for the methods of
# trait impls whose names carry an AGENTS.md word. It reads code() of
# awk_rust.
read -r -d '' awk_rust_names <<'AWK'
BEGIN {
    name_set(packages, package_dir)
    word_segment = "^(t[e]st(s|ed|ing|er|ers)?|f[i]xtures?|v[a]lidat[a-z]*|v[e]rif[a-z]*|p[r]oofs?|e[v]idences?|t[o]dos?|r[e]produc[a-z]*|c[o]ntracts?|l[i]neages?|h[i]stor(y|ies|ic|ical)|v[e]rsioning|d[i]gests?|h[a]sh(es|ed|ing|er|ers)?|s[h]a)$"
}

FNR == 1 {
    rel = relpath(FILENAME)
    package = package_of(rel)
    comment = 0
    quoted = 0
    raw = -1
    depth = 0
    impl_text = ""
    impl_trait = ""
    impl_body = 0
    enum_body = 0
}

function listed(name,    m, parts, j) {
    if (name !~ /[TtFfVvPpEeRrCcLlHhDdSs]/) {
        return 0
    }
    m = split(segments(name), parts, "_")
    for (j = 1; j <= m; j++) {
        if (parts[j] ~ word_segment) {
            return 1
        }
    }
    return 0
}

function defined(tag, name) {
    if (listed(name)) {
        print tag " " package " " name
    }
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    sub(/[ \t]+$/, "", text)
    item = text
    if (substr(item, 1, 1) == "#") {
        sub(/^(#!?\[[^]]*\][ \t]*)+/, "", item)
    }
    start = depth
    copy = clean
    depth += gsub(/\{/, "", copy)
    copy = clean
    depth -= gsub(/\}/, "", copy)

    if (match(item, /^(pub(\([^)]*\))?[ \t]+)?((unsafe|auto)[ \t]+)*trait[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        name = substr(item, RSTART, RLENGTH)
        sub(/.*trait[ \t]+/, "", name)
        print "T " name
    }
    if (impl_text != "" || item ~ /^((unsafe|default)[ \t]+)*impl([ \t<]|$)/) {
        impl_text = impl_text " " clean
        if (impl_text ~ /[{;]/) {
            impl_head = impl_text
            sub(/[{;].*/, "", impl_head)
            gsub(/[ \t]+/, " ", impl_head)
            impl_text = ""
            if (match(impl_head, /[A-Za-z_][A-Za-z0-9_]*(<[^ ]*>)? for /) && depth > start) {
                impl_trait = substr(impl_head, RSTART, RLENGTH)
                sub(/[< ].*/, "", impl_trait)
                impl_body = depth
            }
        }
    }
    if (match(item, /^(pub(\([^)]*\))?[ \t]+)?enum[ \t]+[A-Za-z_]/) && depth > start) {
        enum_body = depth
    } else if (enum_body && start == enum_body && match(text, /^[A-Z][A-Za-z0-9_]*([ \t]*[,({=]|$)/)) {
        name = substr(text, 1, RLENGTH)
        sub(/[^A-Za-z0-9_].*/, "", name)
        defined("V", name)
    }

    rest = clean
    while (match(rest, /(^|[^A-Za-z0-9_])fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/.*fn[ \t]+/, "", name)
        if (impl_body && start == impl_body) {
            if (listed(name)) {
                print "M " impl_trait " " package " " name
            }
        } else {
            defined("F", name)
        }
    }
    rest = clean
    while (match(rest, /(^|[^A-Za-z0-9_])(struct|enum|union|type|const|static|mod|macro_rules!|macro|let|for|ref)[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/.*[ \t!]/, "", name)
        defined("V", name)
    }
    rest = clean
    while (match(rest, /(^|[(,{|<])[ \t]*(pub(\([^)]*\))?[ \t]+)?(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*:([^:]|$)/)) {
        name = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/[ \t]*:.*/, "", name)
        sub(/.*[ \t(,{|<]/, "", name)
        defined("V", name)
    }
    if (enum_body && depth < enum_body) {
        enum_body = 0
    }
    if (impl_body && depth < impl_body) {
        impl_body = 0
        impl_trait = ""
    }
}
AWK

# Build scripts for `rust_names`: `<package> <NAME>` for each `rustc-env=`
# whose value comes from cargo's own build-script environment.
read -r -d '' awk_rust_emitted <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    package = rel
    sub(/\/?build\.rs$/, "", package)
    statement = ""
    delete cargo_value
}

{
    statement = statement " " $0
    if (index($0, ";") == 0 && index($0, "{") == 0) {
        next
    }
    if (match(statement, /let[ \t]+(mut[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*(::)?(std::)?env::var(_os)?[ \t]*\([ \t]*"(TARGET|HOST|PROFILE|OPT_LEVEL|DEBUG|NUM_JOBS|RUSTC[A-Z_]*|CARGO_[A-Z0-9_]*)"/)) {
        name = substr(statement, RSTART, RLENGTH)
        sub(/^let[ \t]+(mut[ \t]+)?/, "", name)
        sub(/[ \t]*=.*/, "", name)
        cargo_value[name] = 1
    }
    rest = statement
    while (match(rest, /rustc-env=[A-Za-z_][A-Za-z0-9_]*=\{[A-Za-z_][A-Za-z0-9_]*\}/)) {
        pair = substr(rest, RSTART + 10, RLENGTH - 10)
        rest = substr(rest, RSTART + RLENGTH)
        name = pair
        sub(/=.*/, "", name)
        value = pair
        sub(/^[^{]*\{/, "", value)
        sub(/\}$/, "", value)
        if (value in cargo_value) {
            print package " " name
        }
    }
    statement = ""
}
AWK

# Names external specifications define, which repository code spells as
# they stand: the Linux UAPI `BPF_PROG_T[E]ST_RUN` command, the TLS 1.3
# `CertificateV[e]rify` message and the Kubernetes `fieldV[a]lidation`
# query parameter.
external_names='^(BPF_PROG_T[E]ST_RUN|CertificateV[e]rify|fieldV[a]lidation)$'

# Deals the files of the arguments into the lists `<dir>/<k>`, one per
# core, largest first and round robin, so every list takes an even share of
# the bytes and the parallel stages end together.
deal_files() {
    local dir="$1"
    shift
    mkdir -p -- "$dir"
    printf '%s\0' "$@" |
        xargs -0 -r stat --printf '%s\t%n\n' 2>/dev/null |
        sort -r -n |
        cut -f 2- |
        awk -v dir="$dir" -v chunks="$(nproc)" '{ print > (dir "/" (NR - 1) % chunks) }'
}

# Repository Rust, Python and manifest sources of the whole tree, and the
# name sets the Rust practices read, each a file of directory `$1`:
# `packages` (package directories), `defined` (`F|V <package> <name>`
# definitions; methods of external trait impls stay out), `traits`,
# `externs` (crate roots outside the workspace), `envs` (the environment
# names repository code reads, the toolchain's own names aside), `emitted`
# (build-script `rustc-env=` names) and `hosts` (host namespaces the
# sanctuary declares).
rust_names() {
    local out="$1" entry rel list
    local -a sources=() manifests=() scripts=() pythons=() compiler=()
    while IFS= read -r -d '' entry; do
        rel="${entry#"${root}/"}"
        case "/${rel}" in
        */Cargo.toml) manifests+=("$entry") ;;
        */src/build.rs | */src/*/build.rs) sources+=("$entry") ;;
        */build.rs) scripts+=("$entry") ;;
        *.rs) sources+=("$entry") ;;
        *.py) pythons+=("$entry") ;;
        esac
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -type f \( -name '*.rs' -o -name '*.py' -o -name Cargo.toml \) -print0
    )
    if [ -d "${root}/3rd/rust/compiler" ]; then
        mapfile -t compiler < <(
            find "${root}/3rd/rust/compiler/rustc_codegen_llvm/src" \
                "${root}/3rd/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm" \
                -name '*.rs' \( -name 'polyasm*' -o -path '*/driver/polyasm/*' \) 2>/dev/null
        )
    fi

    printf '%s\0' "${manifests[@]}" |
        xargs -0 -r grep -l -E '^[[:space:]]*\[package\]' -- 2>/dev/null |
        sed -e "s#^${root}/##" -e 's#/\{0,1\}Cargo\.toml$##' >"${out}/packages"

    deal_files "${out}/lists" "${sources[@]}" "${scripts[@]}"
    for list in "${out}"/lists/*; do
        [ -f "$list" ] || continue
        awk -v root="$root" -v input_lists="packages=${out}/packages" -v input_files="$list" \
            -f "${work}/rust-names.awk" >"${list}.names" &
    done
    wait
    cat -- "${out}"/lists/*.names 2>/dev/null | sort -u >"${out}/names"
    sed -n 's/^T //p' "${out}/names" >"${out}/traits"

    # Methods of the repository's own traits count as its functions.
    awk -v list="${out}/traits" '
        BEGIN {
            while ((getline line < list) > 0) {
                own[line] = 1
            }
            close(list)
        }
        $1 == "F" || $1 == "V" {
            print
        }
        $1 == "M" && ($2 in own) {
            print "F " $3 " " $4
        }
    ' "${out}/names" | sort -u >"${out}/defined"

    # Dependency keys of every manifest outside its workspace's packages.
    printf '%s\n' "${manifests[@]}" >"${out}/manifests.list"
    awk -v input_files="${out}/manifests.list" '
            BEGIN {
                while ((getline entry < input_files) > 0) {
                    ARGV[ARGC++] = entry
                }
                close(input_files)
            }

            /^[ \t]*\[/ {
                table = $0
                gsub(/[][ \t]/, "", table)
                next
            }
            table == "package" && /^[ \t]*name[ \t]*=/ {
                name = $0
                sub(/^[^=]*=[ \t]*"/, "", name)
                sub(/".*/, "", name)
                gsub(/-/, "_", name)
                own[name] = 1
                next
            }
            table ~ /(^|\.)(dev-|build-)?dependencies$/ && /^[ \t]*[A-Za-z0-9_-]+[ \t]*(\.[A-Za-z-]+[ \t]*)?=/ {
                name = $0
                sub(/^[ \t]*/, "", name)
                sub(/[ \t.=].*/, "", name)
                gsub(/-/, "_", name)
                dep[name] = 1
                next
            }
            table ~ /(^|\.)(dev-|build-)?dependencies\.[A-Za-z0-9_-]+$/ {
                name = table
                sub(/.*\./, "", name)
                gsub(/-/, "_", name)
                dep[name] = 1
            }
            END {
                for (name in dep) {
                    if (!(name in own)) {
                        print name
                    }
                }
                print "std"
                print "core"
                print "alloc"
                print "proc_macro"
            }
        ' | sort -u >"${out}/externs"

    # Environment names repository code reads: clap `env` fields, reads of
    # `std::env` and `option_env!`, Python `os.environ` and the PolyASM
    # compiler glue of 3rd/rust; the toolchain's own names stay with it.
    {
        printf '%s\0' "${sources[@]}" |
            xargs -0 -r grep -h -o -E '(env[ \t]*=[ \t]*|env::var(_os)?[ \t]*\([ \t]*|option_env![ \t]*\([ \t]*)"[A-Z][A-Z0-9_]*"' -- 2>/dev/null
        printf '%s\0' "${pythons[@]}" |
            xargs -0 -r grep -h -o -E "(os\\.environ(\\.get)?[ \\t]*[[(][ \\t]*|os\\.getenv[ \\t]*\\([ \\t]*)[\"'][A-Z][A-Z0-9_]*[\"']" -- 2>/dev/null
        if [ "${#compiler[@]}" -gt 0 ]; then
            printf '%s\0' "${compiler[@]}" |
                xargs -0 -r awk '
                    FNR == 1 {
                        delete value
                    }
                    match($0, /const[ \t]+[A-Z_][A-Z0-9_]*[ \t]*:[ \t]*&(\x27static[ \t]+)?str[ \t]*=[ \t]*"[A-Z][A-Z0-9_]*"/) {
                        name = substr($0, RSTART, RLENGTH)
                        sub(/^const[ \t]+/, "", name)
                        text = name
                        sub(/[ \t]*:.*/, "", name)
                        sub(/^[^"]*"/, "", text)
                        sub(/"$/, "", text)
                        value[name] = text
                    }
                    match($0, /env::var(_os)?[ \t]*\([ \t]*("[A-Z][A-Z0-9_]*"|[A-Z_][A-Z0-9_]*)/) {
                        name = substr($0, RSTART, RLENGTH)
                        sub(/^[^(]*\([ \t]*/, "", name)
                        if (name ~ /^"/) {
                            print name
                        } else if (name in value) {
                            print "\"" value[name] "\""
                        }
                    }
                '
        fi
    } | sed -E "s/.*[\"']([A-Z][A-Z0-9_]*)[\"']\$/\\1/" |
        grep -v -E '^(CARGO|RUSTC|RUSTDOC|RUSTUP|RUST_)|^(RUSTFLAGS|PATH|HOME|TMPDIR|TERM|LANG|NO_COLOR|OUT_DIR|TARGET|HOST|PROFILE)$|^LC_' |
        sort -u >"${out}/envs"

    : >"${out}/emitted"
    if [ "${#scripts[@]}" -gt 0 ]; then
        printf '%s\n' "${scripts[@]}" >"${out}/scripts.list"
        awk -v root="$root" -v input_files="${out}/scripts.list" -f "${work}/rust-emitted.awk" |
            sort -u >"${out}/emitted"
    fi

    # Host namespaces the sanctuary's builtins and macros declare.
    grep -r -h -o -E '(wasm-direct|\{namespace\})::[a-z][a-z0-9-]*' --include='*.rs' -- \
        "${root}"/crates/wasm-direct-{core,http,bindgen,http-bindgen,kernel,utils} 2>/dev/null |
        sed 's/.*:://' | sort -u >"${out}/hosts"
}

# The Rust stage: awk_rust with the Rust practices, in parallel chunks, each
# into a file of its own so their lines stay whole; the name sets reach awk
# through `input_lists`.
rust_reports() {
    local chunk k scratch lists='' name
    [ "${#rust_files[@]}" -gt 0 ] || return 0
    scratch="$(mktemp -d -p "$work")"
    mkdir -p -- "${scratch}/names" "${scratch}/out"
    rust_names "${scratch}/names"
    for name in packages defined traits externs envs emitted hosts; do
        lists+="${lists:+ }${name}=${scratch}/names/${name}"
    done
    deal_files "${scratch}/lists" "${rust_files[@]}"
    for chunk in "${scratch}"/lists/*; do
        [ -f "$chunk" ] || continue
        k="${chunk##*/}"
        awk -v root="$root" -v wide="$wide" -v zero="$zero" -v external="$external_names" \
            -v input_lists="$lists" -v input_files="$chunk" \
            -f "${work}/rust.awk" >"${scratch}/out/${k}" &
    done
    wait
    cat "${scratch}/out"/*
}

# The practices of the shell, Python, TOML, YAML, Justfile, Containerfile
# and Markdown files: `#` comments and Python docstrings state what holds
# (`comment-wording`), scripts hold zero fixed card position
# (`card-literal`), the own EDF/FXB route stays out (`edf-route`), and guest
# manifests and Python guests name zero device (`guest-device`).
read -r -d '' awk_text_bans <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    base = rel
    sub(/.*\//, "", base)
    lang = "text"
    if (rel ~ /\.py$/) {
        lang = "python"
    } else if (rel ~ /\.(sh|bash|zsh|just)$/ || base ~ /^[Jj]ustfile$/ || base ~ /^Containerfile/) {
        lang = "shell"
    } else if (rel ~ /\.(toml|ya?ml)$/) {
        lang = "data"
    } else if (rel ~ /\.md$/) {
        lang = "markdown"
    }
    sanctum = sanctuary(rel)
    script = (rel ~ /\.(sh|bash|zsh|py|just)$/ || base ~ /^[Jj]ustfile$/)
    card_home = script && !sanctum && rel !~ /^(contrib\/polylogy-|docs?\/)/ && rel !~ /\/docs?\//
    dir = rel
    sub(/\/?[^\/]*$/, "", dir)
    guest_manifest = (base == "Cargo.toml" && dir !~ /^examples\/furiosa-npu-driver-rngd\/guest$/ && (dir ~ /^examples\/(.+\/)?guest$/ || dir ~ /^(scenarios\/[^\/]+|services\/.+|contrib\/polydoom\/guest|contrib\/dynmodel)$/))
    edf_manifest = (base == "Cargo.toml" && rel ~ /^(contrib\/polytime-|examples\/furiosa-)/)
    python_guest = (rel ~ /^examples\/python-[^\/]+\/guest\/.*\.py$/)
    table = ""
    docstring = ""
    code_lines = 0
    previous = ""
}

# The comment of a `#` line: the first `#` at the line start or after a
# blank, outside quotes; shebangs and `$#`, `${#..}` forms stay code.
function pound_comment(s,    i, n, c, single, double) {
    n = length(s)
    single = 0
    double = 0
    for (i = 1; i <= n; i++) {
        c = substr(s, i, 1)
        if (c == "\\" && !single) {
            i++
            continue
        }
        if (c == "'" && !double && lang != "data") {
            single = !single
        } else if (c == "\"" && !single) {
            double = !double
        } else if (c == "#" && !single && !double && (i == 1 || substr(s, i - 1, 1) ~ /[ \t]/)) {
            return substr(s, i + 1)
        }
    }
    return ""
}

function comment_wording(note) {
    sub(/^[#!]*[ \t]*/, "", note)
    sub(/[ \t]+$/, "", note)
    if (note == "" || note ~ /[;{}]$/ || (FNR <= 4 && note ~ /Copyright|governed by|LICENSE/)) {
        return
    }
    wording(gensub(/(^|[^[:alnum:]_])(n[o]t|all|any)[ \t]*\(/, "\\1 ", "g", note), FNR, "comment-wording")
}

{
    line = $0

    # `#` comments and Python docstrings state what holds in direct positive
    # form.
    if (lang != "markdown" && lang != "text" && !sanctum) {
        if (lang == "python" && docstring != "") {
            if (index(line, docstring)) {
                comment_wording(substr(line, 1, index(line, docstring) - 1))
                docstring = ""
            } else {
                comment_wording(line)
            }
        } else if (lang == "python" && match(line, /^[ \t]*[rRbBuU]?("""|''')/) && (code_lines == 0 || previous ~ /:[ \t]*(#.*)?$/)) {
            quote = substr(line, RSTART + RLENGTH - 3, 3)
            rest = substr(line, RSTART + RLENGTH)
            if (index(rest, quote)) {
                comment_wording(substr(rest, 1, index(rest, quote) - 1))
            } else {
                comment_wording(rest)
                docstring = quote
            }
        } else if (!(FNR == 1 && line ~ /^#!/) && index(line, "#")) {
            note = pound_comment(line)
            if (note != "") {
                comment_wording(note)
            }
        }
        if (line !~ /^[ \t]*(#.*)?$/) {
            code_lines++
            previous = line
        }
    }

    # Scripts hold zero fixed PCI address or RNGD card position.
    if (card_home && (line ~ /(^|[^0-9a-fA-F:])[0-9a-f][0-9a-f][0-9a-f][0-9a-f]:[0-9a-f][0-9a-f]:[0-9a-f][0-9a-f][.][0-7]([^0-9]|$)/ || line ~ /(^|[^0-9a-fA-F:])(0000:)?(9d|9e|e3|e4):00[.][0-7]([^0-9]|$)/)) {
        report(FNR, "card-literal", "card positions come from configuration, availability and the polylogy graph")
    }

    # The own EDF/FXB output route stays out of the tree; Markdown names the
    # official CLI's FXB path flag as it stands.
    if ((script || lang == "markdown") && (line ~ /(^|[^A-Za-z0-9_-])(o[w]n-fxb|o[w]n_fxb|o[w]n-edf|o[w]n_edf|O[W]N_EDF|O[W]N_FXB|O[w]nFxb|O[w]nEdf)([^A-Za-z0-9_-]|$)/ || (script && line ~ /(^|[^A-Za-z0-9_-])-[-]fxb([^A-Za-z0-9_-]|$)/) || (lang == "python" && line ~ /open[ \t]*\([^)]*\.(fxb|edf)["'][^)]*["'][wa]/))) {
        report(FNR, "edf-route", "the own EDF/FXB output route stays out of the tree; official EDF task binaries serve as the reference")
    }
    if (edf_manifest && line ~ /^[ \t]*name[ \t]*=[ \t]*"[^"]*fxb[^"]*"/) {
        report(FNR, "edf-route", "a package of the own FXB route stays out of the tree")
    }

    # Guest manifests and Python guests name zero device.
    if (base == "Cargo.toml" && line ~ /^[ \t]*\[/) {
        table = line
        gsub(/[][ \t]/, "", table)
    }
    if (guest_manifest && table ~ /(^|\.)(dev-|build-)?dependencies(\.|$)/ && match(line, /^[ \t]*(polytime-[A-Za-z0-9_-]*|polylogy-[A-Za-z0-9_-]*|polylogy|polytime|cudarc|aya[A-Za-z0-9_-]*)[ \t]*[.=]/)) {
        name = substr(line, RSTART, RLENGTH)
        gsub(/[ \t.=]/, "", name)
        report(FNR, "guest-device", sprintf("\"%s\"; a guest is plain device-agnostic Rust and the runtime places it", name))
    } else if (guest_manifest && match(table, /dependencies\.(polytime-[A-Za-z0-9_-]*|polylogy[A-Za-z0-9_-]*|cudarc|aya[A-Za-z0-9_-]*)$/) && line ~ /^[ \t]*\[/) {
        name = table
        sub(/.*\./, "", name)
        report(FNR, "guest-device", sprintf("\"%s\"; a guest is plain device-agnostic Rust and the runtime places it", name))
    }
    if (python_guest) {
        n = patsplit(line, words, /[A-Za-z_][A-Za-z0-9_]*/)
        delete seen
        for (k = 1; k <= n; k++) {
            m = split(segments(words[k]), parts, "_")
            for (j = 1; j <= m; j++) {
                if (parts[j] ~ /^(ptx|cubin|cuda[a-z0-9]*|nvrtc[a-z0-9]*|rngd[a-z0-9]*|npus?|tuc|ebpf|vfio|polylogy[a-z0-9]*|polytime)$/ && !seen[words[k]]++) {
                    report(FNR, "guest-device", sprintf("\"%s\"; a guest is plain device-agnostic code and the runtime places it", words[k]))
                }
            }
        }
    }
}
AWK

# The script stage over the scanned files: scripts, Python, TOML, YAML, the
# Justfile, Containerfiles and Markdown outside `benchmarks/`, `.claude/`
# and `data/`.
script_reports() {
    local file rel
    local -a files=()
    for file in "${text_files[@]}"; do
        rel="${file#"${root}/"}"
        case "/${rel}" in
        /benchmarks/* | /.claude/* | /data/*) continue ;;
        esac
        case "${file##*/}" in
        *.sh | *.bash | *.zsh | *.py | *.toml | *.yaml | *.yml | *.just | Justfile | justfile | Containerfile*) files+=("$file") ;;
        *.md)
            case "$rel" in
            AGENTS.md | CLAUDE.md | PROMPT.md | _PROMPT.md | _USER_FEEDBACK.md) ;;
            *) files+=("$file") ;;
            esac
            ;;
        esac
    done
    if [ "${#files[@]}" -gt 0 ]; then
        awk_list script-files "${files[@]}"
        awk -v root="$root" -v wide="$wide" -v zero="$zero" -v input_files="${work}/script-files.list" \
            -f "${work}/text-bans.awk"
    fi
}

# Component crates: each `contrib/polytime-{frontend,plugin,backend,machine}-*`
# crate (`crates`, one per line) but polytime-machine-device implements its
# own kind's polytime-core trait; each file reads whole.
read -r -d '' awk_crate_component <<'AWK'
BEGIN {
    RS = "^$"
    name_set(crates, crate_dir)
}

{
    rel = relpath(FILENAME)
    crate = rel
    sub(/\/src\/.*/, "", crate)
    kind = crate
    sub(/^contrib\/polytime-/, "", kind)
    sub(/-.*/, "", kind)
    kind = toupper(substr(kind, 1, 1)) substr(kind, 2)
    text = $0
    gsub(/\/\/[^\n]*/, " ", text)
    gsub(/[ \t\n]+/, " ", text)
    if (match(text, "(^|[^A-Za-z0-9_])impl([ <][^{;]*)? (([A-Za-z_][A-Za-z0-9_]*)?::)*" kind "(<[^{;]*>)? for [^{;]*\\{")) {
        implemented[crate] = 1
    }
    # The impl struct: every type a role trait of the crate's kind is
    # implemented for.
    roles = kind
    if (kind == "Machine") {
        roles = "Machine|Environment|Emitter"
    } else if (kind == "Backend") {
        roles = "Backend|Reacher"
    } else if (kind == "Plugin") {
        roles = "Plugin|Guard"
    }
    rest = text
    while (match(rest, "(^|[^A-Za-z0-9_])impl([ <][^{;]*)? (([A-Za-z_][A-Za-z0-9_]*)?::)*(" roles ")(<[^{;]*>)? for [A-Za-z_][A-Za-z0-9_:]*")) {
        found = substr(rest, RSTART, RLENGTH)
        rest = substr(rest, RSTART + RLENGTH)
        sub(/.* for /, "", found)
        sub(/.*::/, "", found)
        impl_struct[crate, found] = 1
    }
    # A macro that implements a role trait for its first argument names the
    # impl struct at each invocation.
    if (match(text, "(^|[^A-Za-z0-9_])impl([ <][^{;]*)? (([A-Za-z_][A-Za-z0-9_]*)?::)*(" roles ")(<[^{;]*>)? for \\$")) {
        rest = text
        while (match(rest, "(^|[^A-Za-z0-9_])[a-z_][a-z0-9_]*!\\( ?[A-Z][A-Za-z0-9_]* ?,")) {
            found = substr(rest, RSTART, RLENGTH)
            rest = substr(rest, RSTART + RLENGTH)
            sub(/^[^(]*\( ?/, "", found)
            sub(/ ?,$/, "", found)
            impl_struct[crate, found] = 1
        }
    }
    sources[FILENAME] = $0
    source_crate[FILENAME] = crate
}

# Reports one pub item of a crate root that names a thing other than the
# impl struct.
function exposure_root(file, crate,    n, lines, k, line, depth, opened, statement, names, m, j, name, open) {
    n = split(sources[file], lines, "\n")
    depth = 0
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (depth == 0 && line ~ /^[ \t]*(pub[ \t]+)?(unsafe[ \t]+)?impl[ <]/) {
            open = line
            gsub(/[^{]/, "", open)
            if (open != "") {
                depth = 1
                opened = line
                gsub(/[^}]/, "", opened)
                if (opened != "") {
                    depth = 0
                }
                continue
            }
        }
        if (depth > 0) {
            open = line
            gsub(/[^{]/, "", open)
            opened = line
            gsub(/[^}]/, "", opened)
            depth += length(open) - length(opened)
            continue
        }
        if (line !~ /^[ \t]*pub[ \t]+(mod|use|fn|const|static|trait|type|enum|struct|macro|union|unsafe|async|extern)([^A-Za-z0-9_]|$)/) {
            continue
        }
        if (line ~ /^[ \t]*pub[ \t]+struct[ \t]/) {
            name = line
            sub(/^[ \t]*pub[ \t]+struct[ \t]+/, "", name)
            sub(/[^A-Za-z0-9_].*/, "", name)
            if ((crate, name) in impl_struct) {
                continue
            }
        }
        if (line ~ /^[ \t]*pub[ \t]+type[ \t]/) {
            name = line
            sub(/^[^=]*=[ \t]*/, "", name)
            sub(/<.*/, "", name)
            sub(/;.*/, "", name)
            sub(/.*::/, "", name)
            if ((crate, name) in impl_struct) {
                continue
            }
        }
        if (line ~ /^[ \t]*pub[ \t]+use[ \t]/) {
            statement = line
            for (j = k; statement !~ /;/ && j < n; ) {
                j++
                statement = statement " " lines[j]
            }
            sub(/^[ \t]*pub[ \t]+use[ \t]+/, "", statement)
            sub(/;.*/, "", statement)
            gsub(/[{},]/, " ", statement)
            m = split(statement, names, /[ \t]+/)
            open = ""
            for (j = 1; j <= m; j++) {
                name = names[j]
                if (name == "" || name == "self" || name == "as") {
                    continue
                }
                sub(/.*::/, "", name)
                if (name == "" || name == "self") {
                    continue
                }
                if (!((crate, name) in impl_struct)) {
                    open = name
                }
            }
            if (open == "") {
                continue
            }
        }
        rel = relpath(file)
        report(k, "component-exposure", "a component crate exposes exactly its impl struct; this item is pub beside it")
    }
}

# Reports every pub inherent method or constant of an impl struct. An impl
# header that spans lines is read up to its opening brace.
function exposure_methods(file, crate,    n, lines, k, line, depth, inherent, name, open, opened, header, j) {
    n = split(sources[file], lines, "\n")
    depth = 0
    inherent = 0
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (depth == 0 && line ~ /^impl[ <]/) {
            header = line
            for (j = k; header !~ /[{;]/ && j < n; ) {
                j++
                header = header " " lines[j]
            }
            inherent = 0
            if (header !~ /[ \t]for[ \t]/) {
                name = header
                sub(/^impl(<[^>]*(<[^>]*>[^>]*)*>)?[ \t]+/, "", name)
                sub(/[^A-Za-z0-9_].*/, "", name)
                inherent = ((crate, name) in impl_struct)
            }
        }
        if (depth == 1 && inherent && line ~ /^    pub[ \t]+((const|unsafe|async)[ \t]+)*(fn|const|type)[ \t]/) {
            rel = relpath(file)
            report(k, "component-exposure", "the impl struct carries zero pub inherent item; its work goes through its role trait and Runtime")
        }
        open = line
        gsub(/[^{]/, "", open)
        opened = line
        gsub(/[^}]/, "", opened)
        depth += length(open) - length(opened)
        if (depth <= 0) {
            depth = 0
            if (opened != "") {
                inherent = 0
            }
        }
    }
}

END {
    for (crate in crate_dir) {
        if (!(crate in implemented)) {
            kind = crate
            sub(/^contrib\/polytime-/, "", kind)
            sub(/-.*/, "", kind)
            rel = crate
            report(0, "component-crate", sprintf("a %s crate implements polytime-core's %s trait", kind, toupper(substr(kind, 1, 1)) substr(kind, 2)))
        }
    }
    for (file in sources) {
        crate = source_crate[file]
        if (!(crate in crate_dir)) {
            continue
        }
        if (relpath(file) == crate "/src/lib.rs") {
            exposure_root(file, crate)
        }
        exposure_methods(file, crate)
    }
}
AWK

# Model services: a crate under `services/ai-inference` is its model code
# plus one `cdl_model_ai_inference::serve!` call, its one exposure the
# handler that macro registers; models/ai-inference holds the registration
# macro and the serving parts. It reads code() of awk_rust.
read -r -d '' awk_crate_service <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    comment = 0
    quoted = 0
    raw = -1
    attr = ""
    joined = ""
    service = ""
    model = (rel ~ /^models\/ai-inference\/src\//)
    if (match(rel, /^services\/ai-inference\/[^\/]+\//)) {
        service = substr(rel, 1, RLENGTH - 1)
        services[service] = 1
        name = substr(rel, RLENGTH + 1)
        sub(/^src\//, "", name)
        sub(/\.rs$/, "", name)
        if (serving(name)) {
            report(0, "model-service", sprintf("\"%s\" is a serving part; it lives once in models/ai-inference", name))
        }
    }
}

# Tokenizer, chat template, sampler, generation loop and HTTP glue names.
function serving(name,    m, parts, j) {
    m = split(segments(name), parts, /[_\/]/)
    for (j = 1; j <= m; j++) {
        if (parts[j] ~ /^(tokenizers?|harmony|templates?|samplers?|engines?|generate|serve|handlers?)$/) {
            return 1
        }
    }
    return 0
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    sub(/[ \t]+$/, "", text)
    item = text
    if (substr(item, 1, 1) == "#") {
        sub(/^(#!?\[[^]]*\][ \t]*)+/, "", item)
    }
    if (model && item ~ /^pub[ \t]+macro[ \t]/) {
        registration++
    }
    if (service == "") {
        next
    }

    # Exposure: the registration macro writes the one #[offload].
    if (attr != "" || text ~ /^#!?\[/) {
        if (attr == "") {
            attr_line = FNR
        }
        attr = attr " " text
        copy = attr
        balance = gsub(/\[/, "", copy)
        copy = attr
        balance -= gsub(/\]/, "", copy)
        if (balance <= 0) {
            if (attr ~ /(#\[|[(,])[ \t]*(::)?([A-Za-z_][A-Za-z0-9_]*::)*export[ \t]*[]\(,]/) {
                report(attr_line, "model-service", "#[export]; the service's one exposure is the handler cdl_model_ai_inference::serve! registers")
            }
            if (attr ~ /(#\[|[(,])[ \t]*(::)?([A-Za-z_][A-Za-z0-9_]*::)*offload[ \t]*[]\(]/) {
                report(attr_line, "model-service", "#[offload] outside the registration macro; cdl_model_ai_inference::serve! writes the handler")
            }
            attr = ""
        }
    }
    if (joined != "" || item ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        if (joined == "") {
            joined_line = FNR
        }
        joined = joined " " clean
        if (index(clean, ";")) {
            gsub(/[ \t]/, "", joined)
            if (joined ~ /(^|[^A-Za-z0-9_])wasm_direct_core::(\{(.*[{,])?)?export([,};]|$)/) {
                report(joined_line, "model-service", "use wasm_direct_core::export; the service's one exposure is the handler cdl_model_ai_inference::serve! registers")
            }
            joined = ""
        }
    }
    if (clean ~ /(^|[^A-Za-z0-9_])((::)?cdl_model_ai_inference::)?serve![ \t]*[({\[]/) {
        calls[service]++
    }
    if (match(item, /^(pub(\([^)]*\))?[ \t]+)?((unsafe|async|const|extern)[ \t]+)*(fn|struct|enum|union|trait|type|const|static|macro_rules!|macro|mod)[ \t]+[A-Za-z_][A-Za-z0-9_]*/) && item !~ /^(pub(\([^)]*\))?[ \t]+)?mod[ \t]+[A-Za-z_][A-Za-z0-9_]*[ \t]*;/) {
        name = substr(item, RSTART, RLENGTH)
        sub(/.*[ \t!]/, "", name)
        if (serving(name)) {
            report(FNR, "model-service", sprintf("\"%s\" is a serving part; it lives once in models/ai-inference", name))
        }
    }
}

END {
    for (service in services) {
        if (calls[service] != 1) {
            rel = service "/src/lib.rs"
            report(0, "model-service", sprintf("%d registration macro calls; a service crate is its model code plus one cdl_model_ai_inference::serve! call", calls[service]))
        }
    }
    if (!registration) {
        rel = "models/ai-inference/src/lib.rs"
        report(0, "model-service", "models/ai-inference holds the pub macro that registers each service's HTTP handler")
    }
}
AWK

# Module trees: each `.rs` under a `src/` belongs to the tree its crate
# roots (`src/lib.rs`, `src/main.rs`, `src/bin/*.rs`, `src/bin/*/main.rs`
# and every nested `main.rs`) reach through `mod name;` (`r#name` as
# `name.rs`), `#[path]`, `include!` and the module lists of brace macros
# (`pub name: ..` entries). It reads code() of awk_rust.
read -r -d '' awk_crate_modules <<'AWK'
# A run with `part` set prints the files, crate roots and `mod` edges of its
# share of the sources as `K`, `R` and `E` records; the run with `join` set
# reads the records of every share and walks the module trees.
join {
    split($0, record, "\t")
    if (record[1] == "K") {
        known[record[2]] = 1
        files[++count] = record[2]
    } else if (record[1] == "R") {
        roots[record[2]] = 1
    } else {
        edges[record[2]] = edges[record[2]] "\n" record[3]
    }
    next
}

FNR == 1 {
    rel = relpath(FILENAME)
    known[rel] = 1
    files[++count] = rel
    comment = 0
    quoted = 0
    raw = -1
    dir = rel
    sub(/\/[^\/]*$/, "", dir)
    base = rel
    sub(/.*\//, "", base)
    root_file = (rel ~ /(^|\/)src\/(lib|main)\.rs$/ || rel ~ /(^|\/)src\/bin\/[^\/]+\.rs$/ || base == "main.rs")
    if (root_file) {
        roots[rel] = 1
    }
    children = (root_file || base == "mod.rs") ? dir : dir "/" substr(base, 1, length(base) - 3)
    depth = 0
    inline = 0
    macro_depth = -1
    path = ""
}

function normal(path,    n, parts, k, out, m) {
    n = split(path, parts, "/")
    m = 0
    for (k = 1; k <= n; k++) {
        if (parts[k] == "." || parts[k] == "") {
            continue
        }
        if (parts[k] == ".." && m > 0) {
            m--
            continue
        }
        kept[++m] = parts[k]
    }
    out = ""
    for (k = 1; k <= m; k++) {
        out = out (k > 1 ? "/" : "") kept[k]
    }
    return out
}

function edge(target) {
    edges[rel] = edges[rel] "\n" normal(target)
}

function nested(    k, out) {
    out = children
    for (k = 1; k <= inline; k++) {
        out = out "/" inline_name[k]
    }
    return out
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    if (match($0, /^[ \t]*#\[[ \t]*path[ \t]*=[ \t]*"[^"]*"/)) {
        path = substr($0, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", path)
        sub(/"$/, "", path)
    }
    item = text
    if (substr(item, 1, 1) == "#") {
        sub(/^(#!?\[[^]]*\][ \t]*)+/, "", item)
    }
    if (match(item, /^(pub(\([^)]*\))?[ \t]+)?(unsafe[ \t]+)?mod[ \t]+(r#)?[A-Za-z_][A-Za-z0-9_]*[ \t]*[;{]/)) {
        name = substr(item, RSTART, RLENGTH)
        opens = (name ~ /\{$/)
        sub(/[ \t]*[;{]$/, "", name)
        sub(/.*[ \t]/, "", name)
        sub(/^r#/, "", name)
        if (opens) {
            inline++
            inline_name[inline] = name
            inline_depth[inline] = depth
        } else if (path != "") {
            edge((inline ? nested() : dir) "/" path)
        } else {
            edge(nested() "/" name ".rs")
            edge(nested() "/" name "/mod.rs")
        }
        path = ""
    } else if (item != "" && substr(item, 1, 1) != "#") {
        path = ""
    }
    if (match($0, /include![ \t]*\([ \t]*"[^"]*\.rs"/)) {
        name = substr($0, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", name)
        sub(/"$/, "", name)
        edge(dir "/" name)
    }
    if (macro_depth >= 0 && match(text, /^(pub(\([^)]*\))?[ \t]+)?[a-z_][a-z0-9_]*[ \t]*:/)) {
        name = text
        sub(/^(pub(\([^)]*\))?[ \t]+)?/, "", name)
        sub(/[ \t]*:.*/, "", name)
        edge(nested() "/" name ".rs")
        edge(nested() "/" name "/mod.rs")
    }
    if (macro_depth < 0 && text ~ /^[A-Za-z_][A-Za-z0-9_:]*![ \t]*\{[ \t]*$/) {
        macro_depth = depth
    }
    copy = clean
    depth += gsub(/\{/, "", copy)
    copy = clean
    depth -= gsub(/\}/, "", copy)
    while (inline > 0 && depth <= inline_depth[inline]) {
        inline--
    }
    if (macro_depth >= 0 && depth <= macro_depth) {
        macro_depth = -1
    }
}

END {
    if (part) {
        for (k = 1; k <= count; k++) {
            print "K\t" files[k]
        }
        for (file in roots) {
            print "R\t" file
        }
        for (file in edges) {
            n = split(edges[file], targets, "\n")
            for (k = 2; k <= n; k++) {
                print "E\t" file "\t" targets[k]
            }
        }
        exit
    }
    for (file in roots) {
        queue[++tail] = file
        reached[file] = 1
    }
    for (head = 1; head <= tail; head++) {
        n = split(edges[queue[head]], targets, "\n")
        for (k = 1; k <= n; k++) {
            if (targets[k] in known && !(targets[k] in reached)) {
                reached[targets[k]] = 1
                queue[++tail] = targets[k]
            }
        }
    }
    for (k = 1; k <= count; k++) {
        rel = files[k]
        if (!(rel in reached)) {
            breach(0, "module-tree", "the crate's module tree reaches zero `mod` line for this file; every source file belongs to its crate")
        }
    }
}
AWK

# The compiler glue of 3rd/rust: its PolyASM files hold glue alone, the
# lowering to PolyASM wire values lives in the frontend crates
# (`compiler-glue`), and the compiler links those crates as libraries in
# place of spawning a `polyasm-*-emit` program (`compiler-spawn`). It reads
# code() of awk_rust.
read -r -d '' awk_compiler <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    comment = 0
    quoted = 0
    raw = -1
    glue = (rel ~ /\/rustc_codegen_cranelift\/src\/driver\/polyasm\// || rel ~ /\/rustc_codegen_llvm\/src\/polyasm[^\/]*\.rs$/)
    delete wire
    delete emitter_const
    joined = ""
    emitter = 0
}

{
    clean = code($0)
    text = clean
    sub(/^[ \t]+/, "", text)
    tree = ""
    if (joined != "" || text ~ /^(pub(\([^)]*\))?[ \t]+)?use[ \t]/) {
        joined = joined " " clean
        if (index(clean, ";")) {
            tree = joined
            gsub(/[ \t]/, "", tree)
            joined = ""
        }
    }
    if (glue) {
        if (tree ~ /^(pub(\([^)]*\))?)?use(::)?polyasm_format::executable::/) {
            rest = tree
            sub(/^[^:]*::(polyasm_format::)?executable::/, "", rest)
            while (match(rest, /[A-Za-z_][A-Za-z0-9_]*([,}]|;|$)/)) {
                name = substr(rest, RSTART, RLENGTH)
                rest = substr(rest, RSTART + RLENGTH)
                sub(/[,};]$/, "", name)
                wire[name] = 1
            }
        } else if (tree == "" && joined == "") {
            found = ""
            if (match(clean, /polyasm_format::executable::[A-Za-z_][A-Za-z0-9_]*(::[A-Z][A-Za-z0-9_]*|[ \t]*\{)/)) {
                found = substr(clean, RSTART, RLENGTH)
            } else {
                for (name in wire) {
                    if (match(clean, "(^|[^A-Za-z0-9_:])" name "(::[A-Z][A-Za-z0-9_]*|[ \t]*\\{)")) {
                        found = name
                    }
                }
            }
            if (found != "") {
                sub(/^[^A-Za-z]+/, "", found)
                sub(/[^A-Za-z0-9_:]+$/, "", found)
                report(FNR, "compiler-glue", sprintf("\"%s\" builds a polyasm_format wire value; the lowering lives in the frontend crate the compiler links", found))
            }
        }
    }
    if (match($0, /"(polyasm-[a-z0-9]+-emit|POLYASM_[A-Z0-9_]*EMITTER)"/)) {
        emitter = 1
        if (match(clean, /const[ \t]+[A-Z_][A-Z0-9_]*/)) {
            name = substr(clean, RSTART, RLENGTH)
            sub(/^const[ \t]+/, "", name)
            emitter_const[name] = 1
        }
        report(FNR, "compiler-spawn", "the compiler links polytime-frontend-llvm as a library; a polyasm-*-emit program stays out of it")
    } else if (match(clean, /env::var(_os)?[ \t]*\([ \t]*[A-Z_][A-Z0-9_]*/)) {
        name = substr(clean, RSTART, RLENGTH)
        sub(/.*\([ \t]*/, "", name)
        if (name in emitter_const) {
            report(FNR, "compiler-spawn", "the compiler links polytime-frontend-llvm as a library; the environment names zero emitter")
        }
    } else if (emitter && clean ~ /Command::new[ \t]*\(/) {
        report(FNR, "compiler-spawn", "the compiler links polytime-frontend-llvm as a library and spawns zero emitter")
    }
}
AWK

# PolyASM intrinsics: every guest-visible intrinsic lives in
# `library/core/src/polyasm/intrinsics.rs` of 3rd/rust, its row answered by
# an `emit_<Row>` method of polytime-core's Emitter, and the Emitter method
# of each intrinsic row carries its default (fallback) body.
read -r -d '' awk_intrinsic <<'AWK'
FNR == 1 {
    rel = relpath(FILENAME)
    machine = (rel == "contrib/polytime-core/src/machine.rs")
    operators = (rel == "contrib/polyasm-format/src/operator.rs")
    table = (rel ~ /library\/core\/src\/polyasm\/intrinsics\.rs$/)
    polyasm_dir = (rel ~ /library\/core\/src\/polyasm\//)
    if (table) {
        table_rel = rel
    }
    group = ""
    group_line = 0
    trait_open = 0
    signature = ""
}

function camel(name,    n, parts, k, out) {
    n = split(name, parts, "_")
    out = ""
    for (k = 1; k <= n; k++) {
        out = out toupper(substr(parts[k], 1, 1)) substr(parts[k], 2)
    }
    return out
}

# The rows of polyasm-format's `operator_table!`, which the Emitter expands
# with their fallback bodies.
operators {
    if ($0 ~ /^pub[ \t]+macro[ \t]+operator_table[^A-Za-z0-9_]/) {
        trait_open = 1
    } else if (trait_open && $0 ~ /^\}/) {
        trait_open = 0
    } else if (trait_open && match($0, /^[ \t]*emit_[A-Za-z0-9_]+[ \t]*=>/)) {
        method = substr($0, RSTART, RLENGTH)
        gsub(/[ \t=>]/, "", method)
        table_method[method] = 1
    }
    next
}

machine {
    if ($0 ~ /^pub trait Emitter[^A-Za-z0-9_]/) {
        trait_open = 1
        next
    }
    if (trait_open && $0 ~ /^\}/) {
        trait_open = 0
    }
    if (!trait_open) {
        next
    }
    if ($0 ~ /operator_table![ \t]*\([ \t]*operator_fallbacks[ \t]*\)/) {
        for (method in table_method) {
            method_line[method] = FNR
        }
        next
    }
    if (signature == "" && match($0, /^    (unsafe[ \t]+)?fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
        method = substr($0, RSTART, RLENGTH)
        sub(/.*fn[ \t]+/, "", method)
        method_line[method] = FNR
        signature = $0
    } else if (signature != "") {
        signature = signature " " $0
    }
    if (signature != "" && signature ~ /[;{][ \t]*$/) {
        if (signature ~ /;[ \t]*$/) {
            bodiless[method] = 1
        }
        signature = ""
    }
    next
}

{
    if ($0 ~ /^[ \t]*#\[/) {
        if (group == "") {
            group_line = FNR
        }
        group = group " " $0
        next
    }
    if (group ~ /#\[rustc_intrinsic\]/) {
        if (polyasm_dir && !table) {
            report(group_line, "polyasm-intrinsic", "guest-visible PolyASM intrinsics live in core::polyasm::intrinsics alone")
        } else if (!table && group ~ /target_abi[ \t]*=[ \t]*"polyasm"|target_arch[ \t]*=[ \t]*"polyasm/) {
            report(group_line, "polyasm-intrinsic", "a PolyASM intrinsic lives in core::polyasm::intrinsics alone")
        } else if (table && match($0, /fn[ \t]+[A-Za-z_][A-Za-z0-9_]*/)) {
            name = substr($0, RSTART, RLENGTH)
            sub(/^fn[ \t]+/, "", name)
            row[++rows] = camel(name)
            row_line[rows] = group_line
        }
    }
    group = ""
    if (table && match($0, /=>[ \t]*"[A-Z][A-Za-z0-9]*"[ \t]*[;,]?[ \t]*$/)) {
        name = substr($0, RSTART, RLENGTH)
        sub(/^[^"]*"/, "", name)
        sub(/".*/, "", name)
        row[++rows] = name
        row_line[rows] = FNR
    }
}

END {
    # A snake-case intrinsic name spells its row up to letter case
    # (`packet_data_load16be_abs`, `PacketDataLoad16BeAbs`).
    for (method in method_line) {
        spelled[tolower(method)] = 1
    }
    for (k = 1; k <= rows; k++) {
        intrinsic_method[tolower("emit_" row[k])] = 1
        if (!(tolower("emit_" row[k]) in spelled)) {
            rel = table_rel
            report(row_line[k], "polyasm-intrinsic", sprintf("the %s row names zero Emitter::emit_%s method; intrinsics pair one to one with Emitter methods", row[k], row[k]))
        }
    }

    # The method of an intrinsic row carries the fallback every machine
    # without its own implementation runs.
    rel = "contrib/polytime-core/src/machine.rs"
    for (method in bodiless) {
        if (tolower(method) in intrinsic_method) {
            report(method_line[method], "polyasm-intrinsic", sprintf("Emitter::%s carries its default (fallback) body; a device overrides it", method))
        }
    }
}
AWK

# Runner packages whose sources emit facade events install the subscriber:
# their sources or an example library they depend on call
# `EDMABuilder::observe`, boot a runtime, or flatten `RuntimeBuilder` or
# `OpenArkArgs` into the clap struct (`runner-observe`). RustPython examples
# run `.py` guests built through the LLVM lane by default (`python-lane`).
crate_runner_reports() {
    local manifest dir name line lib
    local -A where=()
    local -a libs=()
    local events='(::)?wasm_direct_core::tracing::(trace|debug|info|warn|error|event)!|^[[:space:]]*(trace|debug|info|warn|error)!'
    local observe='EDMABuilder::(observe|boot)[[:space:]]*\(|\.boot[[:space:]]*\(|RuntimeBuilder|OpenArkArgs'
    for manifest in "$@"; do
        name="$(sed -n -E 's/^[[:space:]]*name[[:space:]]*=[[:space:]]*"([^"]*)".*/\1/p' "$manifest" | head -n 1)"
        [ -n "$name" ] && where[$name]="${manifest%/Cargo.toml}"
    done
    for manifest in "$@"; do
        dir="${manifest%/Cargo.toml}"
        # Runners sit one or two levels below `examples/`.
        case "/${dir#"${root}/"}" in
        /examples/*/*/*/runner) continue ;;
        /examples/*/runner) ;;
        *) continue ;;
        esac
        [ -d "${dir}/src" ] || continue
        grep -r -q -E --include='*.rs' "$events" -- "${dir}/src" 2>/dev/null || continue
        libs=("${dir}/src")
        while IFS= read -r lib; do
            [ -n "${where[$lib]+set}" ] && [ -d "${where[$lib]}/src" ] && libs+=("${where[$lib]}/src")
        done < <(sed -n -E 's/^[[:space:]]*(wasm-direct-example-[A-Za-z0-9-]*[A-Za-z0-9])[[:space:]]*[.=].*/\1/p' "$manifest" | grep -v -E -- '-guest$')
        grep -r -q -E --include='*.rs' "$observe" -- "${libs[@]}" 2>/dev/null && continue
        line="$(grep -n -m 1 -E '^[[:space:]]*(pub[[:space:]]+)?(async[[:space:]]+)?fn[[:space:]]+main[[:space:]]*\(' -- "${dir}/src/main.rs" 2>/dev/null | cut -d: -f1)"
        printf '%s:%s: runner-observe: the runner installs the subscriber through EDMABuilder::observe with its clap OpenArkArgs, or boots a runtime\n' \
            "${dir#"${root}/"}/src/main.rs" "${line:-0}"
    done

    for dir in "$root"/examples/python-*/guest; do
        [ -d "$dir" ] || continue
        find "$dir" -type f ! -name '*.py' -printf "${dir#"${root}/"}/%P:0: python-lane: a RustPython example guest is .py alone\\n"
    done
    if [ -f "${root}/examples/python/runner/src/main.rs" ]; then
        grep -n -E 'default_value_t[[:space:]]*=[[:space:]]*Backend::' -- "${root}/examples/python/runner/src/main.rs" |
            grep -v 'Backend::Llvm' |
            sed -E 's#^([0-9]+):.*#examples/python/runner/src/main.rs:\1: python-lane: the backend defaults to Backend::Llvm, Cranelift the alternative#'
    fi
    if [ -f "${root}/examples/python/runner/src/consts.rs" ]; then
        grep -n -E '^[[:space:]]*pub(\([^)]*\))?[[:space:]]+const[[:space:]]+TOOLCHAIN[[:space:]]*:' -- "${root}/examples/python/runner/src/consts.rs" |
            grep -v '"polyasm-stage1-llvm"' |
            sed -E 's#^([0-9]+):.*#examples/python/runner/src/consts.rs:\1: python-lane: the toolchain defaults to polyasm-stage1-llvm#'
    fi
}

# The crate stage over the whole tree, kept to the scanned paths: component
# crates, model services, module trees, runners, the PolyASM compiler glue
# and intrinsics of 3rd/rust.
crate_reports() {
    local entry rel scratch parts chunk k
    local -a sources=() manifests=() components=() services=() compiler=() library=()
    local crates=''
    while IFS= read -r -d '' entry; do
        rel="${entry#"${root}/"}"
        case "/${rel}" in
        */Cargo.toml) manifests+=("$entry") ;;
        */src/*.rs)
            sources+=("$entry")
            case "/${rel}" in
            /contrib/polytime-machine-device/*) ;;
            /contrib/polytime-frontend-*/src/* | /contrib/polytime-plugin-*/src/* | /contrib/polytime-backend-*/src/* | /contrib/polytime-machine-*/src/*)
                components+=("$entry")
                ;;
            /services/ai-inference/*/src/* | /models/ai-inference/src/*) services+=("$entry") ;;
            esac
            ;;
        esac
    done < <(
        find "$root" -mindepth 1 \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/benchmarks" \
            -o -path "${root}/.claude" -o -path "${root}/data" \
            -o -path "${root}/build" -o -name target -o -name node_modules \
            -o -name .git -o -name __pycache__ -o -name .venv \
            -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -type f \( -name '*.rs' -o -name Cargo.toml \) -print0
    )
    for entry in "${manifests[@]}"; do
        rel="${entry#"${root}/"}"
        case "/${rel}" in
        /contrib/polytime-machine-device/Cargo.toml) ;;
        /contrib/polytime-frontend-*/Cargo.toml | /contrib/polytime-plugin-*/Cargo.toml | /contrib/polytime-backend-*/Cargo.toml | /contrib/polytime-machine-*/Cargo.toml)
            crates+="${rel%/Cargo.toml}"$'\n'
            ;;
        esac
    done
    if [ -d "${root}/3rd/rust" ]; then
        mapfile -t compiler < <(grep -r -l -E --include='*.rs' 'polyasm' -- "${root}/3rd/rust/compiler" 2>/dev/null)
        mapfile -t library < <(grep -r -l -E --include='*.rs' 'rustc_intrinsic' -- "${root}/3rd/rust/library" 2>/dev/null | xargs -r grep -l -E 'polyasm' --)
    fi

    # Every stage runs in parallel into a file of its own.
    scratch="$(mktemp -d -p "$work")"
    printf '%s' "$crates" >"${work}/crate-crates.list"
    if [ "${#components[@]}" -gt 0 ]; then
        awk_list crate-components "${components[@]}"
        awk -v root="$root" -v input_lists="crates=${work}/crate-crates.list" \
            -v input_files="${work}/crate-components.list" -f "${work}/crate-component.awk" >"${scratch}/component" &
    fi
    if [ "${#services[@]}" -gt 0 ]; then
        awk_list crate-services "${services[@]}"
        awk -v root="$root" -v input_files="${work}/crate-services.list" -f "${work}/crate-service.awk" >"${scratch}/service" &
    fi
    if [ "${#sources[@]}" -gt 0 ]; then
        parts="$(mktemp -d -p "$work")"
        (
            chunk=$(((${#sources[@]} + 7) / 8))
            for ((k = 0; k < ${#sources[@]}; k += chunk)); do
                printf '%s\n' "${sources[@]:k:chunk}" >"${parts}/${k}.list"
                awk -v root="$root" -v part=1 -v input_files="${parts}/${k}.list" \
                    -f "${work}/crate-modules.awk" >"${parts}/${k}.records" &
            done
            wait
            cat "${parts}"/*.records | awk -v root="$root" -v join=1 -f "${work}/crate-modules.awk"
        ) >"${scratch}/modules" &
    fi
    if [ "${#compiler[@]}" -gt 0 ]; then
        awk_list crate-compiler "${compiler[@]}"
        awk -v root="$root" -v input_files="${work}/crate-compiler.list" -f "${work}/compiler.awk" >"${scratch}/compiler" &
    fi
    if [ -f "${root}/contrib/polytime-core/src/machine.rs" ] && [ -f "${root}/contrib/polyasm-format/src/operator.rs" ] && [ "${#library[@]}" -gt 0 ]; then
        awk_list crate-library "${root}/contrib/polyasm-format/src/operator.rs" \
            "${root}/contrib/polytime-core/src/machine.rs" "${library[@]}"
        awk -v root="$root" -v input_files="${work}/crate-library.list" -f "${work}/intrinsic.awk" >"${scratch}/intrinsic" &
    fi
    crate_runner_reports "${manifests[@]}" >"${scratch}/runner" &
    wait
    cat "$scratch"/* | layout_scope "$@"
    rm -rf -- "$scratch"
}

###########################################################
#   File Collection                                       #
###########################################################

toml_files=()
gitmodules_files=()
pattern_files=()
rust_files=()
markdown_files=()
text_files=()

# Programs and file lists live in the scratch directory `work`: awk reads
# each program through `-f` and each list through `input_files` or
# `input_lists`, so every argument stays small whatever the size of the
# tree.
work=''

# Writes the awk program joined from the parts it takes to
# `<work>/<name>.awk`.
awk_program() {
    local name="$1"
    shift
    printf '%s\n' "$@" >"${work}/${name}.awk"
}

# Writes its arguments, one per line, to `<work>/<name>.list`.
awk_list() {
    local name="$1"
    shift
    printf '%s\n' "$@" >"${work}/${name}.list"
}

# The programs of every stage.
awk_programs() {
    local awk_code
    awk_code="$(sed -n '/^function code(/,/^}$/p' <<<"$awk_rust")"
    awk_program toml "$awk_common" "$awk_toml"
    awk_program gitmodules "$awk_common" "$awk_gitmodules"
    awk_program patterns "$awk_common" "$awk_patterns"
    awk_program markdown "$awk_common" "$awk_markdown"
    awk_program arrogant "$awk_common" "$awk_arrogant"
    awk_program layout-manifest "$awk_common" "$awk_layout_manifest"
    awk_program layout-tree "$awk_common" "$awk_layout_tree"
    awk_program layout-runner "$awk_common" "$awk_layout_runner"
    awk_program layout-vcs "$awk_common" "$awk_layout_vcs"
    awk_program layout-submodules "$awk_common" "$awk_layout_submodules"
    awk_program workspace "$awk_common" "$awk_git" "$awk_layout_manifest" "$awk_workspace"
    awk_program index "$awk_common" "$awk_git" "$awk_index"
    awk_program third "$awk_common" "$awk_git" "$awk_third"
    awk_program artifacts "$awk_common" "$awk_git" "$awk_artifacts"
    awk_program stat "$awk_common" "$awk_stat"
    awk_program text-git "$awk_common" "$awk_text_git"
    awk_program text-secret "$awk_common" "$awk_text_secret"
    awk_program text-third "$awk_common" "$awk_text_common" "$awk_text_third"
    awk_program text-rustfmt "$awk_common" "$awk_text_rustfmt"
    awk_program text-word "$awk_common" "$awk_text_common" "$awk_text_word"
    awk_program text-rules "$awk_common" "$awk_text_common" "$awk_text_rules"
    awk_program text-size "$awk_common" "$awk_text_size"
    awk_program rust-names "$awk_common" "$awk_sanctuary" "$awk_code" "$awk_rust_names"
    awk_program rust-emitted "$awk_common" "$awk_rust_emitted"
    awk_program rust "$awk_common" "$awk_rust" "$awk_sanctuary" "$awk_rust_bans"
    awk_program text-bans "$awk_common" "$awk_sanctuary" "$awk_text_bans"
    awk_program crate-component "$awk_common" "$awk_sanctuary" "$awk_crate_component"
    awk_program crate-service "$awk_common" "$awk_sanctuary" "$awk_code" "$awk_crate_service"
    awk_program crate-modules "$awk_common" "$awk_sanctuary" "$awk_code" "$awk_crate_modules"
    awk_program compiler "$awk_common" "$awk_code" "$awk_compiler"
    awk_program intrinsic "$awk_common" "$awk_intrinsic"
}

# A file inside a crate's `t[e]sts/` or `benches/` directory, which the
# `harness` kind reports as a whole; the line kinds read the crate's
# product code.
harness_file() {
    local rel="$1" crate
    case "/${rel}" in
    */t[e]sts/* | */benches/*) ;;
    *) return 1 ;;
    esac
    crate="${rel%%/t[e]sts/*}"
    [ "$crate" != "$rel" ] || crate="${rel%%/benches/*}"
    [ -f "${root}/${crate}/Cargo.toml" ]
}

# Every file of the scan feeds the r[e]fus scan; the other kinds read the
# files outside `benchmarks/`, `.claude/` and `data/`.
classify() {
    local file="$1"
    local name="${file##*/}"
    local rel="${file#"${root}/"}"
    case "/${rel}" in
    /3rd/* | /build/* | */target/* | */node_modules/* | */.git/* | \
        */__pycache__/* | */.venv/* | */vendor/* | */vendor-*/*)
        return
        ;;
    esac
    harness_file "$rel" && return
    text_files+=("$file")
    case "/${rel}" in
    /benchmarks/* | /.claude/* | /data/*) return ;;
    esac
    case "$name" in
    *.toml) toml_files+=("$file") ;;
    .gitmodules) gitmodules_files+=("$file") ;;
    .gitignore | .containerignore | .containerinclude | .dockerignore | \
        .gitattributes | .ignore | .npmignore | .prettierignore)
        pattern_files+=("$file")
        ;;
    *.rs) rust_files+=("$file") ;;
    *.md) markdown_files+=("$file") ;;
    esac
}

collect() {
    local path="$1" file
    if [ -f "$path" ]; then
        classify "$path"
        return
    fi
    while IFS= read -r -d '' file; do
        classify "$file"
    done < <(
        find "$path" \
            \( -type d \( \
            -path "${root}/3rd" -o -path "${root}/build" -o -name target \
            -o -name node_modules -o -name .git -o -name __pycache__ \
            -o -name .venv -o -name vendor -o -name 'vendor-*' \
            \) -prune \) -o -type f -print0
    )
}

###########################################################
#   Rustfmt                                               #
###########################################################

# The edition of the nearest manifest, read once per directory.
declare -A edition_cache=()

# Sets `edition` for a directory.
edition_of() {
    local dir="$1" seen
    local -a visited=()
    edition=''
    while :; do
        if [ -n "${edition_cache[$dir]+set}" ]; then
            edition="${edition_cache[$dir]}"
            break
        fi
        visited+=("$dir")
        if [ -f "${dir}/Cargo.toml" ]; then
            edition="$(sed -n -E 's/^[[:space:]]*edition[[:space:]]*=[[:space:]]*"([0-9]+)".*/\1/p' "${dir}/Cargo.toml" | head -n 1)"
            edition="${edition:-2024}"
            break
        fi
        if [ "$dir" = "$root" ] || [ -z "$dir" ]; then
            edition='2024'
            break
        fi
        dir="${dir%/*}"
    done
    for seen in "${visited[@]}"; do
        edition_cache[$seen]="$edition"
    done
}

# The dealt lists run in parallel, each into a file of its own, so their
# lines stay whole.
format_report() {
    local edition="$1" scratch list
    shift
    scratch="$(mktemp -d -p "$work")"
    deal_files "${scratch}/lists" "$@"
    for list in "${scratch}"/lists/*; do
        [ -f "$list" ] || continue
        xargs -d '\n' -r rustfmt --edition "$edition" --unstable-features --skip-children \
            --config-path "${root}/.rustfmt.toml" --check <"$list" >"${list}.out" 2>&1 &
    done
    wait
    cat -- "$scratch"/lists/*.out 2>/dev/null |
        sed -n -E \
            -e 's#^Diff in (.*):([0-9]+):$#\1:\2: rustfmt: rustfmt rewrites this hunk#p' \
            -e 's#^[[:space:]]*--> (.*):([0-9]+):[0-9]+$#\1:\2: rustfmt: rustfmt stops on a parse error here#p' |
        sed -e "s#^${root}/##"
    rm -rf -- "$scratch"
}

rustfmt_reports() {
    local file edition
    local -A groups=()
    local -a sources=()
    for file in "${rust_files[@]}"; do
        edition_of "${file%/*}"
        groups[$edition]+="${file}"$'\n'
    done
    for edition in "${!groups[@]}"; do
        mapfile -t sources < <(printf '%s' "${groups[$edition]}")
        format_report "$edition" "${sources[@]}"
    done
}

###########################################################
#   Main Function                                         #
###########################################################

main() {
    local path
    local -a paths=()
    for path in "$@"; do
        if [ ! -e "$path" ]; then
            printf '%s: %s names an absent path\n' "$program" "$path" >&2
            exit 2
        fi
        path="$(realpath -- "$path")"
        case "$path" in
        "$root" | "${root}"/*) paths+=("$path") ;;
        *)
            printf '%s: %s lies outside the repository; the scan reads repository paths alone\n' "$program" "$path" >&2
            exit 2
            ;;
        esac
    done
    if [ "${#paths[@]}" -eq 0 ]; then
        paths=("$root")
    fi

    # Every stage runs from the repository root, with its toolchain.
    cd -- "$root" || exit 2
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    awk_programs
    for path in "${paths[@]}"; do
        collect "$path"
    done

    # Generated sources carry their generator's layout.
    if [ "${#rust_files[@]}" -gt 0 ]; then
        mapfile -t rust_files < <(
            printf '%s\0' "${rust_files[@]}" |
                xargs -0 -r grep -L -m 1 -E '@generated|automatically generated' -- 2>/dev/null
        )
    fi

    # Every stage runs in parallel into a file of its own.
    local reports scratch
    scratch="${work}/reports"
    mkdir -p -- "$scratch"
    run_awk() {
        local out="$1" name="$2"
        shift 2
        if [ "$#" -gt 0 ]; then
            awk_list "$out" "$@"
            awk -v root="$root" -v wide="$wide" -v zero="$zero" -v input_files="${work}/${out}.list" \
                -f "${work}/${name}.awk" >"${scratch}/${out}"
        fi
    }
    run_awk toml toml "${toml_files[@]}" &
    run_awk gitmodules gitmodules "${gitmodules_files[@]}" &
    run_awk patterns patterns "${pattern_files[@]}" &
    run_awk markdown markdown "${markdown_files[@]}" &

    # The r[e]fus scan reads, byte-wise, the text files that spell the family.
    if [ "${#text_files[@]}" -gt 0 ]; then
        (
            mapfile -t text_files < <(
                printf '%s\0' "${text_files[@]}" |
                    LC_ALL=C xargs -0 -r grep -l -I -E '[Rr][Ee][Ff][Uu][Ss]' -- 2>/dev/null
            )
            LC_ALL=C run_awk arrogant arrogant "${text_files[@]}"
        ) &
    fi
    rust_reports >"${scratch}/rust" &
    if [ "${#rust_files[@]}" -gt 0 ]; then
        rustfmt_reports >"${scratch}/rustfmt" &
    fi
    script_reports >"${scratch}/script" &
    layout_reports "${paths[@]}" >"${scratch}/layout" &
    tree_reports "${paths[@]}" >"${scratch}/tree" &
    text_reports "${paths[@]}" >"${scratch}/text" &
    crate_reports "${paths[@]}" >"${scratch}/crate" &
    wait

    # Stages that read one rule from two sides print the same line; the
    # whole line sorts after its path and line number, so copies meet. The
    # reports under the sanctuary, the open math module aside, take the
    # `sanctuary` kind with the breached kind leading the message, for the
    # permanent sanctuary rule to settle.
    reports="$(
        cat "$scratch"/* 2>/dev/null |
            awk '
                match($0, /^crates\/wasm-direct-(core|http|bindgen|http-bindgen|kernel|utils)\/[^:]*:[0-9]+: /) && $0 !~ /^crates\/wasm-direct-core\/src\/math\// && $2 !~ /^sanctuary/ {
                    $0 = substr($0, 1, RLENGTH) "sanctuary: " substr($0, RLENGTH + 1)
                }
                {
                    print
                }
            ' |
            sort -t ':' -k1,1 -k2,2n -k3 | uniq
    )"

    local count=0
    if [ -n "$reports" ]; then
        printf '%s\n' "$reports"
        count="$(printf '%s\n' "$reports" | wc -l)"
    fi
    if [ "$count" -eq 1 ]; then
        printf '%s: 1 report\n' "$program" >&2
    else
        printf '%s: %d reports\n' "$program" "$count" >&2
    fi
    [ "$count" -eq 0 ]
}

main "$@"
