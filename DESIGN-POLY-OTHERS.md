# PolyASM support-crate design

Scope: `contrib/polyasm`, `contrib/polyasm-format`, `contrib/polyasm-frontend`,
`contrib/polyasm-host`, `contrib/polyasm-cargo-example`, `contrib/demo-cxl-guest-runner` and every `crates/` file PolyASM
edits, each named in BLAME.md — the PolyASM Rust that is neither compiler, runtime nor
`polytime` CLI. Anything not described here is removed.

## 1. `polyasm-format` — the wire

The leaf crate: `#![no_std]` with `alloc` and **no dependency at all**, so every consumer
reads one definition; `little_endian_cursor!`/`little_endian_writer!` declare each codec
cursor and buffer, `polyasm_supported_host!` rule 7's Linux x86_64/aarch64/riscv64 gate.

- **`container.rs`, `section.rs`, `error.rs`, `limits.rs`** — the v6 envelope: a
  28-byte header (`POLY`, version `5`, `HAS_SECTIONS`, payload length, pages, entry,
  function and source counts), the domain records, then a section table keyed by kind,
  version and length. Integers are little-endian container storage, not a target byte
  order, and an unknown section kind round-trips without authority. The absent-entry sentinel gains authority only from one verified `WorkLifecycle` section.
- **`executable/`, `pulley/`** — public executable v1 owns distinct ABI/linkage/relocation types plus a length-framed, private-opcode instruction stream. Pulley enters only at one-way compiler translation and never appears decoded/runtime. Functions hold name/linkage/calling convention/typed signature/framed instructions/relocations; data has a syscall-ID whose `NO_SYSCALL_ID` marks local definitions. Imports must name registered syscalls, have no code/relocation and match descriptors.
- **Atomic table.** Upstream Pulley names no atomic and no fence, so PolyASM owns
  `323..=421`: 14 operations × 7 spellings, then the fence, an opcode derived from operation
  and spelling — the one stable table the backend emits from and every lane decodes.
- **`board.rs`, `syscall.rs`, `work.rs`** — the immutable board ABI and the two closed
  numeric namespaces replacing imports and exports. A board carries its clock, eight-class
  cycle table, atomic implementation, target and diagnostic item; `polyasm_for_each_fpga_board!`
  is the single source of these constants and the public architecture types. A syscall
  `Descriptor` carries the audit name and typed signature, `by_id` the only
  execution-authoritative lookup. A work `Table` holds the heap allocator pair and works
  sorted by identity, each five role indexes and a manifest; a loader dispatches numbers,
  never names.
- **`native.rs`** — prelinked PIC sections for x86-64, AArch64 and RISC-V 64: an `unsafe
extern "C" fn(*mut u8) -> u64` entry over a fixed 64-byte context (memory, data and stack
  spans, the syscall thunk, host state) plus a static admission list; no runtime symbol or
  relocation table.

## 2. `polyasm` — the bytecode

`#![no_std]` with `alloc` over `polyasm-format` alone, re-exporting the container names
and its `stable_enum!`. `std = []` gates no item, no dependency and no test.

- **`instruction.rs`** — the fixed 16-byte `#[repr(C)]` instruction: opcode, type, three
  `u16` registers and an `i64` immediate, `UNUSED_REGISTER` marking an absent operand. Byte
  order is opcode identity: load, store and the seven integer atomics — add, and, exchange,
  or, xor, load (`0x3d`, `0x55`), store (`0x3e`, `0x56`) — carry a little and a big
  spelling, so `Opcode::byte_order` is derived and no opcode means the machine's order.
- **`model.rs`** — `Module` (pages, entry, functions, sources, sections) and `Function`
  (name, params, registers, result, code, hints, locations, `Always` scopes, source);
  `Source` keeps exact bytes; debug adds a root scope, Rust records selecting typed recovery
  plus every source/location archive, never downgrade. `AlwaysScope` records what a producer
  reported for a function, closure, statement or range; serialized, those bits are audit metadata, reanalyzed, never trusted.
  `push_always_partition` is the one producer of that whole sequence: `root` over the callable, the stable mask per statement.
- **`encode.rs`, `decode.rs`, `format.rs`, `error.rs`** — deterministic codecs over fixed
  record sizes; `encode` verifies first and `decode` last, so an invalid module has neither
  an encoded nor a decoded form.
- **`verify.rs`** — the single structural authority: limits; registers whose prefix is
  exactly the parameters; canonical operand form, so an unused field holds its sentinel;
  typed calls and syscalls against the callee's signature; in-range branch targets and a
  terminator-terminated body; and an `AlwaysScope` sequence over the one partition
  `always_block_starts` publishes and `always_scopes` derives, which a consumer refining
  it restates its proofs into.
  Memory is fixed, so `MemoryGrow` is rejected. `PortableFallback` is cross-checked against
  exactly one `PolyasmExecutable` section — same entry and count, name for name, and an
  ABI-compatible or opaque-internal signature — and is that function's only instruction; Work-only modules may omit the ordinary entry, all others may not.
- **`disassemble.rs`, `limits.rs`, `lib.rs`** — deterministic AI-readable text with no path
  back, recovery being the compiler's; and the language constants, `PAGE_SIZE` 65 536 and
  `LINEAR_MEMORY_BASE`.

## 3. `polyasm::property` — the `Always` types

The vocabulary the compiler attaches evidence to: types, not analysis. 16 `Property`
markers, 12 virtual `Architecture` types and the boards from the shared board macro;
`Current` is `Polyasm` on the target and `Host` elsewhere.

- **Two spellings.** On the target `Always<T, Arch>` is the compiler-owned `polyasm_always`
  generic auto trait; off target a bound over the unsafe `CompilerEvidence` boundary, with
  `NotAlways` and `CompilerStaticClockEvidence<Arch, CYCLES>` its counterparts. Each carries
  `#[diagnostic::on_unimplemented]`, so a failure reads like a `Send` error.
- **No fabrication.** `Proof` and `StaticClockProof` have no safe constructor and no
  `Default`, and `StaticClockArchitecture` is sealed over the format crate's boards, so
  application code cannot mint one.
- **Exact time.** A `ClockSchedule` is `cycles / clock_hz`; `ClockEq` and `ClockOrd` are
  const traits comparing by `u128` cross-multiplication into a reduced `ClockDelta`, and
  overflow fails closed.
- **Compiler markers.** `require_always`, `require_not_always` and `bind_static_clock` are
  compiler-only items kept in MIR by diagnostic item and take a function item or closure, a
  function pointer not naming the body; `require_statement` marks and returns one expression.
- **Selection.** `invoke_static_faster_exact`, `invoke_static_faster_proven` and
  `invoke_static_faster_on` are the only static-clock comparisons: each is a diagnostic item
  whose body is never walked, so collection roots the selected side alone; an ordinary host
  panics in `_on`. `invoke_runtime_faster` uses `TickSample`s.

## 4. `polyasm-frontend` — Rust, C and C++ subsets

`compile_rust`/`compile_c`/`compile_cpp` produce a verified `polyasm::Module` over `polyasm`
and `wasm-direct-core` alone — no parser generator, generated runtime or build hook: target,
device and telemetry decisions are downstream, and `Current` stands.

- **Preprocessor.** `preprocess.rs` runs on the C and C++ entries alone, before
  tokenization: `#include` opens a unit through the caller's `IncludeResolver`, default
  `NoIncludes`, so an unresolved header stays trivia and a freestanding `<stdint.h>` still
  names lexer keywords alone; object- and function-like `#define`/`#undef` expand under a
  re-entry guard, `#if`/`#ifdef`/`#ifndef`/`#elif`/`#else`/`#endif` fold `defined` and
  integer constants, `#pragma once` and a nesting bound stop cycles, and `#error`, an
  unknown directive, and `#`/`##` in a body all fail; a trailing `\` splices a directive and
  comment state carries across lines, so a commented directive is not one. It yields one
  expanded text plus ordered segments, so every opened unit is retained byte-exactly as its
  own `Source` and each token keeps its own unit, line and column, expanded bytes keeping
  the invocation's. Rust stays one verbatim unit, its `#` attributes lexical.
- **Pipeline.** `lexer.rs` is an allocation-free token source over that text where `#` lines
  and both comment forms are trivia; `parser.rs` with
  `parser/expression.rs` reduces it by self-authored recursive descent, one precedence table
  per language, Rust comparison non-associative; `lowering/` type checks; `emitter.rs` emits
  each `fn`'s automatic scopes, excluding nothing, and re-runs `polyasm::verify`.
- **Subset.** Functions over the six scalars; `let`, assignment, `if`, `while`, `return`,
  calls, the operators and both select forms, every path returning; one token table folds
  every `op=` into `place = place op value`, so no second statement shape reaches lowering;
  a debug profile keeps every retained unit's exact bytes and one location per instruction.
- **Raw pointers (rule 18).** Rust adds `&name`, `as *const T`/`as *mut T` and a valued
  `unsafe { .. }`: a pointer is a `U32` address in one module-wide static frame skipping 0, an
  address-taken name owning an 8-byte slot `StoreLittle`d at its `let`, each assignment and
  parameter entry; `*b` is a real pointee-width `LoadLittle` (rule 27 order), never a fold.
  Lost shared-ness, non-pointer deref and a self-reachable `fn` are refused.
- **Hints.** A `while` must carry a proven finite bound — one monotonic counter against one
  literal, a known initial value, a mutable counter, no overflowing update — which becomes
  the `Machine` hint, so an unbounded loop is an error, not a hint-free loop. `wrap fn` adds
  a `Compiler` prediction on each lowered conditional branch and one function-wide `Runtime`
  key from the function name: a stable namespaced number, never a telemetry protocol.

## 5. `polyasm-host` — the numeric core host ABI

Bridges `polyasm-runtime`'s `Host`/`PortableHost` onto the linked `wasm-direct-core` runtime,
owning no engine, placement or format knowledge beyond the syscall descriptors and ABI types;
`map_result` is its only error translation, an unmapped category becoming `InvalidData`; tests consume the demo runner's public `epipe_cxl` provider through its crate boundary, never its source path.
`lib.rs` declares the two repetitions once: `portable_host_override!`, `fixed_test_memory!`.

- **`core_host.rs`** — `CoreAbi` receives guest offsets and a `dyn PortableGuestMemory`,
  never an ambient pointer, and the default `UnavailableCoreAbi` refuses everything.
  `CorePortableHost` validates `CORE_IDS` against the descriptor table at construction,
  checks arity and range before and after dispatch, and refuses `Host::syscall`.
- **`budgeted_core_host.rs`** — request-local byte admission: the full requested length is
  charged before the operation, short and failed transfers are not refunded, unbounded ePipe
  run and spawn calls unsupported. `finalize_work` moves no bytes and passes through
  unbudgeted; swallowing it would deallocate fixed memory a child lease still owns.
- **`linked_core_abi.rs`** — the bridge to linked builtins (clock, filesystem, pipe,
  socket/stream, ePipe under `epipe-runtime`). Normal `runtime` selects only core `runtime`
  and named builtins; concrete `edma-blocking` is dev/test. Only entries completing before NIL
  are exposed in one guest-memory scope over fixed allocation; the return slot is bounds-,
  alignment- and overlap-checked against every guest range, and an escaping child is leased,
  dropped there and reported unsupported. `LinkedWorkCoreAbi` may return real child IDs: it
  leases before exposing one (multishot accept included), `finalize_work` closing the subtree
  while the parent lives. Filesystem entries reach the OS only through core builtins, `rmdir`
  included, so the crate declares no `libc`.

## 6. Host gateways, comparison runners and the core beneath

`src/gateway/polyasm.rs` (`polyasm-engine`) is disjoint from `gateway-wasmtime`.
`gateway/evidence.rs` accepts only `s3`, `get-http` or `log-filter-http` tags and, without
basename authority, joins loaded bytes/request cell/actual completion/response oracle.
Only `watcher.rs` chooses `.poly`/`.so`/`.wasm`; unchanged S3/HTTP guests share one gateway.
wasm-direct-core has no suite feature; no-std gates cover abort/allocator, path/page and ePipe/runtime TLS. Node/NodeInstance closes zero-source Consumed; three no-std facades import protected pipe/FileSrc/Sha256Sum. CXL headers: host-only; PolyASM: no medium endian. foreign-lang-items keeps allocator/exports artifact-owned. fd Drop/close/transfer consumes once; borrow never closes. Futures pin pre-poll. Connect owns address, awaits POLLOUT, checks SO_ERROR. Const work::compiler_id("rpc","http") dispatches numerically.
Nonzero poll/heap/I/O budgets form service_budget over one-query Workload and reset BudgetedCorePortableHost; required nonzero instructions-per-invocation sets Limits.fuel. The factory retains the module. First untagged alone measures a disposable lifecycle; tagged never. Cancellation drops future/lease. Handlers cache optimum, reset host, finish Dealloc/reinitialize, and evict errors. Hello v2/S3 v7 bind digest/optimum/typed output and ordered nonempty lane:target:engine:invocation:epoch:region:completion receipts; lane/engine counts differ from S3's four retained candidates/cells.

Core `Filesystem` owns `rmdir_raw` on every eDMA: blocking `rmdir`, io_uring `UnlinkAt`+`AT_REMOVEDIR`, tokio delegating.
Blocking dev/test eDMA: no EAGAIN self-wake; EBADF Err. I/O/accept leases one OFD; splice two. Syscalls use leases; poll(-1) dups. Cancel clears waker→eventfd→join. RAII permits=64; overflow EBUSY; exits return it. Connect owns OFD, waits. Runtime parks only for valid-target raw wakers; inbox lock+unpark closes pre/post-park/last-drop; else block_on fails. io_uring retries -EAGAIN; other negative CQEs Err.

Pre-Cargo: CARGO_INCREMENTAL=0. Python hashes sorted path+bytes for regular nonsymlink rustc/Cargo, sole driver/backend SO, paired host/PolyASM rlib/rmeta and sole host libstd SO; hardlinks valid. GUEST_TARGET: equal bytes reuse; change switches retained dir; post-PolyASM digest matches. Roles reuse crates. Exact sudo -n binds engine UID/capability/kernel+BPF fingerprints, probes routes/responses, pairs raw intervals; runners bind numeric foo/bench-empty, 42 and bytes.
s3v4 owns signing; HTTP owns methods/body prefetch/URL serde/core paths. Content-Length streams exact raw bytes; only chunked transfer parses chunks. Artifact inference excludes pacing; route-client groups die at the 30s deadline. HTTP readiness/warmup/measured calls use monotonic()+30s; readiness=min(call,route). Client/gateway sessions/PGIDs separate; cleanup: TERM→KILL→communicate→group-gone.

## 7. `polyasm-cargo-example` — the mixed guest

One `#![no_std]` `cdylib`+`rlib` over `polyasm` alone, the stage1 probe plain `cargo build
--target polyasm-unknown-unknown` produces: no runner, target JSON, adapter, `#[cfg]`, `cfg!`
or macro invocation, a null allocator and a looping panic handler — one artifact, every lane.

- **`verify_offload_matrix`** is the proof surface: each reachable body is decided on `Ebpf`,
  `Xdp`, `Fpga` and `Wasm32`, a floating closure on four and a closed one on three, and
  `require_statement` covers three ranges. `ebpf_only`, its `ebpf_only_u32` wrapper and
  `fixed_pointer_filter` prove eBPF, XDP and `Wasm` and disprove `Verilog`; `ebpf_user_only`
  disproves `XDP` and `LinuxSafe`; `verilog_only` and `tier_difference` disprove eBPF and XDP
  over open parameters; `wasm_only` and `wasm_only_bits` disprove every device lane, the
  latter by explicit little-endian bytes, the only pre-typeck conversion.
- **Selection.** `bind_static_clock` with `invoke_static_faster_proven` and
  `invoke_static_faster_exact` over registered board pairs drop the slower body; a proof
  subject is an offload root, so it carries no row. `arch::Current` proves itself and ranks a
  pair through `invoke_static_faster_on`, which takes no cycle literal and selects only on a
  dominating normalized profile, deciding the faster body on the current architecture as well
  as a named board; `invoke_runtime_faster` decides a function and two closures by ticks.
- **`polyasm_entry`** or-s fourteen `value ^ expected` differences, returning zero only when
  every lane gave its bit-exact constant; `#[inline(never)]` keeps each body its own. Every
  named category also decides `LinuxSafe`; reaching the surface's closure literals, the entry
  disproves eBPF, XDP and `Verilog` and claims none: absence of proof is not a disproof.

## 8. Boundaries and rules

- Dependencies run one way: `polyasm-format` → `polyasm` → `polyasm-frontend`,
  `polyasm-runtime` → `polyasm-host` → the gateway. Only the gateway runs a program: no crate
  selects a target or plans placement — the compiler, `polyasm-runtime` and `polyasm-cli` do.
- No native byte order anywhere: opcode identity alone names one. No digest or checksum:
  explicit magic, version, length and record checks reject every malformed container; only
  `work::compiler_id` folds.
- One crate/API owns each campaign schema/scalar ePipe provider/getrandom/rust build-helper/Cranelift wrapper flag/portable-atomic version/detect/outline/table/lock/macro/intrinsics/interrupt source; inclusions never reverse. No `libc`, external runtime, shell script, or verification-only crate/code path:
  `wasm-direct-core` is the only operating-system boundary, reached through an explicit
  `polyasm-host` provider whose features are named one by one, never a suite such as `std`.
