# PolyASM support-crate design

Scope: `contrib/polyasm`, `contrib/polyasm-format`, `contrib/polyasm-frontend`,
`contrib/polyasm-host`, `contrib/polyasm-cargo-example` and every `crates/` file PolyASM
edits, each named in BLAME.md — the PolyASM Rust that is neither compiler, runtime nor
`polytime` CLI. Anything not described here is removed.

## 1. `polyasm-format` — the wire

The leaf crate: `#![no_std]` with `alloc` and **no dependency at all**, so every consumer
reads one definition; `little_endian_cursor!` and `little_endian_writer!` declare every
fail-closed codec cursor and buffer once, each site naming only the accessors it reads.

- **`container.rs`, `section.rs`, `error.rs`, `limits.rs`** — the v5 envelope: a
  28-byte header (`POLY`, version `5`, `HAS_SECTIONS`, payload length, pages, entry,
  function and source counts), the domain records, then a section table keyed by kind,
  version and length. Integers are little-endian container storage, not a target byte
  order, and an unknown section kind round-trips without authority.
- **`pulley/`** — the canonical Pulley32 image: functions (name, linkage, calling
  convention, `AbiParam` signature, code, relocations), data, and a syscall-ID field whose
  `NO_SYSCALL_ID` sentinel marks a local definition. An import must name a registered
  syscall, carry no code or relocation, and match its descriptor.
- **Atomic table.** Upstream Pulley names no atomic and no fence, so PolyASM owns
  `323..=421`: 14 operations × 7 spellings, then the fence, an opcode derived from operation
  and spelling — the one stable table the backend emits from and every lane decodes.
- **`board.rs`, `syscall.rs`, `work.rs`** — the immutable board ABI and the two closed
  numeric namespaces replacing imports and exports. A board carries its clock, eight-class
  cycle table, atomic implementation, target and diagnostic item;
  `polyasm_for_each_fpga_board!` is the single source of both these constants and the public
  architecture types. A syscall `Descriptor` carries the audit name and typed signature,
  `by_id` the only execution-authoritative lookup. A work `Table` holds the heap allocator
  pair and works sorted by identity, each five role indexes and a manifest; a loader
  dispatches numbers, never names.
- **`native.rs`** — prelinked PIC sections for x86-64, AArch64 and RISC-V 64: an `unsafe
extern "C" fn(*mut u8) -> u64` entry over a fixed 64-byte context (memory, data and stack
  spans, the syscall thunk, host state) and a static admission list, and no runtime symbol
  or relocation table.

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
  `Source` keeps exact bytes for debug-profile Rust recovery. `AlwaysScope` records what the
  producer reported for a function, closure, statement or range; serialized, those bits are
  audit metadata, reanalyzed rather than trusted.
- **`encode.rs`, `decode.rs`, `format.rs`, `error.rs`** — deterministic codecs over fixed
  record sizes; `encode` verifies first and `decode` last, so an invalid module has neither
  an encoded nor a decoded form.
- **`verify.rs`** — the single structural authority: limits; registers whose prefix is
  exactly the parameters; canonical operand form, so an unused field holds its sentinel;
  typed calls and syscalls against the callee's signature; in-range branch targets and a
  terminator-terminated body; and an `AlwaysScope` sequence over the one partition
  `always_block_starts` publishes, which a consumer refining it restates its proofs into.
  Memory is fixed, so `MemoryGrow` is rejected. `PortableFallback` is cross-checked against
  exactly one `Pulley32` section — same entry and count, name for name, and an
  ABI-compatible or opaque-internal signature — and is that function's only instruction.
- **`disassemble.rs`, `limits.rs`, `lib.rs`** — deterministic AI-readable text with no path
  back, recovery being the compiler's; and the language constants, `PAGE_SIZE` 65 536 and
  `LINEAR_MEMORY_BASE`.

## 3. `polyasm::property` — the `Always` types

The vocabulary the compiler attaches evidence to: types, not analysis. 16 `Property`
markers, 12 virtual `Architecture` types and the boards from the shared board macro;
`Current` is `Polyasm` on the target and `Host` elsewhere.

- **Two spellings of one trait.** On the target, `Always<T, Arch>` is the compiler-owned
  `polyasm_always` generic auto trait; off target it is a bound over the unsafe
  `CompilerEvidence` boundary, with `NotAlways` and `CompilerStaticClockEvidence<Arch,
CYCLES>` its counterparts. Each carries `#[diagnostic::on_unimplemented]`, so a failure
  reads like a `Send` error.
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

`compile_rust`, `compile_c` and `compile_cpp` produce a verified `polyasm::Module` over
`polyasm` and `wasm-direct-core` alone — no parser generator, no generated runtime, no build
hook: target, device and telemetry decisions are downstream, and `Current` stands.

- **Pipeline.** `lexer.rs` is an allocation-free token source in which `#` lines and both
  comment forms are lexical trivia, so `#include` never opens a file; `parser.rs` with
  `parser/expression.rs` reduces that one token stream by self-authored recursive descent
  from a Rust or a C entry, one precedence table per language, Rust comparison
  non-associative; `lowering/` type checks; `emitter.rs` emits and re-runs `polyasm::verify`.
- **Subset.** Functions over the six scalars; `let`, assignment, `if`, `while`, `return`,
  calls, the operators and both select forms, every path returning. A debug profile keeps
  the exact source bytes and one location per instruction.
- **Hints.** A `while` loop must carry a statically proven finite bound — one monotonic
  counter against one literal, a known initial value, a mutable counter, no overflowing
  update — and that bound becomes the `Machine` hint, so an unbounded loop is an error, not
  a hint-free loop. `wrap fn` adds a `Compiler` prediction on each lowered conditional
  branch and one function-wide `Runtime` key from the function name: a stable namespaced
  number, never a telemetry protocol.

## 5. `polyasm-host` — the numeric core host ABI

Bridges `polyasm-runtime`'s `Host`/`PortableHost` onto the linked `wasm-direct-core` runtime,
owning no engine, placement or format knowledge beyond the syscall descriptors and ABI types;
`map_result` is its only error translation, an unmapped category becoming `InvalidData`.
`lib.rs` declares the two repetitions once: `portable_host_override!`, `fixed_test_memory!`.

- **`core_host.rs`** — `CoreAbi` receives guest offsets and a `dyn PortableGuestMemory`,
  never an ambient pointer, and the default `UnavailableCoreAbi` refuses everything.
  `CorePortableHost` validates `CORE_IDS` against the descriptor table at construction,
  checks arity and range before and after dispatch, and refuses `Host::syscall`.
- **`budgeted_core_host.rs`** — request-local byte admission: the full requested length is
  charged before the operation, short and failed transfers are not refunded, and unbounded
  ePipe run and spawn calls are unsupported. `finalize_work` moves no bytes and passes
  through unbudgeted; swallowing it would deallocate fixed memory a child lease still owns.
- **`linked_core_abi.rs`** — the bridge to linked builtins (clock, filesystem, pipe, socket,
  and ePipe under `epipe-runtime`). Only entries completing before they return NIL are
  exposed: the call runs in one guest-memory scope over the fixed allocation, the return
  slot is bounds-, alignment- and overlap-checked against every guest range, and an escaping
  child is leased, dropped there and reported unsupported. `LinkedWorkCoreAbi` may return
  real child IDs: it leases before exposing one, and `finalize_work` closes the subtree
  while the parent is still alive.

## 6. `crates/` — the gateway, its measurement client and the core beneath

`src/gateway/polyasm.rs` under feature `polyasm-engine`; `gateway-wasmtime` is the compared
engine, `gateway.rs` feature-selects that set so a build refuses a kind with no engine, and
neither closure reaches the other. `watcher.rs` decides a kind by file extension alone,
admitting `.poly` beside `.so` and `.wasm`, so `services/s3` is served unchanged, dropping
Wasmtime deletes one arm, and `bench.rs` under `main.rs`'s `bench` feature refuses `.poly`.
`wasm-direct-core` names no suite feature: `imp_abort`, `path` tests, `PAGE_EXP` and each
`epipe` item carry their own gate. `work::compiler_id("rpc", "http")` is a `const`, so the
loader dispatches a number. Five nonzero operator boundaries — Poll, heap alloc and heap
dealloc calls, input and output bytes — become one `WorkDemand::service_budget`, `Workload {
queries: 1, .. }` and a `BudgetedCorePortableHost` reset before each request. The registered
factory holds only the host-free `Send + Sync` `PolyasmWorkModule`; each handler installs one
`LinkedWorkCoreAbi` over one reused fixed-memory work. A request finalizes real `Dealloc`,
then fails closed unless its selected-plan join, optimal plan and four-lane coverage verify;
each artifact's first success publishes one `POLYASM_WORK_EXECUTION` record.

`src/bench_http.rs` under feature `bench-http` is the signed S3 measurement client and
carries no execution engine, so one binary measures both one-engine gateways. `--s3-datetime`
fixes the signature, so one signed encoding is replayed by every warmup and sample and only
the round trip is timed. A `PUT` body defaults to the streaming `aws-chunked` payload the
unchanged object routes require, its seed signature covering a `content-length` known before
the first chunk is signed; `--transfer-encoding-chunked` and `--chunk-header-byte-delay-ms`
write one chunk per transfer, and `--timeout-ms` is observed at every I/O boundary.
`wasm-direct-s3v4` owns the client half of its verifier and `wasm-direct-http` an
`HttpMethod: FromStr`, so no canonicalization or method table exists twice. One `key=value`
line reports the `--samples` median.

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
- No native byte order: opcode identity in the 16-byte instruction and the Pulley atomics
  alike, so an unnamed access has none. No digest or checksum: explicit magic, version,
  length and record checks reject every malformed container; only `work::compiler_id` folds.
- No `libc`, no external runtime, no shell script, no verification-only crate or code path:
  `wasm-direct-core` is the only operating-system boundary, reached through an explicit
  `polyasm-host` provider whose features are named one by one, never a suite such as `std`.
