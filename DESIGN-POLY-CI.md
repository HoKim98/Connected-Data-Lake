# PolyASM verification design

Scope: PolyASM-verifying Rust — `#[cfg(test)]` under `contrib/polyasm*/src/**`,
those crates' `tests/`/`benches/`, `crates/wasm-direct-core/src/fd.rs`,
`3rd/contrib/rust/tests/ui/polyasm/**` — plus tracked `hack/polyasm/`;
undescribed files are deleted.

## 1. The gate

`validate.sh` is the no-arg gate; one Just recipe calls it; Tier-1 pins test-source bytes, identical guide blocks, five closed root fences, commands, heredocs, ELF oracles and `sudo -n`.

- **One discarded tree; production only where measured.** Validation owns
  `${POLYASM_VALIDATE_WORK}`: per-run `run` scratch over persistent
  `native`/`guest` caches, so a rerun is warm; prior scratch, binaries,
  uplifted `.poly` and stale scratch/router trees precede Cargo. Only the
  ePipe pair, Q6 runner and bench-HTTP gateway/client keep production; all
  else, guest `.poly` included, is dev but `hello-world`, whose jiff fails the
  endian rule below dev opt-level. `measured` prints
  `measured<TAB>module<TAB>ns` from its two `date +%s%N` reads before stamping
  EXECUTED/TIMED; no bound is asserted, none stated.
- **`.env` is the build-root and configuration surface.** The gate sources `${ROOT}/.env` when present; every literal — build root, work tree, target, toolchain, Q6, ePipe fold, ports, limits, fixture identity, counts — is `"${NAME:-<historical literal>}"`, so `$# -eq 0` holds and an absent `.env` still reproduces the run under `${ROOT}/target`. `POLYASM_VALIDATE_BUILD_ROOT=/mnt/build` moves every artifact to the NVMe and must match the uninterpolated `build.target-dir` of `.cargo/config.toml`. Since the sweeps delete under `${WORK}`, it must be absolute, two components deep and free of `//`, `..`, trailing slash and glob characters; `discard` re-rejects `..`; sweep globs need a literal prefix; all exit 70, so no override widens an `rm -rf`.
- **Style first.** Root resolution follows the fixed-list tool check; missing tools exit 127; non-Linux, failed `sudo -n true` or under 16 GB free on `/tmp` exits 77. Exact five-design/BLAME limits, formatting and manifest order precede every Cargo call; privileged README/Just commands use `sudo -n`, installers `-y`; validation never prompts.
- **No Git, no network, one CPU.** `3rd/contrib/rust/src/bootstrap/no-git/git`
  leads `PATH` and logs every attempt; Cargo is sparse-offline; patched checksums are exact duplicate-free JSON, index JSON duplicate-rejecting; both benches pin the lowest CPU through the owned
  `performance::affinity` API, never source inclusion.

## 2. Where a test lives

Tests live in the crate they test, not a verification crate; they run real code
and assert only on-tree paths. Assertions protected `crates`, `scenarios` or
`services` cannot satisfy are deleted.

- The inventory is discovered, not listed: `find contrib -path
  'contrib/polyasm*/Cargo.toml'`. Each package is named `polyasm*`, declares
  `default = []`, exposes exactly `std = []` enabling no feature of any crate,
  keeps every manifest group sorted, and opens each crate root with `#![no_std]`. Exact runtime axes and seven maximal non-`std` host closures are pinned;
  only the Cargo example proves its closure on the compiler-owned target. Exact depth/name/version/source-kind rows admit only canonical repository manifests with nearest-workspace version authority, or registry identities of PolyASM,
  `wasm-direct-core` and required Cranelift; it rejects renames, direct `libc`, generators and every unknown.
  External validation scans names/BOM shebangs without entering target trees; link/regular `contrib` shells and fixture/scenario layouts fail.
- Crate APIs own eBPF/emit, ePipe, getrandom, portable-atomic, compiletest and Cranelift wrapper flags; no reverse includes.
- No external runtime or parser generator in production: Icarus Verilog,
  `wasm-tools`, Wasmtime and `bpftool` are test oracles only. The strict kernel
  adapter, the one source the process audit exempts, loads through raw
  `bpf(2)`; `cargo tree` and `ldd` fail the run on any other.

## 3. Format, language and proof suites

- **Format and byte order.** The 24 pinned `polyasm/tests/roundtrip.rs` identities cover deterministic
  encoding, truncation, branch/operand rejection, `wasm32`
  little-endian wide storage and malformed `Always` proofs. Positive conversions name little or
  big; `endian-nonobserving-operations.rs` keeps nested byte-slice tables and
  typed allocator metadata stores/addresses check-pass while native and bypass
  suites reject observation.
- **Three `always_diagnostic.rs` and two `static_clock_codegen.rs` identity-pinned cases** — drive the linked
  `rustc`: a failed proof gets its dedicated message, has no safe default
  construction, and is assumable only at the explicit unsafe boundary; an
  optimized static selection leaves no slow edge. The gate pins distinct eBPF titles and walkthroughs, Markdown mutual/index links, marker source, and both README surfaces.
- **Unit suites.** Exact identities pin 22 polyasm-lib, four ePipe-parser,
  six bench-HTTP, six HTTP URL/handler, eight PolyASM-gateway/evidence, both capability/endian proofs, every Cargo Work-entry boundary. HTTP closure and protected source are exact; suites cover tables, emitters, engines, ABIs.
- **`polyasm-frontend/tests/`** — `roundtrip.rs`: C, C++ and Rust sources
  compile, verify, execute and recover their exact bytes, BOM and CRLF; a C or C++ unit
  whose `#include`d headers really carry its macros, guards and `#if` recovers every opened
  unit byte-exactly too, an unresolved one opening none; every C and Rust `op=` is folded
  against Rust's own arithmetic. `wrap_hints.rs`: `wrap` hints reach each consumer, fabricating no
  static or branch fact; its key answers Prometheus and kprobe at one inlet.
- **`polyasm-host/tests/`** — they and the symmetric performance runner naturally import their adapter and the
  `demo-cxl-guest-runner` crate's feature-bounded public `epipe_cxl` provider. `epipe_guest_replacement.rs`
  runs an unchanged ePipe guest through the runtime; `epipe_exact_adapter.rs`
  is `harness = false`, dispatching seven `POLYASM_EPIPE_EXACT_MODE` values
  onto `clock`, `diagnostic`, `futex`, `guest`, `profile` and `qualification`.
- **`polyasm-runtime/tests/`** — all 13 `ebpf_userland_strict.rs` cases are
  identity/count-gated; the machine fails closed at exact instruction and execution limits, keeps
  call frames mutually unreadable, invalidates only caller-saved registers, and
  bars raw conformance programs from the private fixed-memory helpers.
  `mixed_function_offload.rs` is the identity/count-gated `#[ignore]`d privileged test matching preparation and backend through one indivisible execution identity across every
  tier-1 lane of one guest at once. Identity-and-count-gated `wasm_public_api.rs`
  invokes the public artifact through the internal engine and proves its profile public.
- **`polyasm-cli/tests/`** — both two-case `tier1.rs` and `tier2.rs` suites are identity/count-gated; they emit, validate and execute every
  tier-1 target through `polytime`, each artifact byte identical to the library
  emitter's and cross-checked with `bpftool`, `llvm-objdump`,
  `wasm-tools`/`iverilog`; Tier 2's exact ordered literal table covers `cuda`,`dpa`,`p4`,`ptx` via `ptxas`;
  five pinned `polytime.rs` cases cover C/C++ compile/validate/recover/run, one driving `-I`
  end to end: the same unit compiles to the `#else` arm without it, and `-o` restores the
  primary and its header byte-exactly into a tree recompiling to identical bytes; unit recovery/fallback fixtures name callable roots;
  `toolchain_entry.rs` pins one POBJ-v9-to-public callable identity. Over an inventory re-derived from disk,
  Manifest-bound `cargo_recovery/mod.rs` owns five ordered children, 38 identities; `actual_target` uses no-allocation/closed roots to prove no-fragment Function/Closure, call-transitive and Wasm-only typed-reinterpret Statement/ranges, positive/negative traits on the real target, MIR PCs/live bindings, BOM/CRLF bytes;
  release sources erased — `endian_diagnostics` and `entry_linking`; the latter links real
  core `alloc,foreign-lang-items` behind the PolyASM root's allocator, above
  shared `test_support.rs` and `mixed_artifact.rs`, split into `embedded_graph`,
  `entry_evidence`, `execution`, `lane_evidence`, `module_contract`, `report`,
  `runtime_contract`, `scope_contract`, `source_contract`; candidates bind function/u32 block; preparations bind u128 visits; routes join artifact, semantic operation, identity and engine: explicit Reinterpret uses internal Wasm, only graph fallback uses PolyASM machine.

## 4. eBPF conformance corpus

`contrib/polyasm-runtime/src/ebpf/conformance/`, pinned to Alan-Jowett/bpf_conformance
commit `5ec6ba9e02fcecb568e617855578710d1fedad87` with its subtree IDs.

- **The counts and both boundaries.** Six offline tests are exact-count gated;
  `corpus.rs` has 313 positives, `negative_corpus.rs` 45 raw and `negative_source.rs` 15 source-level
  negatives, the complete set. The 313 run on `EbpfFixedMemoryExecutor` over a
  real `LinearMemory`, returning the upstream value and writing nothing past
  their window. The 45 raw negatives fail with `UnsupportedInstruction` at pc
  0; each source case reproduces its upstream outcome — assembler or data
  reject, empty program, verifier reject at pc 0, result mismatch.
- **The kernel is the second oracle through the runtime raw-syscall boundary.** Every emitted opcode and `(0xc3 | 0xdb,
  immediate)` atomic must appear in an accepted
  case. Two `#[ignore]`d Linux tests each prove their `sudo` child printed `1
  passed`, as `require_test_count` does gate-wide, a nonmatching filter exiting
  0: the verifier rejects the 45 raw plus 3 representable source negatives, and
  socket/XDP objects pass `BPF_PROG_TEST_RUN` under `CONFIG_BPF_JIT_ALWAYS_ON`.
- **The import is re-derived.** Regular non-symlink archive and embedded tables
  feed pinned upstream assembler/parser through `c++`; exact re-import demands
  `bpf-conformance-source-import-pass positive=313 raw-negative=45
  source-negative=15`.

## 5. Verilog differential

`contrib/polyasm-runtime/tests/verilog_differential.rs`. Icarus is a test oracle:
`iverilog -g2012 -s testbench` compiles emitted RTL plus a testbench on stdin;
all seven identity/count-gated cases make `vvp` print `PASS` on three boards.

- **Scalar.** One function, 420 expected outputs over four integer types, six
  binary, ten compare and the unary operators. Cycles must match a per-board
  instruction-class latency oracle, outputs the value oracle, Icarus agreeing.
- **Atomics.** 108 cases (three boards × `u32`/`u64` × little/big × eight
  operators, compare-exchange both ways) plus 36 randomized at the first,
  second and last two word addresses, against a software oracle and Icarus.
  `polyasm-compiler/tests/fpga_atomic.rs` holds the board side: each board's
  atomic ABI, alignment rule and cycle count.
- **Rejection and protocol.** 12 misaligned or out-of-range atomics are refused
  by both layers — the emitter with `TargetIneligible`, the emulator with
  `UnsupportedInstruction` — as are load and store for every width and order.
  Held, reset and back-to-back handshakes and a two-atomic schedule land on
  ready cycle `operations * (POLYASM_ATOMIC_CYCLES + 3)` in both.

## 6. Performance gates

LANG rule 10 requires beating FERIVer (arXiv 2504.05284) and rule 20 observing
the Wasm guard-elision speedup; the RV32I ISS and RTL models live under
`contrib/polyasm-compiler/src/performance/`. The threshold is one integer,
`FERIVER_PEAK_INSTRUCTIONS_PER_SECOND = 5_310_000` (5.31 MIPS qsort, section
4.2), compared by exact integer arithmetic: equal fails.

- **Comparable work first.** `feriver_architecture.rs` counts allocations;
  its one identity-counted test runs one `Md5` verification at 50 % error: it
  must allocate zero, compare 33 state words (32 GPRs plus PC) per retired instruction
  against FERIVer's 32, checkpoint only on mismatch within
  `CHECKPOINT_CAPACITY`, and need no transport, replay or QEMU.
- **Then measurement.** `benches/feriver.rs` panics under `debug_assertions`,
  timing 12 fail-through cells — `ssort`, `qsort`, `md5` × 0/10/20/50 % error —
  3 warmups, 21 samples each, 252 raw. It prints every raw row and cell before
  one strict per-sample peak gate; medians report only, both logs naming the CPU. The gate accepts only exact FERIVer-tagged lines: unique bounded-u64 252/12/1 raw/cell/campaign rows, each raw row verifying ≥250,000 instructions, summaries/throughput re-derived, work fixed per workload, mismatch intervals ∞/10/5/2.
  `benches/wasm_guard.rs` times one byte-identical artifact under `Automatic`
  and `Guarded`, reporting both durations and their ppm ratio.

## 7. How `validate.sh` sequences them

Three feature-explicit `cargo test` calls open the run, ahead of guest work: `polyasm-compiler` `cranelift,std`, `polyasm-runtime` `jit,linux-kernel,portable,std`, `wasm-direct-http` `std,serde-full,macros,tracing,runtime`; then a private content-checked `polytime` snapshot drives CLI.

- **Boundaries, runtime-only fd and host compile checks.** §2 plus `cargo tree`
  closure audits; the host runtime compiles without defaults, core features
  alloc, four builtins, foreign lang items, itertools, runtime.
- **Rust target, one regular mixed artifact/function map, every Wasm replacement.**
  `tests/ui/polyasm --force-rerun`, stage1 via `rustup override`, `cargo build` of
  `polyasm-cargo-example`; no-link `cargo_recovery` and `toolchain_entry`; min=max rejects both growable forms. Rule 18 inventories Wasm spellings; unchanged hello/get/log run under exact-byte Wasm/PolyASM: typed/body oracles, unique reversed raw pairs and medians need PolyASM no slower. `--show-placement` needs stats and nonempty candidate/routed/executed rows; generation-2 eBPF-user, Verilog and typed Native measurements bind coordinator identity, and re-derive objective, optimum, bounds/fingerprints, rollback/effects/routes and engine/cycle receipts; rows and UTF-8 are strict.
- **Language, proof, endian, runtime; then tier 1, kernel, FPGA, performance.**
  §3 and `wrap_hints`; filtered Cargo, statement and FPGA counts/identities are exact; §4–§6 and parsed benches follow.
- **Four unchanged guests.** Scalar ePipe, log-filter, SF100 Q6
  with duplicate-free request, response, trace and benchmark fields, and the S3 services edit no guest source, only the runtime beneath;
  scalar ePipe v5 re-derives its u64 output/oracle and pins kernel/tools plus regular Rust/LALRPOP/C/ISLE inputs; `strace` covers one producer/runner and its helpers; each run binds `ModuleId`, typed identities and completed kernel/user eBPF, Verilog-emulator and Wasm receipts, never candidates, bytes identical; Q6 v4 re-derives signed result sequences and log-filter v5 re-derives native bytes, both rejecting malformed fields; S3 pins 11 modules/14 lifecycle steps and exact-key raw stats joining request method/target and equal typed response/oracle to v7 selected executions plus four candidates
  under Wasmtime and PolyASM; log-filter also compares the actual PolyASM smoke bytes with the native oracle; every 21-cell name binds its registered path and request shape before re-deriving median/min/max from 15 raw timings. Last, seven maximal non-suite `no_std` closures
  compile on the host and the proof guest compiles only on its compiler-owned
  target; each sorted normal-edge feature fingerprint rejects active `std`.

Finally the copied-first protected closure—including `crates/hello-world-runner`,
`crates/wasm-direct` and `contrib/polyasm-runtime`—must match; an empty Git log precedes success.

## 8. The rest of `hack/polyasm/`

- `epipe_exact_campaign.py` drives the scalar ePipe guest phase `validate.sh`
  cannot inline; its generated lane module is capability evidence, never a
  protected-guest scenario row. Its six adapter inputs are regular non-symlinks
  with a symlink-negative control; it replays protected schedules, swaps in only
  `epipe_exact_adapter`, then times three unchanged artifacts/runners; replay
  pins sources, helpers, tools, exact schemas/terminals, one UTF-8 runner;
  engine bodies pin timed order; single-link artifacts/input/report/provenance
  and disjoint intervals form unique CPU/clock pairs rederiving signed deltas,
  rational ratios, strict raw medians; pipe/TCP precedes significance.
- The paired paper adapter fails fast over 100×28 60-second cells per engine in
  disjoint node0 SMT pools; identical rootful BPF/NET_ADMIN sandboxes pass
  load/test-run first; exact v7 100×10 log-union coverage and faster medians
  precede atomic promotion.
