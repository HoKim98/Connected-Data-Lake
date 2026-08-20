# PolyASM verification design

Scope: every Rust file that verifies PolyASM — `#[cfg(test)]` modules under
`contrib/polyasm*/src/**`, those crates' `tests/` and `benches/`,
`3rd/contrib/rust/tests/ui/polyasm/**` — and every tracked file under
`hack/polyasm/`. What is not described is deleted.

## 1. The gate

`hack/polyasm/validate.sh` is the only way to run validation and has no
configuration surface; a non-empty `$#` prints `Usage: validate.sh`, exit 64.

- **No environment variable.** Any exported `POLYASM_*`, `VALIDATION_*`,
  `BPF_CONFORMANCE_*`, `INSTA_*`, `WASM_DIRECT_*`, `CARGO_*`, `RUSTC*`,
  `RUSTFLAGS`, `RUSTUP_TOOLCHAIN`, C/C++ toolchain, `GIT_CONFIG_*`, `GIT_DIR`,
  `GIT_EXEC_PATH`, `GIT_SSH*` or `GIT_WORK_TREE` name exits 64; each test
  exports what it needs, around itself.
- **Preconditions, not fallbacks.** A missing tool from the fixed list exits
  127; a non-Linux host, no passwordless `sudo`, or under 16 GB free on `/tmp`
  exits 77. First `audit_python_heredocs.py` re-parses its 45 heredocs.
- **No Git, no network, one CPU.** `3rd/contrib/rust/src/bootstrap/no-git/git`
  leads `PATH` and logs every attempt; Cargo is offline over the sparse
  protocol; both benches pin the lowest CPU in the affinity mask through
  `polyasm-compiler/benches/affinity.rs`, which `wasm_guard.rs` `#[path]`s in.

## 2. Where a test lives

A test lives in the crate it tests — there is no verification crate — runs real
code, and asserts only on paths this tree has; an assertion a protected
`crates`, `scenarios` or `services` path cannot satisfy is deleted.

- The inventory is discovered, not listed: `find contrib -path
  'contrib/polyasm*/Cargo.toml'`. Each package is named `polyasm*`, declares
  `default = []`, exposes exactly `std = []` enabling no feature of any crate,
  keeps every manifest group sorted, and opens with `#![no_std]`. The one
  validation-only package, `hack/polyasm/epipe-perf-runner`, is outside it.
  `contrib` holds no shell program, and no `contrib/polyasm*` package a
  `fixture`, `fixtures`, `scenario` or `scenarios` path.
- One deliberate placement: `polyasm-runtime/src/ebpf.rs` includes
  `../tests/ebpf/conformance.rs` as `#[cfg(test)] mod conformance`, because the
  corpus drives the private machine, not a public API.
- No external runtime or parser generator in production: Icarus Verilog,
  `wasm-tools`, Wasmtime and `bpftool` are test oracles only. The strict kernel
  adapter, the one source the process audit exempts, loads through raw
  `bpf(2)`; `cargo tree` and `ldd` fail the run on any other.

## 3. Format, language and proof suites

- **`polyasm/tests/roundtrip.rs`** — the `.poly` container: deterministic
  encode/decode, a truncated container failing on length, wide values stored
  `wasm32` little-endian, rejection of an out-of-range branch, non-canonical
  unused operands and every malformed `Always` statement or proof. Byte-order
  tests name little or big.
- **`always_diagnostic.rs`, `static_clock_codegen.rs`** — drive the linked
  `rustc`: a failed proof gets its dedicated message, has no safe default
  construction, and is assumable only at the explicit unsafe boundary; an
  optimized static selection leaves no edge to the slower callable.
- **Unit suites.** Every package's `#[cfg(test)]` modules run where they live,
  covering the tables, analyses, emitters, engines and ABIs the rest of this
  document names. `polyasm-cli` runs `--bin polytime`; no `std` feature gates
  it, and each harness takes `panic_impl` and the allocator from `std` itself.
- **`polyasm-frontend/tests/`** — `roundtrip.rs`: C, C++ and Rust sources
  compile, verify, execute and recover their exact bytes, BOM and CRLF
  included. `wrap_hints.rs`: `wrap` hints reach each consumer, fabricating no
  static or branch fact; its key answers Prometheus and kprobe at one inlet.
- **`polyasm-host/tests/`** — both share `tests/support/epipe_adapter` and the
  guest's `demo-cxl-guest-runner` `epipe_cxl.rs`. `epipe_guest_replacement.rs`
  runs an unchanged ePipe guest through the runtime; `epipe_exact_adapter.rs`
  is `harness = false`, dispatching seven `POLYASM_EPIPE_EXACT_MODE` values
  onto `clock`, `diagnostic`, `futex`, `guest`, `profile` and `qualification`.
- **`polyasm-runtime/tests/`** — `ebpf_userland_strict.rs`: the user-space
  machine fails closed at its exact instruction and execution limits, keeps
  call frames mutually unreadable, invalidates only caller-saved registers, and
  bars raw conformance programs from the private fixed-memory helpers.
  `mixed_function_offload.rs` is the `#[ignore]`d privileged test running every
  tier-1 lane of one guest at once. `wasm_public_api.rs` alone proves
  `WasmExecutionProfile`, `WasmProtectionPlan` and `runtime_ticks` public.
- **`polyasm-cli/tests/`** — `tier1.rs` emits, validates and executes every
  tier-1 target through `polytime`, each artifact byte identical to the library
  emitter's and cross-checked with `bpftool`, `llvm-objdump`, `wasm-tools` and
  `iverilog`; `tier2.rs` the same for `cuda`, `dpa`, `p4` and `ptx` under
  `ptxas`; `polytime.rs` compile, validate, recover, execute, C/C++ includes;
  `toolchain_entry.rs` the entry. Over an inventory re-derived from disk
  `cargo_recovery.rs` federates `actual_target` — BOM and CRLF byte for byte,
  release sources erased — `endian_diagnostics` and `entry_linking`, above
  shared `test_support.rs` and `mixed_artifact.rs`, split into `embedded_graph`,
  `entry_evidence`, `execution`, `lane_evidence`, `module_contract`, `report`,
  `runtime_contract`, `scope_contract`, `source_contract`.

## 4. eBPF conformance corpus

`contrib/polyasm-runtime/tests/ebpf/`, pinned to Alan-Jowett/bpf_conformance
commit `5ec6ba9e02fcecb568e617855578710d1fedad87` with its subtree IDs.

- **The counts and both boundaries.** `corpus.rs` carries 313 positive cases,
  `negative_corpus.rs` 45 raw and `negative_source.rs` 15 source-level
  negatives, the complete set. The 313 run on `EbpfFixedMemoryExecutor` over a
  real `LinearMemory`, returning the upstream value and writing nothing past
  their window. The 45 raw negatives fail with `UnsupportedInstruction` at pc
  0; each source case reproduces its upstream outcome — assembler or data
  reject, empty program, verifier reject at pc 0, result mismatch.
- **The kernel is the second oracle.** Every opcode and `(0xc3 | 0xdb,
  immediate)` atomic the kernel emitter can produce must appear in an accepted
  case. Two `#[ignore]`d Linux tests each prove their `sudo` child printed `1
  passed`, as `require_test_count` does gate-wide, a nonmatching filter exiting
  0: the verifier rejects the 45 raw plus 3 representable source negatives, and
  socket/XDP objects pass `BPF_PROG_TEST_RUN` under `CONFIG_BPF_JIT_ALWAYS_ON`.
- **The import is re-derived.** `verify_bpf_conformance_import.py` builds
  upstream's assembler and parser (`bpf_conformance_import.cc` through `c++`)
  from the archived `bpf_conformance-5ec6ba9e-essential.tar.gz.b64` and
  rebuilds every row; the gate demands `bpf-conformance-source-import-pass
  positive=313 raw-negative=45 source-negative=15`. Provenance is SHA-1 commit,
  tree and blob IDs plus one SHA-256.

## 5. Verilog differential

`contrib/polyasm-runtime/tests/verilog_differential.rs`. Icarus is a test
oracle: `iverilog -g2012 -s testbench` compiles emitted RTL plus a testbench on
stdin, `vvp` runs it, first line `PASS`, on all three boards.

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

- **Comparable work first.** `feriver_architecture.rs` counts allocations
  globally and runs one `Md5` verification at 50 % error: it must allocate
  zero, compare 33 state words (32 GPRs plus PC) per retired instruction
  against FERIVer's 32, checkpoint only on mismatch within
  `CHECKPOINT_CAPACITY`, and need no transport, replay or QEMU.
- **Then measurement.** `benches/feriver.rs` panics under `debug_assertions`,
  timing 12 fail-through cells — `ssort`, `qsort`, `md5` × 0/10/20/50 % error —
  3 warmups, 21 samples each, 252 raw. Every sample must strictly exceed the
  peak; the median is never gated. The gate requires 252 / 12 / 1 unique
  `feriver-raw`, `feriver-cell`, `feriver-campaign` rows, each re-derived.
  `benches/wasm_guard.rs` times one byte-identical artifact under `Automatic`
  and `Guarded`, reporting both durations and their ppm ratio.

## 7. How `validate.sh` sequences them

Preflight, then twelve phases in order, each fully passing before the next.

- **Boundaries, host compile checks, engine parity.** §2's rules plus the `cargo
  tree` closure `audit_runtime_dependencies.py` audits, proved on a planted
  positive and negative report; `cargo check` of compiler and JIT for `aarch64`,
  `riscv64` under `-Zbuild-std`, no link or run; one `polytime hello` module
  prints the same line under `--engine ebpf`, `interpreter`, `wasm`.
- **The Rust target, one mixed module, every Wasm replacement.**
  `tests/ui/polyasm`, stage1 via `rustup override`, `cargo build` of
  `polyasm-cargo-example` on both profiles, `recover-source` `cmp`'d to it,
  `cargo_recovery`, `toolchain_entry`, then LANG rule 18: every Wasm-triple line
  the tree spells, vendored and derived paths aside, is `rebuilt`, `paired`,
  `declared`, `documented` or `refused`. `--show-placement` proves presence
  first — one `stats:` row, non-empty candidate, routed, executed rows, else
  `plan` or the work path wrote it — then re-derives both objective terms,
  per-region minimality, the fixed-charge optimum per subset, paper constants
  per reference, a conservative demand bound, one host and artifact per measured
  row, `offloaded + fallback` = its Backend routes, and `attempts - offloaded` =
  routes that attempted without completing, each keeping its refused `executed:`
  row and Wasm image.
- **Language, proof, endian, runtime; then tier 1, kernel, FPGA, performance.**
  §3 without the CLI suites, byte-order tests one at a time, then the CLI
  suites, §4, §5, §6 and the static-memory tick test, each bench log parsed.
- **Four unchanged guests, then the lints.** Scalar ePipe, log-filter, SF100 Q6
  and the S3 services edit no guest source, only the runtime under it, and
  `strace` proves no other process entered the closure while one guest ran
  under Wasmtime and PolyASM. Last, `cargo check --no-default-features` per
  host `no_std` crate, `cargo fmt --check`, `clippy`.

Finally the protected sources, copied first, are `diff -qr`'d, the Git attempt
log must be empty, and only then is `PolyASM validation passed.` printed.

## 8. The rest of `hack/polyasm/`

- `epipe_exact_campaign.py` drives the scalar ePipe guest phase `validate.sh`
  cannot inline: it calls no Cargo, Git, shell or protected driver, replays the
  protected contracts' schedules, swaps in only the harness-free
  `epipe_exact_adapter`, and times `epipe-perf-runner` under both runtimes.
- `bench-module-replacement.sh` is the protected campaign driver `Justfile`
  runs; no script invokes `s3-paper-campaign.sh`, which records the S3
  campaign procedure. `validate.sh` `require_text`s what each keeps — the
  first builds the compiler-owned target and measures nothing, the second
  passes every enforced service boundary and rejects duplicate artifacts.
