# PolyASM

PolyASM is a small, deterministic bytecode and a converged execution language
for moving one program across CPUs, kernels, WebAssembly, FPGAs, GPUs, DPUs,
and CXL devices.

Write the hardware-oriented subset of Rust, C, or C++, compile it to a `.poly`
file, and run it with `polytime`. The compiler proves which control-flow graph
regions are safe for each target, compares their cost, plans or emits eligible
regions, and keeps an import- and export-free WebAssembly fallback for remaining
Wasm-eligible regions.

## eBPF tutorials

- [Prove an eBPF-eligible function](docs/ebpf-eligible.md)
- [Read a dedicated rejection](docs/ebpf-ineligible.md)
- [Placement index](docs/ebpf-eligibility.md)

## Quick start

The workspace selects nightly Rust and declares Rust 1.98 as its minimum
version. The repository vendors the `polyasm-unknown-unknown` target and its
Cranelift code-generation backend in the Rust compiler tree; Cargo selects it
through a linked stage1 toolchain, without a target JSON or compiler wrapper.

Build the CLI:

```bash
cargo build \
    -p polytime-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime
```

The shortest complete smoke test is:

```bash
./target/debug/polytime hello -o target/hello.poly
./target/debug/polytime run target/hello.poly --engine ebpf
./target/debug/polytime run target/hello.poly --engine interpreter
./target/debug/polytime run target/hello.poly --engine wasm
just validate-polyasm
```

The three executions print `Hello, PolyASM!`; the final command is the
argument-free project gate for every Tier 1 backend, source recovery, external
eBPF conformance, FPGA simulation, fixed-memory execution, `no_std`, format,
and Clippy checks.

### Cargo target quickstart

The repository's vendored rustc exposes `polyasm-unknown-unknown` as a built-in
target; do not try to install it with `rustup`. The independently checked
bootstrap boundary currently builds the target core and compiler builtins with
the vendored Cranelift backend:

```bash
POLYASM_HOST_TRIPLE="$(rustc -vV | sed -n 's/^host: //p')"
cd 3rd/contrib/rust
./x build src/tools/cargo \
    --src "$PWD" \
    --stage 1 \
    --target "$POLYASM_HOST_TRIPLE" \
    --set 'rust.codegen-backends=["cranelift"]' \
    --set "target.$POLYASM_HOST_TRIPLE.codegen-backends=[\"cranelift\"]" \
    --set rust.lld=false \
    --set rust.llvm-tools=false \
    --set rust.llvm-bitcode-linker=false \
    --set llvm.download-ci-llvm=false \
    --set build.submodules=false \
    --set build.locked-deps=true \
    --set build.vendor=true \
    --set rust.omit-git-hash=true
./x build \
    library/std \
    library/proc_macro \
    library/core \
    library/alloc \
    library/compiler-builtins \
    --src "$PWD" \
    --stage 1 \
    --target "$POLYASM_HOST_TRIPLE,polyasm-unknown-unknown" \
    --set 'rust.codegen-backends=["cranelift"]' \
    --set "target.$POLYASM_HOST_TRIPLE.codegen-backends=[\"cranelift\"]" \
    --set target.polyasm-unknown-unknown.optimized-compiler-builtins=false \
    --set rust.lld=false \
    --set rust.llvm-tools=false \
    --set rust.llvm-bitcode-linker=false \
    --set llvm.download-ci-llvm=false \
    --set build.submodules=false \
    --set build.locked-deps=true \
    --set build.vendor=true \
    --set rust.omit-git-hash=true
./x test tests/ui/polyasm \
    --force-rerun \
    --src "$PWD" \
    --stage 1 \
    --target polyasm-unknown-unknown \
    --set 'rust.codegen-backends=["cranelift"]' \
    --set "target.$POLYASM_HOST_TRIPLE.codegen-backends=[\"cranelift\"]" \
    --set target.polyasm-unknown-unknown.optimized-compiler-builtins=false \
    --set rust.lld=false \
    --set rust.llvm-tools=false \
    --set rust.llvm-bitcode-linker=false \
    --set llvm.download-ci-llvm=false \
    --set build.submodules=false \
    --set build.locked-deps=true \
    --set build.vendor=true \
    --set rust.omit-git-hash=true
cd ../../..
```

The compiler-owned Cargo is built first. Every bootstrap invocation uses the
compiler-owned lock and the checksum-verified local vendor while offline. The
combined library invocation then
prepares host `std` and `proc_macro` together with target `core`, `alloc`, and
`compiler_builtins`; the complete PolyASM UI suite is the final `x` invocation.
Bootstrap installs Cargo whenever it assembles a stage1 sysroot with PolyASM
among the configured targets, so a subsequent PolyASM reconstruction preserves
a complete linked Rust toolchain without a wrapper, runner, or manual copy. Build
scripts observe the real
`polyasm-unknown-unknown` target and cfg set. Cargo does not invent a Wasm
target identity or native endianness, and native C artifacts cannot silently
link into PolyASM bytecode. Supported C and C++ sources instead enter through
the explicit `polytime compile-c` and `polytime compile-cpp` frontends shown
below. Link that exact toolchain as a normal Rust toolchain, then exercise
Cargo's build, the canonical unhashed artifact, and the actual-target test
suite. The host build preserves `std` and `proc_macro` for build scripts and
procedural macros. The separate PolyASM build produces only target `core`,
`alloc`, and Rust `compiler_builtins`: PolyASM is a `no_std` target and does not
ship target `std` or `proc_macro`. Only the custom target disables optimized
compiler-builtins because clang has no PolyASM triple. The target reports
`getrandom_backend="custom"` itself, so unchanged Wasm-oriented dependencies
need no PolyASM entry in `.cargo/config.toml`:

```bash
rustup toolchain link polyasm-stage1 \
    "$PWD/3rd/contrib/rust/build/$POLYASM_HOST_TRIPLE/stage1"
rustup override set polyasm-stage1 --path "$PWD"

cargo build --locked \
    --package polyasm-cargo-example \
    --no-default-features \
    --target polyasm-unknown-unknown
cargo build --locked \
    --package polytime-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime

POLYASM_MODULE='target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly'
./target/debug/polytime validate "$POLYASM_MODULE"
./target/debug/polytime disassemble "$POLYASM_MODULE"
./target/debug/polytime inspect "$POLYASM_MODULE"
./target/debug/polytime run "$POLYASM_MODULE" --show-placement

cargo test --locked \
    --package polytime-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --test cargo_recovery \
    -- --nocapture --test-threads=1
```

`disassemble` prints the AI-readable instruction stream; `inspect` is the
debugger view of retained source records, source locations, signatures, and
fixed-memory metadata from that same Cargo-produced `.poly`.

The checked-in root `Cargo.lock` is accepted unchanged by the fresh-source
Cargo gates. Both the current-architecture selector test and the complete mixed
artifact test run with `--locked --offline`; neither uses an auxiliary lock or
allows resolver refresh. The outer host harness uses the ordinary LLVM nightly
only because its x86_64 assembly entry is outside the PolyASM target, while the
nested guest builds use the linked `polyasm-stage1` Cranelift toolchain.

The cfg- and macro-free source contains 14 workloads with full CFG provenance.
The entry checks every workload against its own exact value and or-s the
differences, so the run returns `0` if and only if all fourteen are bit-exact,
and it exercises function, zero-capture closure, and capturing-closure tick
APIs with `(2,5)` and `(5,2)` pairs.

The commands above supply no external timing, so that run measures its own
regions and prints an `ExhaustiveFixedCharge` placement with `optimal=true`.
`87,718,000,000 ns` stays on `paper-reference:` as the generation-1
reference-Wasm equation value the measured optimum is compared against, never
as the optimum itself. Kernel-eBPF, user-eBPF, Verilog-emulator, and
internal-Wasm candidates can all remain visible, and visibility is still not
execution evidence: the run executes only the lanes its own objective selected,
which on this workload are one offload lane and the Wasm fallback. The
deterministic mixed-artifact integration test instead supplies all three exact
metrics, asks the
exhaustive solver to select all four lanes in one run, and requires a one-to-one
join between every reached preparation, route receipt, and completed backend
event. Those supplied values are an algorithmic contract fixture scoped to
`supplied-bound-metric-snapshot`, not a physical-device benchmark. With a fresh
current-source compiler, the checked-in lock, and a throwaway source shadow,
the unchanged debug artifact discharges its local pointer's alignment and null
assertions. Release preserves the signed `i32` body without
`PortableFallback`, retains the positive zero-capture closure evidence, and
passes the exact Cargo-artifact one-run gate. That run selects `EbpfKernel`,
`EbpfUser`, `VerilogEmulator`, and internal `Wasm`, joins each lane's unique
preparation, route, and completed backend receipt, and returns `0`,
identical to the interpreter oracle. This is execution evidence for the
deterministic mixed-artifact contract; it is not a physical-device wall-clock
benchmark or a paper-scenario performance result.

The equivalent convenience recipes are `just polyasm-target-build`,
`just polyasm-target-run`, and `just polyasm-target-test`; they do not install a
runner or wrapper. `just validate-polyasm` is the repository's broader gate.
The [eligible](docs/ebpf-eligible.md) and
[ineligible](docs/ebpf-ineligible.md) eBPF tutorials independently cover
accepted panic-free examples, the working local raw-pointer proof and artifact,
and rejected proof paths; the [placement
index](docs/ebpf-eligibility.md) relates those results to runtime selection.

The standalone source frontend is demonstrated with C; Rust goes through the
built-in Cargo target above. Use this minimal addition example:

```c
long add(long lhs, long rhs) {
    return lhs + rhs;
}
```

Save it as `target/add.c`, then compile and execute it:

```bash
./target/debug/polytime compile-c \
    target/add.c \
    -o target/add.poly

./target/debug/polytime target/add.poly 19 23
```

The result is:

```text
42
```

Automatic execution builds one guest-wide plan. `Always` proofs determine which
candidates are legal; exact host- and region-bound timing determines which
non-reference candidates can participate in the cost comparison. Depending on
that evidence, a region can run in strict kernel eBPF, the internally
implemented user eBPF machine, the local Verilog emulator, a registered
prepared-DRA device runtime, telemetry-selected Cranelift native code, or the
internal Wasm engine. Without complete timing evidence, the whole guest uses
the non-optimal portable bootstrap. An advertised external device without a
registered runtime remains unavailable rather than being silently emulated.
Use the interpreter when deterministic step-by-step execution is more useful:

```bash
./target/debug/polytime run target/add.poly --interpreter -- 19 23
```

## Command reference

| Command                                                                                                                   | Purpose                                                      |
| ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| `polytime <module.poly> [args...]`                                                                                        | Execute a module directly                                    |
| `polytime run <module.poly>`                                                                                              | Execute with the hybrid runtime                              |
| `polytime compile-c <input.c>`                                                                                            | Compile the supported C subset                               |
| `polytime compile-cpp <input.cpp>`                                                                                        | Compile the supported C++ subset                             |
| `polytime hello [-o <output.poly>]`                                                                                       | Generate the eDMA-to-ePipe Hello module                      |
| `polytime validate <module.poly>`                                                                                         | Decode and verify bytecode                                   |
| `polytime inspect <module.poly>`                                                                                          | Show module metadata and signatures                          |
| `polytime disassemble <module.poly>`                                                                                      | Show instructions and source locations                       |
| `polytime recover-rust <module.poly>`                                                                                     | Recover exact or structural Rust                             |
| `polytime recover-source <module.poly>`                                                                                   | Recover exact debug Rust, C, or C++ source                   |
| `polytime plan <module.poly> [--queries <positive-u64>] [--input-bytes-per-query <u64>] [--output-bytes-per-query <u64>]` | Explain proofs, complete workload cost, and region placement |
| `polytime emit <module.poly> --target <target>`                                                                           | Emit a target artifact                                       |

Run `polytime --help` for the authoritative target and option list.

Execution engines are selected with `--engine auto|ebpf|interpreter|wasm`.
`auto` is the per-region eBPF kernel/user, Verilog emulator/device, Cranelift,
and internal-Wasm cost-planned runtime; `ebpf` forces the user-space eBPF
runtime described above. `--interpreter` remains a compatibility alias.

The hosted `polytime` binary requires Linux on `x86_64`, `aarch64`, or `riscv64`:
its required JIT and pinned-memory features deliberately fail to compile outside
that set. On another OS or architecture, embed the no-std
`polytime_runtime::Interpreter` library; `polytime --interpreter` is not an
available escape hatch when the binary itself cannot be built. `wasm-tools`,
`llvm-readelf`, `llvm-objdump`, `bpftool`, and `clang` are not generation-time
dependencies, but the complete repository validation requires them as
independent validators. It also requires Icarus Verilog so every board target is
elaborated and simulated.

## Crates

| Crate                   | Responsibility                                                                                                                                           |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `polyasm-format`        | The `.poly` v6 container, checksums, public PolyASM executable, compiler-private interchange translation model, board ABI, and closed syscall/work namespaces |
| `polyasm`               | Bytecode model, fixed encoding, verifier, disassembler, and `Always` proof types                                                                         |
| `polyasm-cargo-example` | Workspace-only Cargo build, run, and harness-free target test with no third-party runtime dependency                                                     |
| `polytime-frontend`      | Rust, C, and C++ subset parsers and bytecode lowering                                                                                                    |
| `polytime-compiler`      | CFG lowering, capability proofs, Cost planning, telemetry/DRA, and target emitters                                                                       |
| `polytime-runtime`       | Interpreter, Cranelift JIT/AOT regions, internal Wasm fallback, memory, and syscall ABI                                                                  |
| `polytime-host`          | The numeric core host ABI bridging the runtime onto the linked `wasm-direct-core` builtins                                                               |
| `polytime-cli`           | The `polytime` compiler, inspector, planner, emitter, and runner                                                                                         |

Those eight are every crate under `contrib/polyasm*`, and every one of them
declares `default = []`. Exactly one third-party crate is declared by any of
their production manifests: `cranelift-codegen`, which LANG requires as the
only code generator. None of the eight declares a `[build-dependencies]` table,
a parser generator, or a generated parser runtime — the Rust, C, and C++
frontend and the Verilog emulator both parse with their own recursive descent —
and `object` and `dynstat` are dev dependencies of `polyasm` and
`polytime-host`; every other directly declared production dependency is
`wasm-direct-core` or another PolyASM crate. No PolyASM manifest declares
`libc` and no PolyASM source file calls it.

Every PolyASM library base edge resolves `wasm-direct-core` with
`alloc,foreign-lang-items`; Host `runtime` adds only `runtime` and the clock,
filesystem, pipe and socket builtins by name. The CLI uses the base pair and its
freestanding binary owns the allocator, `panic_impl` and personality. Host
`runtime` has no parser generator; explicit `epipe-runtime` adds only core's
parser boundary. A target allocator may add the permitted
`wasm-direct-core -> dlmalloc -> libc` chain. Host dev tests additionally add
core's blocking eDMA backend, parser, and mmap boundary.
`wasm-direct-core` stays the only boundary permitted to call the operating
system.

