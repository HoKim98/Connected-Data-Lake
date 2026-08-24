# PolyASM

PolyASM is a small, deterministic bytecode and a converged execution language
for moving one program across CPUs, kernels, WebAssembly, FPGAs, GPUs, DPUs,
and CXL devices.

Write the hardware-oriented subset of Rust, C, or C++, compile it to a `.poly`
file, and run it with `polytime`. The compiler proves which control-flow graph
regions are safe for each target, compares their cost, plans or emits eligible
regions, and keeps an import- and export-free WebAssembly fallback for remaining
Wasm-eligible regions.

```text
Rust / C / C++
       │
       ▼
  PolyASM frontend ─────► .poly bytecode (`POLY` magic)
                                │
                                ▼
                     verifier + Cranelift-style CFG
                                │
                    Always proofs + Cost + environment
                                │
                  ┌─────────────┴─────────────┐
                  ▼                           ▼
        eligible graph regions       unoffloadable regions
     eBPF · XDP · FPGA · GPU ·       closed-ABI Wasm fallback
       DPU · CXL · native CPU         in the internal runtime
```

PolyASM is `no_std` by default. Its production source does not activate the
`std` suite or an external WebAssembly runtime such as Wasmtime. Hosted
allocation's Linux `libc` calls are isolated inside the `wasm-direct-core`
allocator, the only boundary where the language contract permits them; PolyASM
does not call `libc` directly. `eDMA` and `ePipe` provide the intended
data-transfer boundary. Every executable engine uses a fixed-size guest-memory
contract. Hosted `polytime` additionally maps that memory at the PolyASM
linear-memory base, locks it, and prefaults it; a pinning failure aborts
execution instead of falling back to pageable memory.

Automatic placement is a guest-wide exact fixed-charge search, not a sequence
of greedy per-function decisions. The general additive model can expose a
shareable activation setup, an activation variable paid once per workload query,
a non-shareable region setup, and a per-visit variable cost. A production
candidate that requires exact regional telemetry instead uses one host-bound
activation setup, one preparation for each reached region, and one inclusive
per-visit execution measurement; its separate activation-variable term is zero.
Branch alternatives are both charged once per enclosing demand, while their
join uses that same maximum rather than summing mutually exclusive arms. Demand
is computed per region from natural-loop membership:
sequential loops do not multiply each other or pre-/post-loop regions, nested
loops multiply only their shared members, and a distinct loop header or member
on the final non-latch exit is charged once beyond its bounded latch visits. An
irreducible/overlapping cycle that cannot be modeled exactly fails closed. For at
most 16 executor-ready activations, 65,536 regions, 16 executor-ready candidates
per region, and 4,194,304
state-candidate evaluations, the planner exhausts every activation subset and
therefore returns the exact minimum of that declared model. Larger searches,
opaque `Cost` implementations without an additive decomposition, pairwise
transfer costs, and capacity constraints fail closed with an explicit error.
Retained but unavailable candidates remain visible with their exclusion reason
and cost, but do not consume that exhaustive domain. The initial proof counts
describe the first executor-probed ready set; final counts describe the exact
set after any selected candidate was transactionally rejected and the whole
guest was solved again.

The default `paper-indis-2026` equation preserves the paper's actual direct
rule: sync costs `S + N*L`, offload costs `N*E_offload`, and the crossover is
`S / (E_offload - L)`. The generation-1 paper values are reference evidence,
not measurements of an arbitrary local graph region. The paper reports seconds,
represented exactly as nanoseconds here: `S=81,570,000,000 ns`,
`L=6,148,000,000 ns`, and `E_offload=18,935,000,000 ns`. The zero-payload
source-bound oracle switches at `N=6/7`.

Every candidate derived from those generation-1 complete-path values is marked
`reference_only`. It remains visible for auditing but never enters an ordinary
regional optimum. The reference internal-Wasm lane may be enabled only as
`PortableBootstrap`; that plan has `optimal=false`, proof
`PortableBootstrap`, and no paper selection evidence. Its displayed objective
is a reference equation value, not a claim about current wall-clock performance.

Production selection instead consumes an all-or-none three-part timing contract:
strictly positive `polyasm_execution_setup_ns` once per activation,
`polyasm_region_preparation_ns` once per reached region, and
`polyasm_region_execution_ns_per_visit` for one complete region visit. Setup is
keyed by target, lane, optional device, runtime generation, any required runtime
fingerprint, transport, host, and sequence. Both region metrics add the exact
serialized-module `artifact`, function and block indices, and complete workload
(`queries`, input bytes per query, and output bytes per query). Production timing
uses runtime generation 2 or newer. Artifact, host, and any required runtime
fingerprint are nonzero canonical 64-lowercase-hex digests; a generation-2 Linux
kernel or external-device activation requires that fingerprint. Queries must be
positive, while either per-query byte count may be zero.

The greatest sequence in every exact series must be unique. A duplicate greatest
sequence, a newest zero value or zero-query sample, a partial tuple, or any
identity mismatch makes the demanded comparison unavailable. The CLI's
`polyasm-host-v3` digest binds host architecture, machine ID, kernel release,
stable CPU identity, the current `polytime` executable, and the detected kernel
loader path/fingerprint or its absence, so samples from another execution stack
cannot be silently reused. A candidate without the complete tuple is retained as
`MissingTelemetry`. If the demanded candidate set is incomplete, the whole guest
uses the reference internal-Wasm `PortableBootstrap` with `optimal=false` and
`paper=None`. Only a complete tuple can yield `ExhaustiveFixedCharge` with
`optimal=true`, and only for that `supplied-bound-metric-snapshot`; because the
snapshot has no timestamp or expiry contract, this is not a claim about current
or future physical performance.

`L` and `E_offload` are generation-1 complete-path reference terms paid once per
query, independent of how many adjacent regions share that activation. In an
exact production comparison, setup is paid once only for an activation selected
by at least one positive-demand region, preparation is paid once per reached
region, and the inclusive execution value is multiplied by visits. A zero-demand
preparation is `ready=false` with `scope=None`; `region_total(0)` is zero, so it
pays neither activation setup nor region preparation. A comparable fragment is
never reported as the complete path, and region-local timing is never mislabeled
as `L` or `E_offload`. Local user-eBPF and the Verilog emulator use the same fixed
guest memory and charge no external payload transfer. The emulator is
nevertheless host software, so an FPGA static-clock proof does not replace all
three host-bound emulator timings. Only an actual board with an exact
board/device/runtime/transport contract can use authoritative board timing. A
remote exact per-visit value already includes link, dispatch, and device
execution, so a generic transfer metric is not added again. The current kernel
runner has a different, fixed 64-byte packet ABI charged per reached invocation
and does not pretend the guest's input buffer crossed that boundary. Input size
alone never fabricates a local target switch.
Placement evidence records the equation name/version, exact workload, proof
identity, initial and available-candidate subset-state and
candidate-evaluation counts, fixed and variable objective components, and a
full-target plan fingerprint that also commits the selected additive
decomposition, complete-path flag, and per-visit ABI byte contract. Optional
paper evidence records `S`, `L`, `E_offload`, and both complete-graph totals only
when the selected comparison really has complete-path paper contracts; a
bootstrap records `paper=None`. Kernel and user-space eBPF are distinct
availability and cost candidates. A missing or
nontransactional DRA `PreparedDeviceRuntime`, or one whose nonzero runtime
fingerprint differs from the prepared DRA identity, is excluded before the
available-candidate search with a distinct evidence reason.
The CLI prints every retained candidate's configured total, activation setup
and per-query variable, region setup and per-visit variable, ABI bytes,
complete-path flags, and executor-authoritative exclusion reason.

A measured demand snapshot is accepted only when its module, epoch, workload,
opaque geometry, complete region-key multiset, and root multiset agree. Root
counts are independently reconciled with function-entry and reached
direct-call counters, so an omitted lifecycle root cannot masquerade as a
complete profile.

The hosted `polytime` automatic runner can execute one selected region plan
across strict Linux eBPF when the verifier/JIT loader is available, the
internally implemented user-space eBPF machine (no external eBPF execution
runtime or process), the internally implemented Verilog emulator (no external
Verilog simulator or process), telemetry-selected native code, and the internal
Wasm fallback. Non-reference lanes become selectable only with
the complete three-part exact evidence described above. With no such evidence,
the default run is the internal-Wasm portable bootstrap and makes no optimality
claim. Cranelift remains the mandated compile-time code-generation backend. A
DRA-advertised external FPGA or
other device is different from the emulator: it executes only through a
registered device runtime and otherwise is excluded before the exact solve;
the retained Wasm region remains available. A statically linked integration
constructs `Tier1RegionExecutor`, calls
`register_device_runtime` with the exact opaque inventory ID, and passes it to
`HybridExecutor::with_parts_and_cost`; the standalone binary truthfully excludes
devices for which it has no such runtime. Preparation and replanning use
begin/commit/rollback transactions; a
failure leaves executor caches, preparation records, plan evidence, and plan
epoch unchanged. eBPF/native cache keys include the complete activation
identity, and artifacts absent from the selected plan are evicted only inside
that transaction at commit; a runtime-generation or transport change cannot
reuse stale code. `polytime --show-placement` joins preparation, backend, and
route records by invocation, plan epoch, region sequence, function, block,
target, canonical scope, device, selected lane, runtime generation, runtime
fingerprint, and transport. Conservative plans commit the named/versioned CFG
demand derivation. When a lifecycle has no provable static root bound, a
portable-only
representative query is labeled `PortableBootstrap` and `optimal=false`; its
timing is demand evidence, not placement timing. Missing any part of the exact
three-metric tuple has the same fail-closed placement result even when static
demand is known. A
measured demand replan is accepted only when its
exact serialized-module digest, source plan epoch, workload, and opaque path
geometry digest match and it supplies exactly one counter for
every reachable `(function, block)`, including zero for unreached regions; its
counter-multiset digest is part of the plan fingerprint. Stale, missing,
duplicate, and extra profiles fail closed. `polytime plan` runs the same
transactional Tier-1 preparation and executor-authoritative availability
reselection as `run` without invoking guest code, so their selected activation,
preparation records, and fingerprint agree. `polytime` can emit the hardware
artifact, but it does not pretend that artifact emission deployed a bitstream
or attached a long-lived kernel hook.
A cost-only telemetry epoch cannot relabel counters captured under an older
plan. A measured plan must first complete a new current-epoch snapshot and pass
it to `replan_measured`; conservative plans may be replanned directly.

An integrator starts the dynamic-demand boundary with
`WorkloadGeometry::new(Workload::queries(1), dimensions)` and
`HybridExecutor::with_parts_for_measured_bootstrap`. The nonempty `dimensions`
byte record must encode every scenario-specific input, queue-depth, and path
dimension that can change control flow. Invoke each lifecycle root once through
the portable plan, collect `measured_demand_snapshot()` immediately after each
completed root, and combine them with `MeasuredDemandSnapshot::merge`. A valid
`RuntimeOptimizer::replan_measured` call supplies demand, not execution time.
Demand counters alone never publish `optimal=true`: only the subsequent
exhaustive solve over a complete set of uniquely identified, positive regional
timing samples can do so. Geometry changes require a new bootstrap, and timed
measurements begin after the replan.

Choose the shortest path for the task at hand:

- [Run eDMA/ePipe Hello on eBPF, the interpreter, and internal Wasm](#follow-one-message-from-edma-to-epipe).
- [Prove an eBPF-eligible function](docs/ebpf-eligible.md), [read a dedicated
  rejection](docs/ebpf-ineligible.md), or use the [placement
  index](docs/ebpf-eligibility.md).
- [Bootstrap the built-in Rust target](#cargo-target-quickstart).
- [Reproduce every Tier 1 target](#reproduce-every-tier-1-target).
- [Run the slab-backed zero-copy data path](#run-the-slab-backed-zero-copy-data-path).
- [Run the one-command project proof](#verify-the-implementation).

## Quick start

The workspace selects nightly Rust and declares Rust 1.98 as its minimum
version. The repository vendors the `polyasm-unknown-unknown` target and its
Cranelift code-generation backend in the Rust compiler tree; Cargo selects it
through a linked stage1 toolchain, without a target JSON or compiler wrapper.

Build the CLI:

```bash
cargo build \
    -p polyasm-cli \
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
    --package polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime

POLYASM_MODULE='target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly'
./target/debug/polytime validate "$POLYASM_MODULE"
./target/debug/polytime disassemble "$POLYASM_MODULE"
./target/debug/polytime inspect "$POLYASM_MODULE"
./target/debug/polytime run "$POLYASM_MODULE" --show-placement

cargo test --locked \
    --package polyasm-cli \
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
runner or wrapper. `just validate-polyasm` is the repository's broader gate,
but its existence is not evidence of a successful current run. The current
validation status and immutable scenario blockers are recorded below.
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

## Follow one message from eDMA to ePipe

Generate the built-in Hello module once, then run the same `.poly` bytes through
all three portable engines:

```bash
./target/debug/polytime hello -o target/hello.poly

./target/debug/polytime run target/hello.poly --engine ebpf
./target/debug/polytime run target/hello.poly --engine interpreter
./target/debug/polytime run target/hello.poly --engine wasm
```

Every run prints:

```text
Hello, PolyASM!
```

The module makes the transfer boundary visible instead of calling a host print
function:

```text
linear memory [0..16]
        │
        │ eDMA.write(endpoint=1, remote=0)
        ▼
loopback endpoint [0..16]
        │
        │ eDMA.read(endpoint=1, remote=0)
        ▼
linear memory [32..48]
        │
        │ ePipe.send(pipe=1)
        ▼
stdout: "Hello, PolyASM!\n"
```

The canonical instruction operands are `(endpoint, remote_offset,
memory_offset, length)` for eDMA and `(pipe, memory_offset, length)` for ePipe.
The runtime validates each memory range before exposing its directional slice
to a host provider. See the generated module in
[`example.rs`](../polyasm-cli/src/example.rs), the ABI in
[`syscall.rs`](../polyasm-runtime/src/syscall.rs), and the three-engine runner
in [`runner.rs`](../polyasm-cli/src/runner.rs).

`--engine ebpf` executes verified raw eBPF instructions in PolyASM's `no_std`
user-space interpreter. Its negative-numbered load/store helpers are a
user-only ABI for fixed guest memory and eDMA/ePipe. It does not load a program
into the Linux kernel and is deliberately distinct from the verifier-oriented
ELF produced by `emit --target ebpf`.

This Hello is an ABI and engine-parity test, not a descriptor-only zero-copy
benchmark. With the build command above, all three engines use the same
fixed-address, locked `PinnedMemory`; the shipped `LoopbackHost` nevertheless
uses owned endpoint and pipe storage and copies bytes for eDMA write, eDMA
read, and ePipe send. The zero-copy section distinguishes that demonstrator
from the direct borrowed-page and slab-backed paths.

## Understand a `.poly` file

`.poly` is a bytecode container, not a human-readable assembly format. The
debugging commands expose it without making text part of the language ABI:

```bash
./target/debug/polytime validate target/add.poly
./target/debug/polytime inspect target/add.poly
./target/debug/polytime disassemble target/add.poly
./target/debug/polytime recover-rust target/add.poly
```

A debug Cargo build retains exact Rust source bytes and source-to-PC mappings.
For a one-file crate, `recover-rust` reproduces those bytes directly. For a
multi-file crate, it emits one executable structural `no_std` Rust file and
appends `POLYASM_DEBUG_SOURCES` plus `POLYASM_DEBUG_LOCATIONS`; these tables
preserve every local Rust file byte-for-byte, its path and original source
record, and every `(function, bytecode PC, source, line, column)` identity.
The structural file exposes the selected record as `POLYASM_ENTRY` and a
typed public `polyasm_entry`, so callers never depend on an internal numeric
`polyasm_fn_*` name.

A release Cargo build removes all source bytes. If every function has a domain
graph and needs no initialized Pulley data, `recover-rust` reconstructs
structural `no_std` functions directly. If the artifact contains an
execution-authoritative Pulley fallback, initialized data, or another
operation outside the direct structural emitter, the single recovered source
first validates and then embeds the exact canonical `.poly` bytes and exposes
`polyasm_entry`. That source deliberately calls the existing no-std
`polyasm-runtime` engine so recovery cannot drift into a second Pulley
interpreter. Add the matching runtime to the Cargo package that consumes the
single recovered `.rs`:

```toml
[dependencies]
polyasm-runtime = { path = "contrib/polyasm-runtime", default-features = false }
```

The path may instead name the matching published runtime version. No generated
companion source, runner, external Wasm runtime, or dynamic library is needed.
The fixed memory, host, typed entry parameters, result, and execution limits
are explicit in `polyasm_entry`; `polyasm_invoke_entry` also exposes the raw
ABI-bit interface:

```bash
cargo build --locked \
    --package polyasm-cargo-example \
    --no-default-features \
    --target polyasm-unknown-unknown \
    --release
```

For C and C++, `recover-source` reproduces debug source bytes, including
preprocessor lines. Release bytecode deliberately has no source payload and the
command fails closed instead of inventing includes. The `target/add.c` written
in the quick start above is also a valid C++ translation unit, so one copy
exercises both frontends:

```bash
cp target/add.c target/add.cpp

./target/debug/polytime compile-c target/add.c -o target/add-c.poly
./target/debug/polytime recover-source target/add-c.poly -o target/add.recovered.c
cmp target/add.c target/add.recovered.c

./target/debug/polytime compile-cpp target/add.cpp -o target/add-cpp.poly
./target/debug/polytime recover-source target/add-cpp.poly \
    -o target/add.recovered.cpp
cmp target/add.cpp target/add.recovered.cpp
```

Both `cmp` calls are silent. The release form of the same source keeps no
payload to recover, so the last command exits non-zero with
`polytime: module contains no recoverable source` and writes nothing:

```bash
./target/debug/polytime compile-c target/add.c --release \
    -o target/add-release.poly
./target/debug/polytime recover-source target/add-release.poly \
    -o target/add-release.c
```

The frontends intentionally accept a hardware-oriented subset rather than all
of Rust, C, or C++. It includes typed scalar arithmetic, comparisons, local
variables, calls, branches, statically bounded loops, and float operations.
Unsupported or unprovable constructs fail closed.

## Plan before running

The planner works on reachable control-flow basic blocks rather than treating a
whole program as one indivisible target. It prints successful proofs,
target/device selection, estimated cost, fallback decisions, and rejected proof
obligations:

```bash
./target/debug/polytime plan target/add.poly
```

The default cost equation is `paper-indis-2026`. Select another built-in model
for both planning and execution with the same argument:

```bash
./target/debug/polytime plan target/add.poly --cost steady-state
./target/debug/polytime run target/add.poly --cost steady-state -- 19 23
```

Cost calculation is exposed as the replaceable `Cost` trait. New equations can
be implemented without changing graph analysis, target admission, or runtime
fallback behavior.

### Three hints from one `wrap fn`

Mark only the function whose boundary may be optimized:

```rust
wrap fn process(value: u32) -> u32 {
    let mut result: u32 = value;
    for step in 0..8 {
        result = result + step;
    }
    result
}
```

The frontend emits no unproved facts. A finite static loop becomes a `machine`
hint and contributes an exact `Always<StaticClock>` bound; a predictable
wrapped loop becomes a `compiler` branch-likelihood hint; the stable wrapped
function key accepts a bounded, newer `runtime` observation. Runtime feedback
replans the graph and invalidates/recompiles the adaptive code cache only when
that newer observation changes placement. `ClockEq`, `ClockOrd`, and
`select_clock` compare two static-clock proofs as exact rational durations.

The comparison functions are also directly usable for functions and closures.
They compare `ticks / clock_hz` exactly, without a floating-point conversion or
nanosecond rounding:

```rust
use core::cmp::Ordering;
use polyasm::property::{
    RuntimeCallable, TickSample, invoke_runtime_faster, runtime_tick_cmp,
    static_tick_cmp, static_tick_eq,
};

const STATIC_ORDER: Option<Ordering> =
    static_tick_cmp::<3, 300_000_000, 3, 200_000_000>();
const SAME_DURATION: Option<bool> =
    static_tick_eq::<3, 300_000_000, 1, 100_000_000>();

fn main() {
    let observed_fast = TickSample::new(3, 300_000_000).unwrap();
    let observed_slow = TickSample::new(3, 200_000_000).unwrap();
    assert_eq!(runtime_tick_cmp(observed_fast, observed_slow), STATIC_ORDER);

    let selected = invoke_runtime_faster(
        RuntimeCallable::new(|| 42, observed_fast),
        RuntimeCallable::new(|| 7, observed_slow),
    );
    assert_eq!(selected, Some(42));
    assert_eq!(SAME_DURATION, Some(true));
}
```

`bind_static_clock::<BoardArch, _, CYCLES>(callable)` is a
compiler-recognized binding marker. The Rust-target MIR verifier retains the
concrete function-item identity or the concrete closure span, analyzes that
exact body with the selected board's registered timing table, and rejects an
understated or otherwise mismatched schedule with `error[E0277]`. The clock is
derived from the architecture type and cannot be supplied by application code:
`XilinxZynq7000At100Mhz`, `XilinxAlveoU250At250Mhz`, and
`IntelAgilexAt300Mhz` represent the three registered FPGA targets. Generic
`arch::Fpga` remains valid for `Always<Verilog, _>` eligibility, but cannot
prove `Always<StaticClock, _>` because it names no board timing table. Calling
the marker outside the PolyASM target panics instead of manufacturing evidence.

`arch::Current` identifies the active compilation architecture; on the built-in
target it is `arch::Polyasm`, not an unnamed FPGA board. A callable can prove
`Always<StaticClock, arch::Current>` to show that its schedule is statically
derivable, but an exact duration cannot be bound until placement selects a
registered board with an immutable clock table. The mixed Cargo example proves
the current-architecture property separately, then binds its function and
closure comparisons to explicit Alveo, Agilex, and Zynq architecture types. No
API invents a clock frequency for `arch::Current`.

Static cycles come from the normalized MIR graph classified as constant,
integer, float, comparison, memory, atomic, control, and call operations. The
selected board's immutable per-class timing table is applied only after full
monomorphization. HIR inspection during trait selection is provisional and is
never reported as board timing; monomorphization and code generation both
revalidate the exact normalized graph and concrete board type.

`invoke_static_faster_proven` accepts two compiler-bound `StaticCallable`
values, whose non-zero clocks have already been verified, and returns the
selected output directly. It is the only comparison branch over a pair of
`StaticCallable` values: an unmarked one would keep both bodies, because the
`const` condition is not folded at `mir-opt-level` 0, while monomorphization
already ran over the unfolded branch.
The PolyASM target records the callable identities at each binding, rechecks
the exact const schedules at the selection call, and emits one direct call to
the faster function or zero-capture closure. The rejected callable is proven
and then never lowered, so the decoded debug and release Cargo artifacts
reject a fallback body, a missing fast call, or any record of the slower body
at all. The optimizer code-generation test uses the explicitly unsafe
`bind_static_clock_unchecked` trust boundary to isolate that folding property;
the MIR tests independently gate the safe marker's function identity, closure
identity, exact schedule, and mismatch diagnostic. Those two gates do not
claim that an ordinary host Rust build can create compiler evidence.

`invoke_static_faster_on::<_, _, Arch, _>(lhs, rhs)` compares two function
items or unit-environment closures directly on one architecture. A concrete
registered FPGA architecture uses its immutable per-class timing table. For
`arch::Current` on `polyasm-unknown-unknown`, no clock frequency is invented:
the compiler chooses a side only when its eight normalized timing counts are
componentwise no greater than the other side's counts (ties choose `lhs`). If
the profiles cross, ordering depends on the eventual device and compilation
fails with guidance to name a registered architecture or use
`invoke_runtime_faster`. The compiler erases the marker and its unselected
operand and emits one direct call edge; host execution of the marker panics
instead of silently choosing without compiler timing evidence.

The fresh debug and release Cargo artifacts pass the marker-erasure and
closed-reachability gates. Each static function or unit-environment closure
choice contains the selected direct edge, carries no record of the slower
operand anywhere in the module, and exposes no compiler-only selection marker
or `PortableFallback` in the selected path. The current-architecture test also
executes the selected function and closure and returns the independently
checked value `84`.

Verify both the public const/runtime APIs and the stronger code-generation
property with:

```bash
cargo test --locked -p polyasm --no-default-features \
    --lib property::callable::tests -- --nocapture
cargo test --locked -p polyasm --no-default-features \
    --test static_clock_codegen -- --nocapture
cargo test --locked -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --test cargo_recovery \
    current_static_selection_erases_the_marker_and_unselected_edges \
    -- --exact --nocapture --test-threads=1
```

The code-generation test compiles real function-item and closure choices with
`rustc -O --emit=obj`. It reads each caller's symbol-bounded relocations from
the native object, requires the selected fast call edge to remain, and rejects
the slow call edge or runtime schedule comparator. The third command runs the
compiler-marker check inside the `cargo_recovery` target, which drives the
linked `+polyasm-stage1` toolchain over a real crate.

## Emit another target

Use `emit` after compiling once:

```bash
./target/debug/polytime emit target/add.poly --target wasm -o target/add.wasm
./target/debug/polytime emit target/add.poly --target rust -o target/add.rs
./target/debug/polytime emit target/add.poly \
    --target native:x86_64 \
    -o target/add.bin
```

Target emission is proof-gated. A valid `.poly` module can therefore still be
rejected for a particular target while remaining executable through Wasm.

| Target argument   | Artifact                          | Admission rule                                                              |
| ----------------- | --------------------------------- | --------------------------------------------------------------------------- |
| `wasm`            | Import- and export-free core Wasm | Fixed min=max memory and internal typed-entry metadata                      |
| `rust`            | Structural `no_std` Rust          | Valid typed graph                                                           |
| `ebpf`, `xdp`     | eBPF ELF object with BTF          | Kernel-compatible ABI, bounded control flow, safe integer/memory operations |
| `verilog:<board>` | Synthesizable Verilog             | Static memory and clock proof for the exact board                           |
| `native:x86_64`   | Native object                     | Cranelift-compatible native graph                                           |
| `native:aarch64`  | Native object                     | Cranelift-compatible native graph                                           |
| `native:riscv64`  | Native object                     | Cranelift-compatible native graph                                           |
| `cxl`             | Fixed-memory Wasm artifact        | Static upper memory bound                                                   |
| `cuda`            | CUDA-oriented LLVM bridge IR      | Accelerator-compatible graph                                                |
| `dpa`             | DPA C source                      | DPU-compatible graph                                                        |
| `ptx`             | PTX source                        | Accelerator-compatible graph                                                |
| `p4`              | P4 source                         | Straight-line packet-compatible graph                                       |
| `llvm-bridge`     | LLVM IR                           | Explicit Cranelift-to-LLVM bridge path                                      |

Available FPGA board targets are:

- `verilog:xilinx-zynq-7000-100mhz`
- `verilog:xilinx-alveo-u250-250mhz`
- `verilog:intel-agilex-300mhz`

Each board owns its clock and instruction timing table. The generated board
support wires U32/U64 add, and, or, xor, exchange, and compare-exchange into the
top-level request/ready datapath. Admission rejects dynamic, unaligned, or
out-of-range addresses. The repository simulates each width on all three boards
and checks the returned old value and final fixed-memory contents.

## Reproduce every Tier 1 target

One function is deliberately valid for eBPF, XDP, Wasm, Rust recovery, and
Verilog. Create the directory and save the exact Tier 1 test source:

```bash
mkdir -p target/polyasm-tier1
cat > target/polyasm-tier1/tier1.c <<'POLYASM_TIER1_C'
uint32_t tier1(void) { return 2; }
POLYASM_TIER1_C
```

Compile the default PolyASM target exactly as the Tier 1 test does, validate it,
and run its portable interpreter route:

```bash
./target/debug/polytime compile-c \
    target/polyasm-tier1/tier1.c \
    --release \
    -o target/polyasm-tier1/tier1.poly

./target/debug/polytime validate target/polyasm-tier1/tier1.poly
./target/debug/polytime run target/polyasm-tier1/tier1.poly --interpreter
```

The result is `2`. Every command below consumes those same verified bytecode
bytes; no target gets a hand-written substitute.

| Tier 1 route | What is reproduced                                                                                                                                                                                       |
| ------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| eBPF         | Cost-planned user/kernel execution, plus a strict ELF64 `EM_BPF` object with `socket`, GPL, BTF, symbol, and terminating `EXIT` records; `bpftool prog run` on the loaded object observes JIT return `2` |
| XDP          | A separate strict ELF64 `EM_BPF` object with an `xdp` section; the Linux verifier/JIT gate observes `2` (`XDP_PASS`)                                                                                     |
| Wasm         | Import- and export-free core Wasm with a typed `polyasm.entry` custom entry record; the internal runtime executes the exact emitted bytes and returns `2`                                                |
| Rust         | `polyasm-unknown-unknown` bytecode, exact debug-source recovery, and structural `#![no_std]` Rust that compiles and executes                                                                             |
| Verilog      | Board-specific clock metadata, a wired request/ready atomic data path, and a result of `2` on all three checked-in board targets                                                                         |

### eBPF and XDP

First, execute the verified eBPF path:

```bash
./target/debug/polytime run \
    target/polyasm-tier1/tier1.poly \
    --engine ebpf
```

Then emit the two strict kernel artifacts:

```bash
./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target ebpf -o target/polyasm-tier1/tier1.ebpf.o
./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target xdp -o target/polyasm-tier1/tier1.xdp.o
```

Generation has no LLVM, libbpf, or kernel dependency. If the optional tools are
installed, inspect the loader-facing structure and BTF independently:

```bash
llvm-readelf --all target/polyasm-tier1/tier1.ebpf.o
llvm-objdump --disassemble target/polyasm-tier1/tier1.ebpf.o
bpftool btf dump file target/polyasm-tier1/tier1.ebpf.o

llvm-readelf --all target/polyasm-tier1/tier1.xdp.o
llvm-objdump --disassemble target/polyasm-tier1/tier1.xdp.o
bpftool btf dump file target/polyasm-tier1/tier1.xdp.o
```

`run --engine ebpf` is a graph-unit hybrid. A region proven
`Always<LinuxSafe>` is emitted with the strict ABI and, on hosted Linux, runs
through the verifier and kernel JIT. A region with fixed-memory or eDMA/ePipe
helpers uses the negative-numbered user ABI and the no-std eBPF machine.
Its guard-free memory proof includes the module's exact page count; that byte
length is part of the compiled-program cache identity and must match the live
fixed mapping before execution, otherwise the runtime fails closed.
Kernel execution never enters that machine; an unavailable loader fails closed
to the same internal Wasm fallback. `emit --target ebpf` only accepts the
strict kernel ABI. Attaching a long-lived application object still requires a
selected hook or network device and an environment-owned lifecycle. Repository
validation performs
privileged loads of independently generated socket-filter and XDP objects,
requires the Linux verifier to accept both, confirms
`CONFIG_BPF_JIT_ALWAYS_ON`, and uses `bpftool prog run` to observe return
values `42` and `2` from the two JIT paths.

The user-space engine is also tested against all 313 positive cases normalized from
[`bpf_conformance` commit `5ec6ba9e02fcecb568e617855578710d1fedad87`](https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests)
and embedded in the test-only
[`corpus.rs`](../polyasm-runtime/src/ebpf/conformance/corpus.rs). The
repository gate parses the embedded rows, rejects duplicate IDs, executes every
raw instruction stream through the production fixed-memory machine, checks its
expected `r0` and initial-memory contract, and checks a zero canary outside the
fixed input window. The negative suite records the same pinned-commit provenance and
verifies the complete embedded inventory by its 60 unique case IDs. All 60
`.data` cases are reproduced at the boundary each case actually tests:
45 raw non-zero-unused-field programs, two empty programs, eleven
assembler/data errors, one verifier rejection, and one deliberately incorrect
64-bit result. The production user machine rejects every representable invalid
program or detects the result mismatch. A privileged test additionally submits
all 48 kernel-representable rejection cases through `BPF_PROG_LOAD`; source-only
assembler errors and the intentional result mismatch are not mislabeled as
kernel verifier rejections. A further test proves that the accepted corpus
covers every encoding used by the kernel emitter. These are external ISA cases,
separate from emitter-authored unit tests. Validation performs no network
fetch: a pinned test-only source bundle is checked against all 373 upstream
path/blob/size records and the exact upstream parser/assembler source blobs,
then that parser and assembler independently reconstruct the embedded rows.
Those upstream tools are never linked into or invoked by the production
runtime.

### Wasm

Emit and validate the core module, then execute the same lowering through the
internal runtime:

```bash
./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target wasm -o target/polyasm-tier1/tier1.wasm
wasm-tools validate target/polyasm-tier1/tier1.wasm

./target/debug/polytime run \
    target/polyasm-tier1/tier1.poly \
    --engine wasm
```

The default execution above and this Wasm execution both print `2`.
`wasm-tools` is an optional independent validator; it is not used to generate
or execute the module. `polytime` accepts `.poly`, not arbitrary input Wasm,
and invokes the exact import- and export-free bytes generated by its internal
`WasmArtifact` path without Wasmtime. The internal `polyasm.entry` custom
section carries the typed entry index without reintroducing a public Wasm ABI.
The memory section encodes the same nonzero minimum and maximum, the decoder
rejects any growable module, and PolyASM bytecode rejects `memory.grow`.

### Rust

Debug bytecode retains the input C source exactly, while `emit --target rust`
generates standalone structural `no_std` Rust:

```bash
./target/debug/polytime recover-source \
    target/polyasm-tier1/tier1.poly \
    -o target/polyasm-tier1/tier1.recovered.c
cmp target/polyasm-tier1/tier1.c \
    target/polyasm-tier1/tier1.recovered.c

./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target rust -o target/polyasm-tier1/tier1_generated.rs
rustc \
    --crate-name polyasm_tier1 \
    --crate-type rlib \
    target/polyasm-tier1/tier1_generated.rs \
    -o target/polyasm-tier1/libpolyasm_tier1.rlib
```

The focused Tier 1 test also links a small Rust harness against that library,
allocates the fixed 64 KiB guest memory, calls the emitted `polyasm_fn_0`
entry body, and checks that it prints `2`. The same file also exposes
`POLYASM_ENTRY` and the equivalent `polyasm_entry` wrapper.

### Verilog

Emit and elaborate every board target. `poly_board` is intentionally a
task-local shell variable:

```bash
for poly_board in \
    xilinx-zynq-7000-100mhz \
    xilinx-alveo-u250-250mhz \
    intel-agilex-300mhz
do
    poly_verilog="target/polyasm-tier1/$poly_board.v"
    ./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
        --target "verilog:$poly_board" \
        -o "$poly_verilog"
    iverilog -g2012 -tnull "$poly_verilog"
done
```

`iverilog` is not part of emission, but `iverilog` and `vvp` are mandatory for
the repository validation below. The focused E2E test generates a testbench
for each board, elaborates it, runs it, and asserts the simulated result is
`2`. Vendor synthesis, bitstream generation, and physical deployment remain
the responsibility of the selected board toolchain.

Automatic execution uses PolyASM's own `no_std` `VerilogEmulator`. It first
requires the exact board's `VerilogEmitter` admission and static-clock proof,
then evaluates the admitted straight-line SSA operations and U32/U64 atomics
against caller-owned fixed memory. Production code does not call Icarus,
Verilator, or another simulation library. Icarus is used only as an independent
differential oracle for every scalar operator on all three boards; the atomic
test separately checks every supported operation and width:

The production inventory is twelve self-authored Rust modules: the facade,
lexer, parser, syntax tree, model, execution engine, elaborator, and its
`atomic`, `contract`, `instruction`, `support`, and `validation` authorities.
Its 18 unit tests cover parsing, contracts, board binding, execution, and RTL
mutation rejection. Seven differential tests compare all three boards with
Icarus across 420 scalar results per board, 108 atomic cells, 36 boundary cells,
48 load/store rejections, 12 invalid atomic launches, held/reset/back-to-back
handshakes, and a two-atomic schedule.

```bash
cargo test --locked -p polyasm-runtime --no-default-features \
    --features compiler --lib verilog::tests -- --nocapture
cargo test --locked -p polyasm-runtime --no-default-features \
    --features compiler --test verilog_differential -- --nocapture
cargo test --locked -p polyasm-compiler --no-default-features \
    --test fpga_atomic -- --nocapture
```

`polyasm-runtime` gates both its `verilog` module and the
`verilog_differential` target on `compiler`, so that feature is required for
either command to select anything.

Run only the complete Tier 1 E2E with:

```bash
cargo test --locked \
    -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --test tier1 \
    -- --nocapture
```

The assertions, independent-tool probes, Rust harness, and Verilog testbench are in
[`tests/tier1.rs`](../polyasm-cli/tests/tier1.rs).

## Rust target details

The repository's vendored rustc owns the built-in
`polyasm-unknown-unknown` target. Its Cranelift backend consumes rustc's typed,
monomorphized MIR and writes deterministic `.poly` bytecode directly. The
project gate links stage1 with `rustup`, records the active directory override,
temporarily selects `polyasm-stage1` for the repository with `rustup override
set`, and restores the recorded override immediately after the ordinary Cargo
build. Its EXIT trap performs the same restoration on every failure path. The
remaining target tests select the linked compiler explicitly through
`cargo +polyasm-stage1`. The gate runs the resulting module with `polytime` and
checks source recovery. No source parser, wrapper, runner, or target JSON
substitutes for this Cargo path.

## Why offloading is safe

The compiler lowers bytecode into a validated control-flow graph and produces
conservative `Always<T, Arch = Current>` evidence. Important properties include:

- `Always<StaticMemory>` and `Always<StaticMemoryUpper>` for guard-free or
  bounded memory placement.
- `Always<LinuxSafe>` for Linux kernel-space eligibility.
- `Always<EBPF>`, `Always<Verilog>`, and accelerator capabilities for target
  admission.
- `Always<StaticClock>` for a statically calculable FPGA schedule.

Derivation is automatic and source-located: every function receives a function
scope, every Rust closure lowered as its own MIR function receives a closure
scope, and every normalized instruction receives a statement scope. There is
no user-callable hook that manufactures an architecture proof. `polytime plan`
prints each scope's proofs and exact rejected block/instruction; an unsatisfied
Rust bound uses the dedicated `Always` diagnostic described in the [eBPF
eligibility tutorial](docs/ebpf-eligibility.md).

When compilation must fail unless one concrete function item keeps a property,
place the compiler-recognized assertion in Rust source:

```rust
use polyasm::property::{EBPF, arch, require_always};

fn foo() -> u32 {
    42
}

fn check_foo() {
    require_always::<EBPF, arch::Ebpf, _>(foo);
}
```

The Rust target resolves `foo` from authoritative MIR, includes its body in the
same CFG analysis used for placement, and erases the assertion before runtime.
The assertion neither consumes a saved report nor permits manual `Proof`
construction. The [function-item tutorial](docs/ebpf-eligible.md#1-your-first-proof)
shows the matching compile-pass and compile-fail cases.

On `polyasm-unknown-unknown`, `Always<T, Arch = Current>` is the compiler-owned
generic auto trait registered as a rustc lang item. Trait selection resolves a
concrete function item or closure, analyzes its normalized body transitively,
and derives or rejects the bound without a source-level implementation. Host
builds expose the same method-free API through the unsafe `CompilerEvidence`
compatibility boundary so verifier results can cross crate boundaries. Safe
application code cannot manufacture either kind of evidence;
`Proof::new_unchecked`, `bind_static_clock_unchecked`, and a manual
`CompilerEvidence` implementation are explicit unsafe escape hatches whose
misuse can invalidate the guarantee, just like an incorrect unsafe `Send` or
`Sync` implementation.

`StaticClockProof<Arch>` carries both the verified cycle bound and target
frequency. The const traits `ClockEq` and `ClockOrd` compare two such
`Always<StaticClock, Arch>` witnesses as exact `cycles / clock_hz` rationals;
`select_clock` returns the faster side and a reduced rational `ClockDelta`
during const evaluation. The placement planner can use that verified schedule
for an actual board only when the board, device, and transport identity is
exact. It rounds upward only at its integer-nanosecond boundary. The local
Verilog emulator is host software and never inherits FPGA cycle time; it needs
the same host-bound regional wall-time observation as the other local engines.

Compiler-issued scope evidence is tied to the analyzed module shape. Mutating
calls, memory shape, or graph structure makes the compiler regenerate or reject
that evidence instead of silently carrying it forward. When a proof is absent,
the region is rejected for that target and uses a safe fallback.

### Observe Wasm guard removal

The internal Wasm compiler derives `Always<StaticMemory, arch::Wasm32>` for
each load and store. `WasmMemoryProtection::Automatic` records a guard-free
operation only when that exact instruction has the proof;
`WasmMemoryProtection::Guarded` is the comparison mode that retains every
range guard. An unproved address remains guarded even when neighboring
instructions are proven.

The checked test performs 128 loads from one proven fixed address and one
load from a runtime address. Both modes return the same value and execute the
same number of Wasm instructions, while their plans and profiles differ as
follows:

| Execution plan                   | Removed guards | Retained/executed guards |
| -------------------------------- | -------------: | -----------------------: |
| automatic `Always<StaticMemory>` |            128 |                        1 |
| forced guarded baseline          |              0 |                      129 |

Each retained range check contributes three deterministic runtime work ticks,
so the automatic profile records 384 fewer ticks for this test. Wall-clock
comparison is a benchmark and not a test, because the test profile would time
an unoptimized build. `benches/wasm_guard.rs` refuses to run under
`debug_assertions`, pins the thread to one allowed CPU, and compiles a second
module — 128 proven load and store pairs plus one runtime-address load — under
both policies. It runs four warmup pairs, then alternates policy order over 21
paired samples of 20,000 complete entry invocations each, checking the same
returned value on every invocation. Every sample prints both raw nanosecond
totals and their relative saving, and the campaign line prints both medians,
the saving quartiles, and how many pairs the guard-free artifact won. The
benchmark fails unless the guard-free side wins a strict three-quarter
supermajority of pairs, the paired saving's lower quartile stays positive, and
the median paired saving exceeds the paired sample noise. Run both
observations directly:

```bash
cargo test --locked -p polyasm-runtime --no-default-features --features compiler \
    --lib wasm::tests::static_memory_proof_elides_guards_and_reduces_runtime_ticks \
    -- --exact --nocapture
cargo bench --locked -p polyasm-runtime --no-default-features --features compiler \
    --bench wasm_guard
```

The 21 paired samples establish that the improvement is observed across full
internal-Wasm invocations on the validation host; they deliberately do not
advertise a universal percentage. The implementation and counters are in
[`protection.rs`](../polyasm-runtime/src/wasm/protection.rs).

## Run the slab-backed zero-copy data path

The currently runnable host data-plane reference is `wasm-direct`'s ePipe
pipeline. Linux must have HugeTLB pages provisioned and a memlock limit large
enough for the pool; setup reports an error if either requirement is missing.
From the repository root, stream the top-level README through one fixed slab
pool, then verify the result byte for byte:

```bash
mkdir -p target
cargo run --quiet -p wasm-direct --profile production -- \
    --edma-kind io-uring \
    --io-uring-capacity 1024 \
    pipe "filesrc path=README.md chunk-size=256KiB ! fdsink" \
    > target/README.zero-copy.md
cmp README.md target/README.zero-copy.md
```

No external WebAssembly runtime executes this pipeline. On the native
`wasm-direct` build, the `standalone` feature enables the mmap-backed pool:
allocation asks for HugeTLB pages, locks them, and prefaults them. If huge pages
or the memlock limit are unavailable, setup fails rather than silently claiming
DMA-safe memory.

```text
setup once
  mmap + mlock + prefault slab pool (32 slots, 256 KiB payload target)
  io_uring SQ/CQ (capacity 1024)
                          │
hot path                  ▼
  input fd ──Read──► slab[pool context, index, len]
                         │
                         │ ePipe descriptor/refcount handoff
                         ▼
  output fd ◄─Write── same slab pages
```

Here, zero-copy has a precise scope: this command does not copy payload while
ownership moves across the ePipe edge. In the guest-compute path, descriptor
rings can cross a configured sandbox boundary without moving that payload. The
kernel/device still transfers bytes into and out of the userspace buffer;
io_uring uses ordinary raw-pointer `Read`/`Write` operations here, not
registered fixed buffers or kernel `splice`. `FileSrc` reads directly into an
allocated slab, `EPipeEntry` carries only handler/buffer-index/length metadata,
and the graph/handler context selects the pool. `FdSink` writes directly from
the same immutable slab. The relevant code is in
[`filesrc.rs`](../../crates/wasm-direct-core/src/epipe/builtins/filesrc.rs),
[`abi.rs`](../../crates/wasm-direct-core/src/epipe/abi.rs), and
[`fdsink.rs`](../../crates/wasm-direct-core/src/epipe/builtins/fdsink.rs).

### Conditions that make “zero-copy” true

The [ePipe paper](../../related-works/epipe-v1.pdf) separates three
host conditions from five VM/lifetime conditions. They are operational
requirements, not optimization hints:

| Condition | Required invariant                                                                      | Repository mechanism                                                                                                                                                                                                     |
| --------- | --------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| H1        | Pool/ring location, size, and lifetime stay fixed; in-flight pages remain pinned.       | mmap/lock/prefault `DMABuf`, descriptor rings, and a handle that borrows their owners.                                                                                                                                   |
| H2        | Validate every `(pool_id, offset, len)` before DMA or SQE submission, in constant time. | PolyASM `memory_range` and io_uring pointer-to-slice checks reject invalid ranges. `get_raw` resolves an index but clamps its requested length, so a provider must reject the original oversize request before using it. |
| H3        | From SQE submission until CQE consumption, a page's identity cannot change.             | Keep payloads in the external fixed pool, or use PolyASM `PinnedMemory`; movable `Vec`/growable memory is insufficient.                                                                                                  |
| VM1       | A per-operation pin, when used, lasts until that operation's completion is consumed.    | Alternative to a permanently pinned external pool; not the baseline command above.                                                                                                                                       |
| VM2       | The linear-memory base cannot relocate while direct host pointers exist.                | Fixed-address `PinnedMemory`, or avoid guest linear memory by using the external pool.                                                                                                                                   |
| VM3       | Memory growth cannot change the identity of already exposed bytes.                      | Fixed-size mapping for the PolyASM path; do not combine direct pointers with relocating growth.                                                                                                                          |
| VM4       | Every host handle continues to identify the same storage after guest activity.          | Stable pool registration plus slab index; never retain a pointer into movable memory.                                                                                                                                    |
| VM5       | Teardown happens only after every in-flight operation has completed.                    | Await/drain the ePipe handle first, then drop rings, pools, and mappings in reverse ownership order.                                                                                                                     |

PolyASM's [`PinnedMemory`](../polyasm-runtime/src/memory.rs) wraps its local
[`VirtualMemory::pinned_at`](../polyasm-runtime/src/virtual_memory.rs), which
uses direct Linux syscalls for an exact fixed mapping, `mlock`, and prefaulting
without `libc`. The hosted Linux `polytime` build in this README uses that
pinned mapping. Portable/no-feature builds use a fixed-capacity `LinearMemory`;
neither implementation exposes growth or reallocation, and every execution
engine checks that its page count, byte length, and base address remain
unchanged.
The Hello command still uses `LoopbackHost`, so its guest pages are fixed but
its in-memory endpoint intentionally copies payload for readable output.

Pinning alone is not H3: it prevents paging of the old physical pages but does
not prevent a VM from relocating its linear-memory base. The paper's relocation
litmus demonstrates that an I/O completion can then update the old pinned pages
while the guest observes the new mapping. Use the external slab strategy or
enforce VM2 through VM4 together.

### Ownership and copy boundaries

- A same-pool handoff moves only handler/buffer-index/length metadata; the pool
  identity stays in the graph context. Read-only fan-out increments the slab
  refcount and still does not copy payload bytes.
- Mutation after fan-out is copy-on-write: `EPipeBuf::to_mut` allocates and
  copies when the slab is shared. The `queue`, `grep`, and mutating
  `interpolate` built-ins also introduce payload copies and must not be used to
  describe this baseline as end-to-end zero-copy.
- The paper assigns a slab queue to each edge. The current
  `StaticElement::link_sinks` default instead reuses the upstream pool for a
  zero-copy identity edge. A custom element can explicitly create/register a
  pool to make an ownership boundary, but crossing into that different pool is
  an explicit payload-copy boundary in the current implementation.
- Slab identity is local to its pool. Never reinterpret an index under another
  pool ID, even if both pools have the same dimensions.

These rules are implemented by [`EPipeBuf`](../../crates/wasm-direct-core/src/epipe/buf.rs)
and the graph fan-out in
[`runtime.rs`](../../crates/wasm-direct-core/src/epipe/runtime.rs).

### Setup, steady state, and teardown

1. During setup, reserve and pin the pool, choose the chunk and queue sizes,
   create SQ/CQ/work rings, register pool IDs and stable handles, then start the
   io_uring/ePipe workers. Do not allocate another pool for each message.
2. In the hot path, allocate one slab guard, read directly into its address,
   freeze it, pass its descriptor/refcount through the graph, write from the
   same address, and let the final guard return the slot to the pool.
3. On teardown, stop new submissions, await and consume every completion, then
   release handles, rings, pools, and finally the locked mapping. Aborting a
   live work stream is not evidence that VM5 was met.

The paper measured its best one-core sequential result near a 256 KiB transfer
size and used an io_uring depth of 1024. Those are reproducible starting values,
not universal constants. The ePipe `FileSrc` pool has 32 slots independently of
the io_uring depth; benchmark the actual device, NUMA placement, and pipeline
before changing either value.

For direct hardware DMA, `NvmeSrc` registers the whole slab pool with a
VFIO/IOMMU-backed NVMe device once, computes each slab's IOVA from its index,
and DMA-reads directly into that slab before handing off the same descriptor.
That path requires a device bound to `vfio-pci`, an IOMMU group, huge pages,
memlock allowance, and device-specific provisioning. The checked-in
`hello-nvme` example contains hard-coded prototype addresses, so it is not
presented here as a portable command. See
[`nvmesrc.rs`](../../crates/wasm-direct-core/src/epipe/builtins/nvmesrc.rs) for
the configurable API.

PolyASM also provides `DirectHost<T: DirectTransfer>`. It passes the original
validated `GuestRead` or `GuestWrite` slice, plus its exact address, direction,
offset, and length, to the provider without allocating or owning payload bytes.
The pinned-memory test proves that a transfer at guest offset 4 exposes exactly
`LINEAR_MEMORY_BASE + 4` and that receive writes are observed in place:

```bash
cargo test --locked -p polyasm-runtime \
    --no-default-features --features pinned-memory --lib \
    direct::tests::descriptor_uses_the_fixed_pinned_guest_address -- --exact
```

`DirectTransfer` is synchronous, so the borrow itself closes the completion
lifetime. An asynchronous provider must retain an owning pinned-memory handle
and drain completions before teardown; a raw pointer alone is not sufficient.
The `wasm-direct` command above remains the runnable slab/ePipe throughput
workload, while `DirectHost` is the zero-copy PolyASM guest/provider boundary.

## Cloud-native placement

Placement consumes normalized data, not a telemetry wire protocol:

- `PrometheusMetrics::decode` validates and decodes Prometheus/OpenMetrics text
  and labels into the common `MetricStream`.
- `KprobeRingBuffer::decode` validates the stable `PLYM` v2 binary record and
  feeds lower-level kprobe/eBPF observations through that same stream. A scope
  byte selects which of the three boundaries a record publishes — target,
  activation or closed region — so a probe can name the exact host-bound
  identities a generation-2 lane is costed on, and `encode`,
  `encode_activation` and `encode_region` write them back.
- `OpenTelemetryRelay` forwards normalized observations and preserves their
  origin; OpenTelemetry is a relay, never the compiler protocol.
- Typed `DeviceClass`, `ResourceSlice`, `Device`, and `ResourceClaim` values
  drive `KubernetesDra::apply/prepare/unprepare/delete` for CPU, FPGA, GPU, DPU,
  and CXL resources without losing opaque DRA identities.
- The default `polytime auto` model carries every heterogeneous DRA target, not
  only the FPGA board: `Cxl`, `Cuda`, `Dpa`, `P4` and `Ptx` each get one
  generation-2 `OtherDevice` lane with empty configured terms and
  `requiring_region_telemetry`, so a claimed CXL, GPU or DPU device is
  enumerated and auditable but priced only by exact observations that arrived
  through the one unified access, never by a constant measured on another lane.
- Target/device and broad transfer measurements can report inventory and
  availability, but they cannot stand in for the exact production timing tuple.
  Production selection requires positive `polyasm_execution_setup_ns`,
  `polyasm_region_preparation_ns`, and
  `polyasm_region_execution_ns_per_visit` observations. `polytime plan` and the
  default `polytime run` consume the same guest-wide evidence. A normalized
  Prometheus snapshot and
  already-prepared DRA resources can be supplied without making OpenTelemetry a
  compiler protocol:

```bash
./target/debug/polytime plan target/work.poly \
    --queries 10000 \
    --input-bytes-per-query 1048576 \
    --output-bytes-per-query 4096 \
    --prometheus metrics.prom \
    --dra-device fpga:fpga0@abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789:verilog:xilinx-zynq-7000-100mhz
```

`--queries` supplies the positive expected invocation count used by the
selected `Cost` equation; omitting it means one invocation.
`--input-bytes-per-query` and `--output-bytes-per-query` supply the exact
per-invocation transfer payload; both default to zero. The plan prints all
three values, so a byte-bearing workload cannot silently reuse a zero-transfer
cost. The setup metric identifies `target`, `lane`, optional `device`,
`runtime_generation`, any required `runtime_fingerprint`, `transport`, the
canonical nonzero 64-lowercase-hex `host`, and `sequence`. Both region metrics
repeat that activation identity and add the canonical nonzero `artifact`, `function`,
`block`, and exact workload. Runtime generation must be at least 2, queries must
be positive, and the I/O byte counts may be zero. Each metric's newest sequence
for that complete identity must occur exactly once and its value must be greater
than zero. Missing labels, a ZERO sentinel, stale identity, a partial tuple,
duplicate newest sequences, and newest zero values fail closed. Remote
`polyasm_region_execution_ns_per_visit` already includes link, dispatch, and
device execution, so broad transfer telemetry is not overlaid on it.

The CLI form is
`<class>:<id>@<64-lowercase-hex-runtime-fingerprint>:<target>` and normalizes an
already-prepared claim into the plan. External device execution remains
unavailable unless the `polytime` binary has a transactional prepared-device
runtime linked and registered for that opaque DRA identity and its reported
nonzero fingerprint exactly matches the DRA binding; `--show-placement` reports
the exclusion otherwise. A claimed board
is never redirected to the in-process emulator merely because its target name
matches, and it is never reported as device execution after a Wasm fallback.

Collection is transactional: an invalid text document, binary record, or
multi-device claim changes nothing. DRA and kprobe observations can change
availability, but do not prove physical execution and do not make a candidate
cost-comparable without its exact three-part timing. With no external timing
input, `polytime` retains the fixed local Verilog-emulator and CPU candidates as
auditable `MissingTelemetry` records and runs the internal-Wasm portable
bootstrap with `optimal=false`. Controllers can also provide the same
`PlacementEnvironment` directly through `polyasm-compiler`.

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
`polyasm_runtime::Interpreter` library; `polytime --interpreter` is not an
available escape hatch when the binary itself cannot be built. `wasm-tools`,
`llvm-readelf`, `llvm-objdump`, `bpftool`, and `clang` are not generation-time
dependencies, but the complete repository validation requires them as
independent validators. It also requires Icarus Verilog so every board target is
elaborated and simulated.

## Crates

| Crate                   | Responsibility                                                                                                                                           |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `polyasm-format`        | The `.poly` v6 container, checksums, public PolyASM executable, compiler-private Pulley translation model, board ABI, and closed syscall/work namespaces |
| `polyasm`               | Bytecode model, fixed encoding, verifier, disassembler, and `Always` proof types                                                                         |
| `polyasm-cargo-example` | Workspace-only Cargo build, run, and harness-free target test with no third-party runtime dependency                                                     |
| `polyasm-frontend`      | Rust, C, and C++ subset parsers and bytecode lowering                                                                                                    |
| `polyasm-compiler`      | CFG lowering, capability proofs, Cost planning, telemetry/DRA, and target emitters                                                                       |
| `polyasm-runtime`       | Interpreter, Cranelift JIT/AOT regions, internal Wasm fallback, memory, and syscall ABI                                                                  |
| `polyasm-host`          | The numeric core host ABI bridging the runtime onto the linked `wasm-direct-core` builtins                                                               |
| `polyasm-cli`           | The `polytime` compiler, inspector, planner, emitter, and runner                                                                                         |

Those eight are every crate under `contrib/polyasm*`, and every one of them
declares `default = []`. Exactly one third-party crate is declared by any of
their production manifests: `cranelift-codegen`, which LANG requires as the
only code generator. None of the eight declares a `[build-dependencies]` table,
a parser generator, or a generated parser runtime — the Rust, C, and C++
frontend and the Verilog emulator both parse with their own recursive descent —
and `object` and `dynstat` are dev dependencies of `polyasm` and
`polyasm-host`; every other directly declared production dependency is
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
system. The one further crate named `polyasm-*` lives outside `contrib`: the
validation-only `hack/polyasm/epipe-perf-runner`, which `DESIGN-POLY-CI.md`
scopes and which links `clap` and the `wasm-direct-core` `std` suite under both
of the runtimes it times.

## Verify the implementation

From the repository root, run the repository-owned validation with either
equivalent entry point:

```bash
sudo -n apt-get install -y bpftool build-essential iverilog llvm python3 \
    qemu-user gcc-aarch64-linux-gnu gcc-riscv64-linux-gnu \
    libc6-dev-arm64-cross libc6-dev-riscv64-cross ripgrep
rustup component add --toolchain nightly rust-src
cargo install wasm-tools
cargo build --locked \
    --package polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime
./hack/polyasm/validate.sh
just validate-polyasm
```

The complete gate is Linux-only and requires `sudo -n true` to succeed, because
the generated socket-filter and XDP objects must be loaded into the real
kernel rather than merely inspected as ELF files.
It also requires the regular Loghub dataset file
`/opt/datasets/Thunderbird.log` and at least 26 GB free in `/dev/shm` or
`/tmp`; neither the ePipe input path nor the generated SF100 Q6 input can be
replaced by a fixture.

The gate uses nightly plus `rust-src` and GNU cross linkers to link the no-std
Cranelift CLI for `aarch64-unknown-linux-gnu` and
`riscv64gc-unknown-linux-gnu`. Native x86-64 and both qemu-user runners execute
the same unchanged `.poly`/`ModuleDigest` and oracle through `polyasm-user-ebpf` and the
`polyasm-interpreter` portable baseline. Five raw monotonic pairs in each
order re-derive separate medians. Every qemu row is
`emulated-comparative-only`: qemu wall-clock time is not native performance
evidence, and matching native AArch64/RISC-V64 raw samples remain required.

The command is the intended aggregate gate. Its presence does not establish a
successful run, and no current result is credited unless the corresponding
source, artifact, execution receipts, oracle, and timing rows were all checked
independently. The latest independent audit, on 2026-08-16, established these
lower-level results:

- The fresh PolyASM compiler emitted the dedicated positive, negative, closure,
  and statement diagnostics for the independently passing cases. The exact
  local raw-pointer example passes its debug `Always` obligations with rustc's
  null and alignment checks enabled. Its release artifact preserves the signed
  `I32` call boundary without `PortableFallback`; the focused gate obtains `42`
  from the internal user-space eBPF machine and joins the same source-anchored
  block through the privileged kernel eBPF lane. Byte-order checks rejected
  unspecified and native-endian casts, although one escaped-pointer diagnostic
  is currently anchored to the return terminator rather than the original cast.
- The internal user-space eBPF suite passed its 13 strict tests, all 313 pinned
  upstream positive programs, and all 60 pinned negative outcomes at their
  defined boundary. This is separate from privileged Linux loading.
- The internal Verilog parser/emulator passed 18 unit tests and seven independent
  Icarus differential tests. Icarus is a test oracle, not a production
  dependency.
- Fixed pinned memory, W^X JIT mappings, and JIT call arities zero through eight
  passed their focused tests. The Wasm guard-removal A/B test preserved output
  and observed fewer guards and lower time in both its full invocation and
  microbenchmark. These internal benchmarks are not paper-scenario results.

The aggregate gate and the three unchanged paper workloads are not currently
green. Their exact blockers are deliberately reported instead of being replaced
with fixtures, semantic reimplementations, or generated success records:

- **Connected Data Lake Q6.** The pinned `ring` path now names the identical
  isolated snapshot at `../../3rd/contrib/ring`; that supply-chain prerequisite
  alone is not a build result. The guest manifest still hard-enables
  `wasm-direct-core/std` and `wasm-direct-http`'s `serde-urlencoded` surface, so
  the unchanged dependency graph is not a PolyASM `no_std` graph. A previously
  produced Wasm artifact exported `lakehouse::q-6` while the runner requested
  `lakehouse`/`q6`; a temporary export-name-only experiment returned the
  deterministic oracle `170000`, but that adapter was not the unchanged artifact
  and is not credited. No fresh unchanged Wasm or PolyASM Q6 execution is
  established.
- **ePipe.** The immutable scenario source first reaches an incorrect
  `serde_core` endian rejection under the PolyASM target. Beyond that point it
  refers to `AnonymousNodeInstance`, `Grep`, `Interpolate`, `FdSrc`, `FdSink`, and
  `FileSrc` APIs that the current core does not expose in that form. Its current
  Wasm build also fails the same source/API feature boundary. No unchanged
  PolyASM/Wasm pair has therefore executed, and no PolyASM-versus-Wasmtime
  throughput comparison has been made.
- **S3.** All 11 unchanged guest packages were attempted independently with the
  PolyASM target; none built. Six have hard-`std` chains: `bucket-get`
  (`serde-urlencoded` plus XML), `object-delete` (XML), `object-post`
  (`serde-urlencoded`), `object-put` (XML), `root-get` (XML), and `root-post`
  (`serde-urlencoded` plus XML). The other five stop at the `yoke` generic-call
  endian false positive. The current nightly `wasm32-unknown-unknown` baseline
  also fails in the shared `cdl` graph because of `uuid` RNG/`std` configuration
  and a duplicate panic implementation. There is no runnable baseline/candidate
  pair, so neither the 10 reachable artifacts, `object-post`, the request matrix,
  nor the Q6 50-path comparison is credited as executed.

The immutable Q6, ePipe, and S3 sources and their scenario scripts were not
modified. Consequently there is currently no correctness-parity conclusion and
no equal-or-better performance conclusion for those paper scenarios. The
gateway's conservative bounds and the campaign scripts remain implementation
intent until the unchanged artifacts build and the full forward/reverse
campaigns pass on the same host.

### The Wasmtime comparison path

The ePipe comparison is defined by its artifacts, not by a script.
`contrib/demo-epipe-guest` is the exact eight-scalar `epipe/consume` guest: one
`#[export(namespace = "epipe", name = "consume")]` function whose entire
interface is capability, offset, size, chunk size, ring capacity, pool minimum
chunks, timeout, and fold kind as `u64`. It carries no payload pointer and no
payload length, so neither engine can be handed a different amount of work
through its signature. That single source is compiled twice, unmodified, to
`wasm32-unknown-unknown` and to `polyasm-unknown-unknown` under the same
profile and the same empty feature selection.

`hack/polyasm/epipe-perf-runner` is likewise one host source compiled twice
with exactly one engine feature. `polyasm` links `polyasm-host` and
`polyasm-runtime`; `wasmtime` links `wasm-direct-core/dylib-wasm-wasmtime`.
Selecting neither or both is a `compile_error!`, so no binary can hold both
engines and the two dependency closures stay disjoint; the gate builds both
rejected combinations and requires that exact diagnostic. Both builds present
the same `clap` interface, install the same numeric capability over the same
region, register the same `regionsrc` and `noop` elements, consume the same
`contrib/demo-cxl-guest-runner` producer on the same pinned CPU, and time
themselves with the linked `crates/dynstat` `TrialTimer` over
`CLOCK_MONOTONIC_RAW`.

Neither timed region contains module preparation. The Wasmtime build loads an
ahead-of-time artifact compiled from the same `.wasm` by the same Wasmtime
version, and the PolyASM build decodes, hosts, and instantiates its `.poly`
work before the timer starts. Both stop the timer immediately after the identical terminal
identity check named by `TIMER_BOUNDARY`, so PolyASM's backend-evidence
verification is outside the boundary and the Wasmtime build performs no
matching work inside it. Each run prints one `EPIPE_PERF_RESULT` line carrying
the engine, boundary, timing schema, clock, start, stop, and elapsed
nanoseconds, run tag, observed bytes, fold, and fold value, and every producer
terminal, consumer terminal, and payload oracle must agree before a row counts.

Two payload patterns run in a Wasmtime-first campaign and in a
PolyASM-first reverse campaign, each with two warmups and nine measured
samples per engine. The gate records every raw row, recomputes every median
from those rows in a separate replay, and requires
PolyASM to be strictly faster in all four pattern/order cells;
an equal median is a failure, not a pass. The Thunderbird
`log-filter` and `log-filter-sha256` exports apply the same rule over the
paper's 12-size 512 B through 1 MiB chunk sweep with five warmups and 300
measured samples per cell in both engine orders: every timed output must match
the native byte oracle, and both orders require a strictly faster PolyASM
median. Around both campaigns the gate audits each binary's normal dependency
closure and `ldd` output for an external WebAssembly or Tier 1 runtime and
traces the PolyASM process for any `execve` that escapes the internal runtime.

That is the path and its policy. It is not a result. No measurement from either
campaign is recorded in this guide, and the blockers listed above still stand.

The individual crate commands are:

```bash
cargo test --locked -p polyasm --no-default-features
cargo test --locked -p polyasm-frontend --no-default-features
cargo test --locked -p polyasm-compiler \
    --no-default-features --features cranelift
cargo test --locked -p polyasm-runtime --no-default-features
cargo test --locked -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory
```

Check the portable `no_std` build and run the release RV32I co-verification
gate:

```bash
cargo check --locked -p polyasm-runtime --no-default-features

cargo bench --locked -p polyasm-compiler \
    --bench feriver --no-default-features
```

[FERIVer](https://arxiv.org/pdf/2504.05284) proposes exactly three RV32I
workloads in section 4.2 — “skew sort (ssort), quick sort (qsort), and message
digest algorithm 5 (md5)” — and publishes a FERIVer verification speed for
them in two figures. Figure 6 plots those three workloads on FERIVer,
Verilator and XSim; it carries no error-rate dimension and precedes section
4.2's manual “workload.mem” error injection. Figure 7 repeats the same three
on its “Benchmarks” axis, and its legend names four DUT error rates, “Error
Rate 0%”, “Error Rate 10%”, “Error Rate 20%” and “Error Rate 50%”. Figure 6
adds no workload and no error rate outside that matrix, so those twelve
workload/error-rate cells are every FERIVer verification speed the paper
plots: figure 5 plots illustrative processing time for a hypothetical
five-instruction case, not a measured speed, and figure 6's “167 x”, “177 x”,
“150 x”, “20 x”, “21 x” and “35 x” labels are speed-up ratios over XSim and
Verilator, not further FERIVer speeds. The paper's two remaining FERIVer
speeds are prose: the abstract's rounded “5 million instructions per second
(MIPS)”, which names no workload and is quoted with the 150x XSim and 35x
Verilator ratios that figure 6 prints on its ssort row, and section 4.2's 5.31
MIPS qsort peak. The gate below runs every one of the twelve: nothing is
dropped, and nothing outside the paper is added. Section 4.2 reports that “the
observed verification speed of FERIVer is up to 5.31 MIPS measured when
running the qsort benchmark”, so 5.31 MIPS is the highest speed the paper
reports for any workload at any error rate, and a cell that strictly exceeds
it strictly exceeds every cell the paper publishes.

The PolyASM number measures the same kind of work: one function-accurate RV32I
ISS and one independently decoded RTL-style state machine — fetch, decode,
execute, memory, writeback — both execute every raw 32-bit instruction, then a
lockstep arbiter compares all 32 GPRs and PC at that instruction boundary. Only
an instruction retired by both models and followed by all 33 comparisons enters
the MIPS numerator. The DUT is an internally implemented software RTL FSM with
no external execution runtime, not a claim that PicoRV32 was synthesized on the
benchmark host.

The three images execute real algorithms rather than repeated graph shapes.
Their names follow FERIVer's published cells, but the paper does not publish
`workload.mem`, source, inputs, or per-cell instruction counts:

- the repository's `ssort` workload orders the six suffixes of `banana` in
  RV32I load/store, comparison, and control-flow instructions and checks
  `[5, 3, 1, 0, 4, 2]`; FERIVer expands its `ssort` label as “skew sort”, so
  label and matrix-position parity are claimed, not binary, input, or
  algorithm identity;
- `qsort` performs an in-place Lomuto quicksort with an RV32I memory stack and
  checks the sorted eight-word result;
- `md5` executes all 64 rounds of the standard one-block MD5 transform and
  checks the four digest words for `abc`.

FERIVer does not publish its exact `workload.mem` bytes or inputs, so PolyASM
does not claim byte-identical benchmark binaries. The comparison is
like-for-like only at the level the paper makes reproducible: the same three
published cell labels, actual RV32I instruction execution by two independent
models, instruction-level architectural-state comparison, the same normalized
verified-instructions-per-second unit, and the paper's 5.31 MIPS peak as the
strict threshold. The paper links no artifact, so this is a normalized
published-peak comparison, not a same-machine speedup ratio. The two numbers
are also produced on different hardware: FERIVer runs its ISS on the AMD Zynq
XC7Z020 PS, a dual-core ARM Cortex-A9, with the PicoRV32I DUT in the Artix-7
PL, while the PolyASM cells are timed on the benchmark host CPU, so part of
the margin is host speed and is not attributable to the removed stages. In
particular, the `ssort` row is a transparent workload proxy, not a claim to
reproduce FERIVer's unpublished skew-sort program.

FERIVer parameterizes how often the two models are compared: section 3.2's
`strobe_counter` selects the interleave, and its worked example pauses “after
every 3 instructions when strobe_counter is set to 3”. The PolyASM path fixes
that interval at one and compares after every retirement, so none of the
measured throughput comes from checking less often than the paper's framework
does, and the MIPS numerator counts only instructions both models retired and
the arbiter then compared.

Every workload runs at figure 7's four DUT mismatch rates, 0%, 10%, 20% and
50%. A fault at each 10th, 5th, or 2nd retirement changes a monitored RTL
register after the DUT transition and before comparison. Section 4.2 injects
its errors by modifying instructions in `workload.mem` instead, so a cell
reproduces the paper's mismatch rate, not its injection mechanism: both
PolyASM models fetch from one immutable image, and `verify` rejects any
retirement whose two instruction words differ. `FailFast` stops at
the first generated checkpoint. `FailThrough` retains the checkpoint, restores
the DUT from the reference architectural state, and verifies the rest of the
program. The fail-through tests cover all 12 cells, exact mismatch counts,
final algorithm outputs, and the bounded trace. A separate fail-fast test
covers every cell and requires the first scheduled checkpoint in faulted
cells. One further test walks figure 5's illustrative five-instruction
scenario, where the DUT fails on the fourth instruction, and requires
detection at exactly that boundary and an identical architectural state in
both models after the recovery. The release benchmark pins itself to one CPU,
performs three untimed warmups, and records 21 independent wall-clock samples
for every cell. Every timed cell runs `FailThrough`, so a faulted cell
verifies its workload to completion instead of stopping at its first
checkpoint; `FailFast` truncates a faulted run and is therefore a correctness
test only, never a timed cell. Each raw sample processes at least 250,000
dual-model instructions, so every cell processes at least 5.25 million
measured instructions. It aborts unless the minimum—not merely the median or
aggregate—of all 21 samples strictly exceeds 5.31 MIPS, and it applies that
rule to each of the 12 cells separately: the threshold is never averaged over
cells, and no cell passes on another cell's margin. The validator
independently recomputes every raw throughput, the per-cell minimum and
median, and the exact 252-sample campaign cardinality:

| RV32I workload                             |    0% error |   10% error |   20% error |   50% error |
| ------------------------------------------ | ----------: | ----------: | ----------: | ----------: |
| repository suffix-ordering proxy (`ssort`) | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |
| quicksort (`qsort`)                        | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |
| MD5 (`md5`)                                | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |

Before timing, two narrow architecture predicates establish that the measured
path covers FERIVer's published dual-model observation surface and that direct
in-process state comparison removes the published PCAP, QEMU, replay, and
reconstruction stages while comparing one additional architectural word.
Those predicates are not treated as performance evidence; only the CPU-pinned
raw measurements establish the normalized throughput result. Section 4.2 names
reconstruction as the cause of FERIVer's own error-rate degradation — “The
reduced speed primarily comes from the dominance of the time-consuming
reconstruction process as the number of mismatches between ISS and RTL
simulations increases” — and that is the stage the measured path does not
have: a mismatch here writes one bounded record and restores the DUT from the
reference architectural state, with no re-simulation, so a faulted column adds
a fixed per-mismatch cost rather than a growing one. The benchmark does not
isolate each factor or claim physical-FPGA resource dominance. Both models
consume the same immutable fixed instruction image, keep separate register
files and fixed memories, and exchange states through a direct shared trace.
`workspace_bytes` is the exact `DualModelVerifier` object size; the
caller-owned immutable program image is intentionally outside that count and
exposes its raw instruction and initial-memory slices separately. A matching
instruction allocates and records nothing. Mismatches retain
at most 64 complete ISS/RTL checkpoints; further mismatches increment a bounded
counter without allocating. A counting-allocator integration test proves zero
heap allocations in a 50%-error pass.

| verification-path property   |                              FERIVer paper |                                             PolyASM RV32I path |
| ---------------------------- | -----------------------------------------: | -------------------------------------------------------------: |
| compared architectural state | 31 sampled GPRs + checkpoint PC (32 words) |                                    all 32 GPRs + PC (33 words) |
| execution models             |               QEMU ISS + PicoRV32I RTL DUT |                direct Rust ISS + independent RTL state machine |
| FPGA instrumentation         |               475 LUT / 9 BRAM36K / 124 FF | unknown and not compared; the software DUT was not synthesized |
| matching-state transport     |                         PCAP path required |                       direct fixed trace; zero transport bytes |
| mismatch records             |             checkpoint then reconstruction |                    64 fixed records; fail-fast or fail-through |
| QEMU footprint               |          about 650 MB storage / 250 MB DDR |                           no QEMU and no production dependency |
| waveform reconstruction      |                    required after mismatch |                                       not on the measured path |

The paper's approximately 140 MB/s PCAP value remains a channel ceiling; it is
not converted into invented bytes per instruction. The architecture test
checks observation-surface coverage and the removal of published host stages.
It deliberately excludes FPGA area because PolyASM's software RTL model was
not synthesized, and unknown LUT/BRAM/FF counts are never treated as zero. The
production verifier is `no_std`, uses no external runtime or emulator
dependency, and the single `feriver` bench invoked by
`hack/polyasm/validate.sh` gates all 12 cells.

The language and implementation contract is defined in [`LANG.md`](../../LANG.md).
