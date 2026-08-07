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

PolyASM is `no_std` by default. Its main path does not depend on `libc`, a
dynamic linker, or an external WebAssembly runtime such as Wasmtime. `eDMA` and
`ePipe` provide the intended data-transfer boundary. Every executable engine
uses a fixed-size guest-memory contract. Hosted `polytime` additionally maps
that memory at the PolyASM linear-memory base, locks it, and prefaults it; a
pinning failure aborts execution instead of falling back to pageable memory.

The hosted `polytime` runner currently executes native CPU regions, verified
user-space eBPF regions, and the internal Wasm fallback. The other proof-gated
targets produce backend artifacts and placement metadata for a device runtime
or cloud controller; the CLI does not pretend to deploy them to hardware by
itself.

Choose the shortest path for the task at hand:

- [Run eDMA/ePipe Hello on eBPF, the interpreter, and internal Wasm](#follow-one-message-from-edma-to-epipe).
- [Build, run, test, and recover Rust through `polyasm-unknown-unknown`](#cargo-target-quickstart).
- [Reproduce every Tier 1 target](#reproduce-every-tier-1-target).
- [Run the pinned zero-copy data paths](#run-the-slab-backed-zero-copy-data-path).
- [Run the one-command project proof](#verify-the-implementation).

## Quick start

The workspace selects nightly Rust and declares Rust 1.98 as its minimum
version. The checked-in `rust-toolchain.toml` installs the expected toolchain.

Build `polytime` from the repository root:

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

The checked-in Cargo adapter exposes `polyasm-unknown-unknown`; do not try to
install that target with `rustup`. It uses `wasm32-unknown-unknown` for ordinary
Rust target queries and dependency fallback, so install that standard target
once if it is not already available:

```bash
rustup target add wasm32-unknown-unknown
```

Compiler and runtime code remains Rust-only under `contrib/polyasm*`. The
minimal Cargo bootstrap, rustc-wrapper, runner, and validation orchestration
live under `hack/polyasm`. Shell scripts are forbidden everywhere under the
repository's entire `contrib/` tree; all such orchestration lives under
`hack/`.

From the repository root, the literal target build works without a target JSON
or extra environment variables:

```bash
cargo build --target polyasm-unknown-unknown
```

The default member is the dependency-free
[`polyasm-cargo-example`](../polyasm-cargo-example), so the command creates the
executable bytecode at:

```text
target/polyasm-unknown-unknown/debug/polyasm-cargo-example.poly
```

Build that package explicitly, run it through Cargo's checked-in PolyASM
runner, and execute its harness-free target test with:

```bash
cargo build --target polyasm-unknown-unknown \
    -p polyasm-cargo-example
cargo run --target polyasm-unknown-unknown \
    -p polyasm-cargo-example
cargo test --target polyasm-unknown-unknown \
    -p polyasm-cargo-example \
    --test target
```

The run prints `42`, and the target test prints `2`. The built artifact is also
a regular `.poly` module and can be passed directly to `polytime`:

```bash
./target/debug/polytime \
    target/polyasm-unknown-unknown/debug/polyasm-cargo-example.poly
```

This prints `42` as well. The adapter bootstraps its Rust target driver when
needed; it does not use an external WebAssembly runtime. For primary Cargo
executables, the adapter first asks the real `rustc` frontend for MIR and
refuses to emit `.poly` unless every lowered function is present in that MIR.
The hashed artifact beside Cargo's dependency output retains the matching
`*.poly.mir` evidence.

Recover the debug artifact byte for byte, then build a release artifact whose
source is reconstructed structurally:

```bash
./target/debug/polytime recover-rust \
    target/polyasm-unknown-unknown/debug/polyasm-cargo-example.poly \
    -o target/polyasm-cargo-example.debug.rs
cmp contrib/polyasm-cargo-example/src/main.rs \
    target/polyasm-cargo-example.debug.rs

cargo build --release --target polyasm-unknown-unknown \
    -p polyasm-cargo-example
./target/debug/polytime recover-rust \
    target/polyasm-unknown-unknown/release/polyasm-cargo-example.poly \
    -o target/polyasm-cargo-example.release.rs
rustc --crate-name polyasm_recovered --crate-type rlib \
    target/polyasm-cargo-example.release.rs
```

The repository contains a minimal addition example:

```rust
pub fn add(lhs: i64, rhs: i64) -> i64 {
    lhs + rhs
}
```

Compile and execute it:

```bash
./target/debug/polytime compile-rust \
    contrib/polyasm-cli/tests/fixtures/add.rs \
    -o target/add.poly

./target/debug/polytime target/add.poly 19 23
```

The result is:

```text
42
```

By default, execution uses the hybrid runtime: the selected `Cost` equation
chooses between eligible local native regions and their exact internal Wasm
fallbacks. Use the interpreter when deterministic step-by-step execution is
more useful:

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

A debug build retains exact source bytes and source-to-PC mappings, so
`recover-rust` can reproduce the original Rust source. A release build removes
those bytes and reconstructs equivalent structural `no_std` Rust instead:

```bash
./target/debug/polytime compile-rust \
    contrib/polyasm-cli/tests/fixtures/add.rs \
    --release \
    -o target/add-release.poly
```

For C and C++, `recover-source` reproduces debug source bytes, including
preprocessor lines. Release bytecode deliberately has no source payload and the
command fails closed instead of inventing includes:

```bash
./target/debug/polytime compile-c input.c -o target/input-c.poly
./target/debug/polytime recover-source target/input-c.poly -o target/input.c
cmp input.c target/input.c

./target/debug/polytime compile-cpp input.cpp -o target/input-cpp.poly
./target/debug/polytime recover-source target/input-cpp.poly -o target/input.cpp
cmp input.cpp target/input.cpp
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

| Target argument | Artifact | Admission rule |
| --- | --- | --- |
| `wasm` | Import- and export-free core Wasm | Fixed min=max memory and internal typed-entry metadata |
| `rust` | Structural `no_std` Rust | Valid typed graph |
| `ebpf`, `xdp` | eBPF ELF object with BTF | Kernel-compatible ABI, bounded control flow, safe integer/memory operations |
| `verilog:<board>` | Synthesizable Verilog | Static memory and clock proof for the exact board |
| `native:x86_64` | Native object | Cranelift-compatible native graph |
| `native:aarch64` | Native object | Cranelift-compatible native graph |
| `native:riscv64` | Native object | Cranelift-compatible native graph |
| `cxl` | Fixed-memory Wasm artifact | Static upper memory bound |
| `cuda` | CUDA-oriented LLVM bridge IR | Accelerator-compatible graph |
| `dpa` | DPA C source | DPU-compatible graph |
| `ptx` | PTX source | Accelerator-compatible graph |
| `p4` | P4 source | Straight-line packet-compatible graph |
| `llvm-bridge` | LLVM IR | Explicit Cranelift-to-LLVM bridge path |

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

One checked-in function is deliberately valid for eBPF, XDP, Wasm, Rust, and
Verilog:

```rust
pub fn tier1() -> u32 {
    2
}
```

The source is [`tests/fixtures/tier1.rs`](../polyasm-cli/tests/fixtures/tier1.rs).

Create one `.poly` file through the Rust target mode and execute it:

```bash
mkdir -p target/polyasm-tier1
./target/debug/polytime rustc \
    --target polyasm-unknown-unknown \
    contrib/polyasm-cli/tests/fixtures/tier1.rs \
    -o target/polyasm-tier1/tier1.poly

./target/debug/polytime target/polyasm-tier1/tier1.poly
```

The result is `2`. Every command below consumes those same verified bytecode
bytes; no target gets a hand-written substitute.

| Tier 1 route | What is reproduced |
| --- | --- |
| eBPF | Cost-planned user/kernel execution, plus a strict ELF64 `EM_BPF` object with `socket`, GPL, BTF, symbol, and terminating `EXIT` records; the Linux gate observes JIT return `42` |
| XDP | A separate strict ELF64 `EM_BPF` object with an `xdp` section; the Linux verifier/JIT gate observes `2` (`XDP_PASS`) |
| Wasm | Import- and export-free core Wasm with a typed `polyasm.entry` custom entry record; the internal runtime executes the exact emitted bytes and returns `2` |
| Rust | `polyasm-unknown-unknown` bytecode, exact debug-source recovery, and structural `#![no_std]` Rust that compiles and executes |
| Verilog | Board-specific clock metadata, a wired request/ready atomic data path, and a result of `2` on all three checked-in board targets |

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
Kernel execution never enters that machine; an unavailable loader fails closed
to the same internal Wasm fallback. `emit --target ebpf` only accepts the
strict kernel ABI. Attaching a long-lived application object still requires a
selected hook or network device and an environment-owned lifecycle. Repository
validation performs
privileged loads of independently generated socket-filter and XDP objects,
requires the Linux verifier to accept both, confirms
`CONFIG_BPF_JIT_ALWAYS_ON`, and uses `bpftool prog run` to observe return
values `42` and `2` from the two JIT paths.

The user-space engine is also tested against all 313 cases in the pinned
[`bpf_conformance`](https://github.com/Alan-Jowett/bpf_conformance/tree/43348644c4b4701f976da1d1dcee53176d61b7b3/tests)
corpus. Its fixture records that exact upstream commit and the sorted upstream
manifest digest
`07e231898a89d140f7d899cbd0a6ad4a943246da4991509ad44b9b3e3fba1f68`.
The test requires exactly 313 decoded streams, executes every one through the
production fixed-memory machine without an allowlist or policy rejection,
compares upstream `r0`, and checks a zero canary outside the fixed input
window. This is an external ISA contract, separate from emitter-authored unit
tests.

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

Debug bytecode retains the fixture exactly, while `emit --target rust`
generates standalone structural `no_std` Rust:

```bash
./target/debug/polytime recover-rust \
    target/polyasm-tier1/tier1.poly \
    -o target/polyasm-tier1/tier1.recovered.rs
cmp contrib/polyasm-cli/tests/fixtures/tier1.rs \
    target/polyasm-tier1/tier1.recovered.rs

./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target rust -o target/polyasm-tier1/tier1_generated.rs
rustc \
    --crate-name polyasm_tier1 \
    --crate-type rlib \
    target/polyasm-tier1/tier1_generated.rs \
    -o target/polyasm-tier1/libpolyasm_tier1.rlib
```

The focused Tier 1 test also links a small Rust harness against that library,
allocates the fixed 64 KiB guest memory, calls `polyasm_fn_0`, and checks that
it prints `2`.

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

The workspace adapter makes `cargo build`, `cargo run`, and `cargo test` accept
`--target polyasm-unknown-unknown` even though upstream `rustc` does not ship a
built-in target with that name. Primary Cargo executables and harness-free test
targets are checked against rustc MIR and lowered to deterministic `.poly`
bytecode. Ordinary Rust target queries and non-PolyASM dependencies use the installed
`wasm32-unknown-unknown` fallback. The target runner executes the resulting
bytecode with PolyASM's internal runtime, without Wasmtime.

For a one-off source file outside a Cargo package, `polytime` also exposes a
direct Rust-target compatibility mode:

```bash
./target/debug/polytime rustc \
    --target polyasm-unknown-unknown \
    contrib/polyasm-cli/tests/fixtures/add.rs \
    -o target/targeted.poly

./target/debug/polytime target-spec
```

The direct mode uses the same PolyASM Rust frontend and emits the same
deterministic bytecode as `compile-rust`.

## Why offloading is safe

The compiler lowers bytecode into a validated control-flow graph and produces
conservative `Always<T, Arch = Current>` evidence. Important properties include:

- `Always<StaticMemory>` and `Always<StaticMemoryUpper>` for guard-free or
  bounded memory placement.
- `Always<LinuxSafe>` for Linux kernel-space eligibility.
- `Always<EBPF>`, `Always<Verilog>`, and accelerator capabilities for target
  admission.
- `Always<StaticClock>` for a statically calculable FPGA schedule.

`StaticClockProof<Arch>` carries both the verified cycle bound and target
frequency. The const traits `ClockEq` and `ClockOrd` compare two such
`Always<StaticClock, Arch>` witnesses as exact `cycles / clock_hz` rationals;
`select_clock` returns the faster side and a reduced rational `ClockDelta`
during const evaluation. The placement planner uses the verified schedule for
Verilog cost prediction, rounds upward only at its integer-nanosecond boundary,
and still lets newer target/device telemetry override that prediction.

Proofs are sealed to the analyzed module shape. Mutating calls, memory shape, or
graph structure invalidates reuse instead of silently carrying stale evidence.
When a proof is absent, the region is rejected for that target and uses a safe
fallback.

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

The [ePipe paper](../../kubecon_jp_2026/assets/paper-epipe.pdf) separates three
host conditions from five VM/lifetime conditions. They are operational
requirements, not optimization hints:

| Condition | Required invariant | Repository mechanism |
| --- | --- | --- |
| H1 | Pool/ring location, size, and lifetime stay fixed; in-flight pages remain pinned. | mmap/lock/prefault `DMABuf`, descriptor rings, and a handle that borrows their owners. |
| H2 | Validate every `(pool_id, offset, len)` before DMA or SQE submission, in constant time. | PolyASM `memory_range` and io_uring pointer-to-slice checks reject invalid ranges. `get_raw` resolves an index but clamps its requested length, so a provider must reject the original oversize request before using it. |
| H3 | From SQE submission until CQE consumption, a page's identity cannot change. | Keep payloads in the external fixed pool, or use PolyASM `PinnedMemory`; movable `Vec`/growable memory is insufficient. |
| VM1 | A per-operation pin, when used, lasts until that operation's completion is consumed. | Alternative to a permanently pinned external pool; not the baseline command above. |
| VM2 | The linear-memory base cannot relocate while direct host pointers exist. | Fixed-address `PinnedMemory`, or avoid guest linear memory by using the external pool. |
| VM3 | Memory growth cannot change the identity of already exposed bytes. | Fixed-size mapping for the PolyASM path; do not combine direct pointers with relocating growth. |
| VM4 | Every host handle continues to identify the same storage after guest activity. | Stable pool registration plus slab index; never retain a pointer into movable memory. |
| VM5 | Teardown happens only after every in-flight operation has completed. | Await/drain the ePipe handle first, then drop rings, pools, and mappings in reverse ownership order. |

PolyASM's [`PinnedMemory`](../polyasm-runtime/src/memory.rs) wraps
[`VirtualMemory::pinned_at`](../../crates/wasm-direct-core/src/vmem.rs), which
uses an exact fixed mapping, `mlock`, and prefaulting on its supported Unix
path. The hosted `polytime` build in this README uses that pinned mapping on
Unix. Portable/no-feature builds use a fixed-capacity `LinearMemory`; neither
implementation exposes growth or reallocation, and every execution engine
checks that its page count, byte length, and base address remain unchanged.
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
`hello-nvme` scenario contains hard-coded prototype addresses, so it is not
presented here as a portable command. See
[`nvmesrc.rs`](../../crates/wasm-direct-core/src/epipe/builtins/nvmesrc.rs) for
the configurable API.

PolyASM also provides `DirectHost<T: DirectTransfer>`. It passes the original
validated `GuestRead` or `GuestWrite` slice, plus its exact address, direction,
offset, and length, to the provider without allocating or owning payload bytes.
The pinned-memory test proves that a transfer at guest offset 4 exposes exactly
`LINEAR_MEMORY_BASE + 4` and that receive writes are observed in place:

```bash
cargo test -p polyasm-runtime --all-features \
    direct::tests::descriptor_uses_the_fixed_pinned_guest_address -- --exact
```

`DirectTransfer` is synchronous, so the borrow itself closes the completion
lifetime. An asynchronous provider must retain an owning pinned-memory handle
and drain completions before teardown; a raw pointer alone is not sufficient.
The `wasm-direct` command above remains the runnable slab/ePipe throughput
scenario, while `DirectHost` is the zero-copy PolyASM guest/provider boundary.

## Cloud-native placement

Placement consumes normalized data, not a telemetry wire protocol:

- `PrometheusMetrics::decode` validates and decodes Prometheus/OpenMetrics text
  and labels into the common `MetricStream`.
- `KprobeRingBuffer::decode` validates the stable `PLYM` v1 binary record and
  feeds lower-level kprobe/eBPF observations through that same stream.
- `OpenTelemetryRelay` forwards normalized observations and preserves their
  origin; OpenTelemetry is a relay, never the compiler protocol.
- Typed `DeviceClass`, `ResourceSlice`, `Device`, and `ResourceClaim` values
  drive `KubernetesDra::apply/prepare/unprepare/delete` for CPU, FPGA, GPU, DPU,
  and CXL resources without losing opaque DRA identities.
- The planner overlays the newest target/device measurements on the selected
  `Cost` equation before placing each graph region.

Collection is transactional: an invalid text document, binary record, or
multi-device claim changes nothing. The end-to-end test prepares a DRA GPU,
selects it from Prometheus cost data, then relays a kprobe availability update
through OpenTelemetry and observes the same graph fall back to Wasm. The
current `polytime plan` command uses a local environment; a controller supplies
the same `PlacementEnvironment` through `polyasm-compiler`.

## Command reference

| Command | Purpose |
| --- | --- |
| `polytime <module.poly> [args...]` | Execute a module directly |
| `polytime run <module.poly>` | Execute with the hybrid runtime |
| `polytime compile-rust <input.rs>` | Compile the supported Rust subset |
| `polytime compile-c <input.c>` | Compile the supported C subset |
| `polytime compile-cpp <input.cpp>` | Compile the supported C++ subset |
| `polytime rustc --target polyasm-unknown-unknown <input.rs>` | Use Rust target mode |
| `polytime hello [-o <output.poly>]` | Generate the eDMA-to-ePipe Hello module |
| `polytime validate <module.poly>` | Decode and verify bytecode |
| `polytime inspect <module.poly>` | Show module metadata and signatures |
| `polytime disassemble <module.poly>` | Show instructions and source locations |
| `polytime recover-rust <module.poly>` | Recover exact or structural Rust |
| `polytime recover-source <module.poly>` | Recover exact debug Rust, C, or C++ source |
| `polytime plan <module.poly>` | Explain proofs, cost, and region placement |
| `polytime emit <module.poly> --target <target>` | Emit a target artifact |
| `polytime target-spec` | Print the Rust target specification |

Run `polytime --help` for the authoritative target and option list.

Execution engines are selected with `--engine auto|ebpf|interpreter|wasm`.
`auto` is the native/Wasm cost-planned runtime; `ebpf` is the user-space eBPF
runtime described above. `--interpreter` remains a compatibility alias.

The default JIT host architectures are `x86_64`, `aarch64`, and `riscv64`. On a
different host, use `--interpreter`. `wasm-tools`, `llvm-readelf`,
`llvm-objdump`, `bpftool`, and `clang` are not generation-time dependencies, but the
complete repository validation requires them as independent validators. It
also requires Icarus Verilog so every board target is elaborated and simulated.

## Crates

| Crate | Responsibility |
| --- | --- |
| `polyasm` | Bytecode model, fixed encoding, checksum, verifier, disassembler, and proof types |
| `polyasm-cargo-example` | Dependency-free Cargo build, run, and harness-free target-test fixture |
| `polyasm-frontend` | Rust, C, and C++ subset parsers and bytecode lowering |
| `polyasm-compiler` | CFG lowering, capability proofs, Cost planning, telemetry/DRA, and target emitters |
| `polyasm-runtime` | Interpreter, Cranelift JIT/AOT regions, internal Wasm fallback, memory, and syscall ABI |
| `polyasm-cli` | The `polytime` compiler, inspector, planner, emitter, and runner |

Every crate has `default = []`. The library crates' optional `std` feature only
forwards the corresponding `wasm-direct-core` support; it is not a suite
feature required by the compiler or runtime design. The dependency-free Cargo
example exposes an empty `std` compatibility feature.

## Verify the implementation

From the repository root, run the repository-owned validation with either
equivalent entry point:

```bash
sudo apt-get install bpftool clang iverilog llvm ripgrep
cargo install wasm-tools
./hack/polyasm/validate.sh
just validate-polyasm
```

The script uses an isolated temporary directory, runs the Tier 1 E2E and full
crate test matrix, executes the pinned external eBPF corpus, loads and runs
generated socket-filter and XDP programs through the Linux verifier/JIT,
simulates FPGA atomics,
checks Rust recovery, runs the FERIVer performance gate, checks formatting and
strict Clippy, and checks every PolyASM crate without default features on
`wasm32-unknown-unknown`. It accepts no arguments or configuration environment
variables; Cargo receives only the caller-independent temporary directory and
the `HOME`/`PATH` needed to find the checked-in toolchain and commands.

The individual crate commands are:

```bash
cargo test -p polyasm --no-default-features
cargo test -p polyasm-frontend --no-default-features
cargo test -p polyasm-compiler --all-features
cargo test -p polyasm-runtime --all-features
cargo test -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory
```

Check the portable build and run the graph-verification benchmark:

```bash
cargo check -p polyasm-cli \
    --target wasm32-unknown-unknown \
    --no-default-features

cargo bench -p polyasm-compiler --bench feriver --no-default-features
```

[FERIVer](https://arxiv.org/pdf/2504.05284) reports a 5.31 MIPS peak for qsort
ISS/RTL processor cross-verification in section 4.2. PolyASM does not relabel
that experiment: its number is **compiler verification throughput**, measured
while validating typed canonical graph instructions and Wasm target
eligibility. It does not claim to be cycle-accurate processor RTL verification.
The benchmark nevertheless uses FERIVer's complete workload/error matrix and
conservatively requires every cell, independently, to exceed the paper's
overall 5.31 MIPS peak:

| typed workload shape | 0% error | 10% error | 20% error | 50% error |
| --- | ---: | ---: | ---: | ---: |
| ssort compare/select | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |
| qsort partition | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |
| md5 add/rotate/xor | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS | > 5.31 MIPS |

Each timed cell runs in complete mode. The numerator is only the typed
instructions actually visited; deterministic mismatches are injected every
10th, 5th, or 2nd instruction and are actually counted. Typed canonical state
covers the instruction position, operator, value type, destination and source
registers, operand form, and immediate bits. A separate correctness test
models FERIVer figure 5's conceptual five-instruction example and proves that
fail-fast mode reports one mismatch after visiting exactly instructions 1--4.
The paper explicitly says that figure is not an actual performance metric, so
PolyASM does not publish a speed comparison for it.

The reason for the throughput result is also checked as architecture, not
inferred from timing. PolyASM borrows the normalized graph and performs one
linear pass with a fixed-size stack state and zero heap allocations per
iteration. The allocation claim is checked with a counting global allocator.
It neither executes and synchronizes an ISS/RTL pair nor replays one, and it
requires no FPGA checkpoint, PCAP transfer, QEMU, or reconstruction stage.
`VerificationArchitecture::strictly_dominates` verifies the following known
overhead dimensions against the paper's FERIVer baseline:

| verification-path overhead | FERIVer paper | PolyASM compiler path |
| --- | ---: | ---: |
| extra FPGA instrumentation | 475 LUT / 9 BRAM36K / 124 FF | 0 / 0 / 0 |
| PCAP transport | required; about 140 MB/s channel ceiling | not required; 0 compiler-transport bytes |
| mismatch checkpoint/reconstruction | required | not required |
| execution models | QEMU ISS plus RTL DUT | neither |
| QEMU footprint | about 650 MB storage / 250 MB DDR | 0 / 0 |

The 140 MB/s value is represented only as the paper's channel-capacity ceiling;
it is not converted into an invented bytes-per-operation figure. The single
`feriver` bench invoked by `hack/polyasm/validate.sh` enumerates all 12 cells
and aborts on the first cell at or below 5.31 MIPS.

The language and implementation contract is defined in [`LANG.md`](../../LANG.md).
