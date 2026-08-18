# Connected Data Lake

![Logo](assets/logo.png)

## PolyASM

PolyASM is this repository's converged bytecode, compiler target, and
heterogeneous executor. One `.poly` module keeps every function together; at
run time `polytime` proves each function and normalized statement, compares
the eligible devices with the selected `Cost` equation and the supplied query
workload, prepares the chosen eBPF kernel/user,
Verilog, native, or internal Wasm regions, and executes the module once.
Pass the external path dimensions explicitly with
`--input-bytes-per-query <u64>` and `--output-bytes-per-query <u64>`; both
`polytime plan` and automatic `polytime run` bind them with
`--queries <positive-u64>` in plan evidence. Local user-eBPF and Verilog
emulator regions share fixed guest memory and therefore charge zero payload
transfer. A modeled remote guest-path activation charges that external payload
once per query regardless of region count; the current kernel runner instead
charges its fixed 64-byte packet ABI per reached invocation.

The default `paper-indis-2026` evidence implements the paper equation exactly:
the synchronized path is `S + N*L`, the offload path is `N*E_offload`, and the
crossover is `S/(E_offload-L)`. The paper's reported seconds are represented
without a unit error as `S=81,570,000,000 ns`, `L=6,148,000,000 ns`, and
`E_offload=18,935,000,000 ns`; the exact oracle changes at `N=6/7`.
`L` and `E_offload` are complete-path activation terms, so each is charged
once per query even when adjacent regions share the activation. Only actual
region-local compute and ABI work is multiplied by visits; zero-demand eager
readiness pays setup but no query-variable term. Paper evidence is emitted
only when every positive-demand region has synchronized and offload lane costs
explicitly declared as complete-path observations; a comparable fragment is
never relabeled as a whole path, and region-local costs are never relabeled as
paper inputs. A separately modeled
compile/load setup remains a one-time activation charge; because the paper's
offload reference has no such fixed term, that augmented comparison is not
reported as the paper equation.
Guest-wide placement separately exhausts the
bounded fixed-charge search space, sharing activation setup only for the same
target/lane/device/runtime-generation/transport identity and conservatively
charging both branch arms. Natural-loop ceilings apply per region, so
sequential loops do not multiply each other while nested members do. Loop
headers and members on a final non-latch exit also include that extra visit
beyond a distinct bounded latch. Kernel
and user eBPF are independent candidates. Opaque non-additive costs,
irreducible loop demand, unmodeled pairwise transfer
or capacity constraints, and searches above the explicit bound fail closed;
they never silently become greedy. `--show-placement` prints the equation and
resolved-candidate complete-path paper inputs/totals, every retained candidate's
additive cost and exact availability/exclusion reason, the
`ExhaustiveFixedCharge` proof,
both subset-state and candidate-evaluation counts, the selected
setup/activation-variable/region decomposition and objective/fingerprint, and exact
invocation/epoch/sequence identities for preparation, backend, and routing.
Those three records also carry the selected activation lane, device, runtime
generation, and transport; the plan fingerprint additionally commits the
selected additive decomposition, complete-path flag, and per-visit ABI byte
contract. Conservative fingerprints name the CFG derivation;
measured replans additionally commit the serialized-module digest, source plan
epoch, exact workload/opaque geometry digest, and complete reachable-region
counter-multiset digest. A portable bootstrap explicitly reports
`optimal=false`/`PortableBootstrap`; only a complete same-geometry multi-root
snapshot can publish the next exhaustive plan. Missing, stale,
duplicate, or extra counters fail closed, while an unreached region remains an
explicit zero counter. Measured root counts must also reconcile with every
function-entry counter and reached direct-call count; omitted lifecycle roots
cannot be hidden in an otherwise complete region vector. `polytime plan`
performs the same transactional Tier-1
preparation and availability reselection as `run`, so inventory-only DRA
claims are excluded with the same reason and executable fingerprint.
Retained but executor-unavailable candidates do not consume the 16-activation,
16-ready-candidates-per-region, or 4,194,304 state-evaluation domain. The
reported initial search is the first executor-probed ready set; the final
search includes any exact candidate rejected during selected-only transactional
preparation. A telemetry update may reuse conservative demand, but a measured
plan requires a newly completed snapshot from its current epoch and never
relabels older counters.
The zero-payload paper oracle separately proves the `N=6/7` crossover. Input
size alone is not used to invent a local target switch; a target changes only
when actual activation-scoped telemetry or eligibility changes its modeled
cost or availability.

The [complete guide](contrib/polyasm/README.md) covers the bytecode and runtime
in depth. The eBPF guide is split into an [eligible-function
tutorial](contrib/polyasm/docs/ebpf-eligible.md) and an [ineligible-function
tutorial](contrib/polyasm/docs/ebpf-ineligible.md), with a short [placement
index](contrib/polyasm/docs/ebpf-eligibility.md). Together they show strict
kernel evidence, user-space eBPF evidence, fixed-memory fallback, and the
dedicated `Always` diagnostic.

### Run eDMA/ePipe Hello

Build the binary-only CLI and generate one bytecode module:

```bash
cargo build --locked \
    -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --bin polytime

mkdir -p target
./target/debug/polytime hello -o target/hello.poly
```

Run those exact bytes through the internally implemented user-space eBPF
machine (no external eBPF execution runtime, process, or `libc`), the bytecode
interpreter, and PolyASM's own Wasm engine. Cranelift remains the mandated
compile-time code-generation backend:

```bash
./target/debug/polytime run target/hello.poly --engine ebpf
./target/debug/polytime run target/hello.poly --engine interpreter
./target/debug/polytime run target/hello.poly --engine wasm
```

Every command prints `Hello, PolyASM!`. The guest writes the message to a
fixed-memory eDMA endpoint, reads it back, and sends it to ePipe. The loopback
host copies into owned endpoint and pipe buffers, so this first example proves
the ABI and engine parity; it is not the zero-copy result described below.

### Use the actual Rust target

`polyasm-unknown-unknown` is built into the vendored rustc. It is not a target
JSON file and is not installed by `rustup target add`. Build its stage1 sysroot
and Cranelift backend from the repository:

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

The first invocation builds the compiler-owned Cargo tool before any later
stage1 reconstruction. All three invocations require the compiler-owned lock
and the checksum-verified local vendor, in addition to offline execution. The
second invocation prepares host `std` and
`proc_macro` for build scripts and procedural macros together with PolyASM
`core`, `alloc`, and Rust `compiler_builtins`. The unfiltered PolyASM UI suite
is deliberately the final `x` invocation: no later bootstrap call may replace
that verified host-and-target sysroot. Each call fixes the source directory,
disables submodule management, and omits repository hashes, so bootstrap never
needs repository metadata. The PolyASM target is `no_std` and its sysroot
deliberately contains no target `std` or `proc_macro`. Disabling optimized
compiler-builtins only for the custom target avoids asking clang to understand
a PolyASM target triple. Bootstrap installs its compiler-owned Cargo while it
assembles a stage1 sysroot with PolyASM among the configured targets, so
subsequent PolyASM reconstructions preserve one complete Cargo-and-rustc
toolchain without a wrapper, runner, or manual copy. Cargo build scripts receive
the real
`polyasm-unknown-unknown` target and its real cfg set; no Wasm identity or
native byte order is fabricated. A build script that attempts to link a native
C artifact therefore fails instead of silently producing an incompatible
binary. Compile supported C and C++ sources explicitly with `polytime
compile-c` or `polytime compile-cpp`, as shown below. The target itself reports
`getrandom_backend="custom"`, so unchanged Wasm-oriented Rust dependencies
compile without a `.cargo/config.toml` PolyASM entry. Link that compiler as a
standard Rust toolchain, then use ordinary Cargo:

```bash
rustup toolchain link polyasm-stage1 \
    "$PWD/3rd/contrib/rust/build/$POLYASM_HOST_TRIPLE/stage1"
rustup override set polyasm-stage1 --path "$PWD"

cd contrib/polyasm-cargo-example
cargo build --target polyasm-unknown-unknown
cd ../..
```

That exact Cargo command needs no package selector, wrapper, runner, target
JSON, or environment variable. From the repository root, the reproducible
locked equivalent is:

```bash
cargo build --locked \
    --package polyasm-cargo-example \
    --no-default-features \
    --target polyasm-unknown-unknown
```

Cargo publishes one canonical, unhashed bytecode path and an identical
unhashed copy under `deps/`. Use the canonical path for tools and scripts:

```bash
POLYASM_MODULE='target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly'

./target/debug/polytime validate "$POLYASM_MODULE"
./target/debug/polytime run "$POLYASM_MODULE" --show-placement
```

The one-run tagged oracle returns `205499588` (`0x0c3facc4`), while the stale
value `1163023682` is explicitly rejected. One cfg- and macro-free library
contains 14 workloads with full CFG provenance. Its regression compares the
canonical bytes with `debug/deps/polyasm_cargo_example.poly`, rejects a hashed
substitute, and verifies the exact preparation/route/backend identity multiset.
The identical runtime artifact also executes function, zero-capture closure,
and capturing-closure APIs with tick pairs `(2,5)` and `(5,2)`; each opposite
selection executes the selected counter once and the other counter zero times.

The integration test independently rebuilds debug and release modules with
the linked compiler, runs the debug bytes once, verifies every retained
function and placement, and checks exact debug-source recovery:

```bash
cargo test --locked \
    -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --test cargo_recovery \
    -- --nocapture --test-threads=1
```

After linking `polyasm-stage1`, the equivalent convenience entry points are
`just polyasm-target-build`, `just polyasm-target-run`, and
`just polyasm-target-test`. They invoke the Cargo commands above; they are not
a Cargo runner or compiler wrapper.

The same actual-target suite compiles an ordinary local raw-pointer round trip:

```rust
let a = 42;
let b = &a as *const i32;
let c = unsafe { *b };
```

The same unfiltered suite also accepts explicit little/big byte conversion and rejects native or unspecified conversion during compilation with the dedicated endian error. It compiles a temporary host procedural-macro crate, loads it
through host `proc_macro`, and proves that its expansion is consumed by a
PolyASM `#![no_std]` target crate without installing target `proc_macro`.

### Require `Always` at compilation time

`Always<Property, Architecture>` is a method-free marker like `Send` and
`Sync`. The rustc backend derives it for every function, closure, and
normalized statement. A concrete function item can make the proof mandatory:

```rust
use polyasm::property::{EBPF, arch, require_always};

fn foo() -> u32 {
    42
}

fn check_foo() {
    require_always::<EBPF, arch::Ebpf, _>(foo);
}
```

Failure is a dedicated `error[E0277]` at the marker call. For an eBPF-rejected
float body, rustc says that it cannot prove `Always<EBPF, Ebpf>` for the exact
function item, labels the rejected source span with the floating-point subset
reason, and reminds the user that functions, closures, and statements are
derived automatically. `polytime plan` reports the same scopes at bytecode
region granularity. There is no manual architecture assertion to bypass the
analysis.
The actual Cargo example contains both positive and negative architecture
requirements, plus current-architecture and specific-architecture
`StaticClock` bindings, in
[`contrib/polyasm-cargo-example/src/lib.rs`](contrib/polyasm-cargo-example/src/lib.rs).
The file contains no `cfg` selection or macro dispatch.

Users can compare exact const schedules or runtime observations through normal
functions:

```rust
use polyasm::property::{
    TickSample, invoke_runtime_faster, runtime_tick_cmp, static_tick_cmp,
};

let static_order = static_tick_cmp::<3, 300_000_000, 3, 200_000_000>();
let runtime_order = runtime_tick_cmp(
    TickSample::new(3, 300_000_000).unwrap(),
    TickSample::new(3, 200_000_000).unwrap(),
);
let answer = invoke_runtime_faster(
    polyasm::property::RuntimeCallable::new(
        || 42,
        TickSample::new(3, 300_000_000).unwrap(),
    ),
    polyasm::property::RuntimeCallable::new(
        || 7,
        TickSample::new(3, 200_000_000).unwrap(),
    ),
);
```

`invoke_static_faster` preserves an `Option` result for unchecked host-side
evidence. `invoke_static_faster_proven` accepts compiler-bound
`Always<StaticClock>` callables whose clocks are already valid. On the PolyASM
target, rustc emits one direct call to the faster function or zero-capture
closure and no call edge to the slower body. The actual debug and release
Cargo artifacts are decoded to enforce this property. Runtime selection
invokes only the callable with the lower observed `ticks / clock_hz` value.

`invoke_static_faster_on::<_, _, Arch, _>(lhs, rhs)` performs the same
compile-time selection directly on function items or unit-environment
closures. A registered FPGA architecture uses its timing table. For
`arch::Current`, PolyASM does not invent a clock: selection succeeds only when
one normalized eight-component timing profile dominates the other on every
component. Crossed profiles are rejected at compilation with guidance to name
a concrete architecture or use `invoke_runtime_faster`.

### Put every device class in one module

The same Cargo source deliberately contains kernel-eBPF-compatible,
user-eBPF-only, Verilog-only, universal, Wasm-only, Connected Data Lake, and
ePipe functions. No package-wide target switch splits them. With the default
one-query workload, the positive-demand Wasm-only region makes the shared Wasm
activation mandatory. The exact fixed-charge optimum is therefore all-Wasm at
`87,718,000,000 ns`; adding kernel eBPF, user eBPF, or Verilog would pay another
positive complete-path activation without removing the Wasm activation.
`polytime run --show-placement` reports those three lanes as retained
candidates, reports the specialized-away source functions as deferred with
`visits=0`, `ready=false`, and `scope=None`, and joins every reached entry
region's selected Wasm preparation to its completed backend and route event.

Actual execution of each retained lane is a separate claim. The qualification
gate runs four isolated optimal plans for kernel eBPF, user eBPF, the internally
implemented Verilog emulator, and Wasm. Production uses no external Verilog
simulator, process, or `libc`; Icarus is only an independent test oracle.

The smaller runtime regression separately asserts the exact capability matrix,
retained eBPF and Verilog availability, the all-Wasm objective, and completed
Wasm execution from one guest:

```bash
cargo test --locked \
    -p polyasm-runtime \
    --no-default-features \
    --features compiler \
    --test mixed_function_offload \
    -- --nocapture
```

### Reproduce every Tier 1 route

Save this as `target/polyasm-tier1/tier1.c`:

```c
#include <stdint.h>

uint32_t polyasm_entry(void) {
    return 1U + 1U;
}
```

Compile it once and run the same bytecode on all portable engines:

```bash
mkdir -p target/polyasm-tier1
./target/debug/polytime compile-c \
    target/polyasm-tier1/tier1.c \
    -o target/polyasm-tier1/tier1.poly

./target/debug/polytime run target/polyasm-tier1/tier1.poly --engine ebpf
./target/debug/polytime run target/polyasm-tier1/tier1.poly --engine interpreter
./target/debug/polytime run target/polyasm-tier1/tier1.poly --engine wasm
```

All three print `2`. Emit strict eBPF and XDP objects, validate the emitted
Wasm, compile recovered structural Rust, and elaborate all board-specific
Verilog:

```bash
./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target ebpf -o target/polyasm-tier1/tier1.ebpf.o
./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target xdp -o target/polyasm-tier1/tier1.xdp.o
llvm-readelf --all target/polyasm-tier1/tier1.ebpf.o
llvm-objdump --disassemble target/polyasm-tier1/tier1.xdp.o

./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target wasm -o target/polyasm-tier1/tier1.wasm
wasm-tools validate target/polyasm-tier1/tier1.wasm

./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
    --target rust -o target/polyasm-tier1/tier1.generated.rs
rustc --crate-name polyasm_tier1 --crate-type rlib \
    target/polyasm-tier1/tier1.generated.rs \
    -o target/polyasm-tier1/libpolyasm_tier1.rlib

for POLYASM_BOARD in \
    xilinx-zynq-7000-100mhz \
    xilinx-alveo-u250-250mhz \
    intel-agilex-300mhz
do
    ./target/debug/polytime emit target/polyasm-tier1/tier1.poly \
        --target "verilog:$POLYASM_BOARD" \
        -o "target/polyasm-tier1/$POLYASM_BOARD.v"
    iverilog -g2012 -tnull "target/polyasm-tier1/$POLYASM_BOARD.v"
done
```

The independent Tier 1 test executes the Rust harness and Icarus simulation,
validates ELF/BTF/Wasm structure, and checks that strict kernel eBPF and
user-space eBPF remain disjoint. The complete gate additionally loads both
kernel objects through the real Linux verifier/JIT.

```bash
cargo test --locked \
    -p polyasm-cli \
    --no-default-features \
    --features hosted,jit,pinned-memory \
    --test tier1 \
    -- --nocapture
```

### Run the slab-backed ePipe data path

The host reference streams this README through one locked, prefaulted slab
pool. Linux must have enough huge pages and memlock allowance:

```bash
mkdir -p target
cargo run --quiet -p wasm-direct --profile production -- \
    --edma-kind io-uring \
    --io-uring-capacity 1024 \
    pipe "filesrc path=README.md chunk-size=256KiB ! fdsink" \
    > target/README.zero-copy.md
cmp README.md target/README.zero-copy.md
```

Here zero-copy means ePipe passes slab descriptors, indices, lengths, and
ownership while the payload remains in that slab. The device and kernel still
transfer bytes into and out of the userspace buffer; this is not a claim about
`splice` or registered io_uring fixed buffers. The [full ownership and lifetime
conditions](contrib/polyasm/README.md#run-the-slab-backed-zero-copy-data-path)
separate setup, steady state, and teardown.

### Run the complete gate

On Linux, install `bpftool`, LLVM tools, Icarus Verilog, `wasm-tools`, Podman,
and the Rust components selected by the repository. Keep at least 26 GB free
in `/dev/shm` or `/tmp`: the gate uses the scenario's registered generator to
materialize the real SF100, 50-file Q6 input rather than its small fixture.
Install the Loghub Sandia Thunderbird dataset as the regular file
`/opt/datasets/Thunderbird.log`; the gate reads exactly its first 1 GiB and
does not accept a substitute input path.
The real kernel test requires `sudo -n true`, BPF privileges, and an enabled
kernel JIT. Then run the only entry point; it accepts no arguments or
configuration environment variables:

```bash
./hack/polyasm/validate.sh
```

`just validate-polyasm` calls the same script. The gate rebuilds the vendored
target, runs the actual Cargo module and source recovery, all crate suites,
`Always` and clock code generation, raw pointers, explicit endian cases,
Tier 1 artifacts, all 313 executable and all 60 upstream negative eBPF cases
at their respective bytecode, assembler, data, or result boundary, the real
Linux verifier/JIT over all 48 kernel-representable rejection cases,
the internal Verilog emulator against Icarus, FPGA atomics, Wasm guard-removal
performance, and the protected ePipe functional replay. It also
uses the installed nightly plus `rust-src` to check the no-std Cranelift
compiler and JIT crates for `aarch64-unknown-linux-gnu` and
`riscv64gc-unknown-linux-gnu` with an offline, locked `core`/`alloc` sysroot
build.
These are compile checks only; they do not link, execute, or emulate AArch64 or RISC-V binaries.
The ePipe proof deliberately separates immutable functional replay from
fresh-current performance. It byte-binds the protected guest, runner,
primary/capability/auxiliary drivers and configurations, `dynstat`, and their
resolved local source closure. The original campaign binaries are built but
are not executed, because those protected drivers record provenance by
invoking `git`, which `LANG.md` forbids. They are never presented as executed
campaigns, and no historical timing or historical host-environment identity is
claimed.

A no-Git orchestrator then replays the protected source/config semantics through
the real `cxlfilesrc` producer, the unchanged runner-owned provider, the exact
eight-scalar `epipe/consume` guest, and the guest/host/window/pipe/TCP controls.
It executes all 2,880 primary rows (four placement/seed cells, two folds, 12
blocks, one warmup plus five repetitions, and five arms), one capability
positive plus all 13 typed negative cases, 12 auxiliary profile rows, the
actual producer-and-guest futex pair plus its contended control, all 3,600 size
rows, and all 1,080 geometry rows. Independent replay checks payload generation,
region headers and nonces, terminal/fold binding, row identities and
cardinality, resource scaling, cgroup membership, Landlock controls, futex
trace pairing, cleanup, and the declared statistical envelopes. Each of the
14 nested size/geometry primary cells receives its own protected 1,740-second
deadline; no single deadline is incorrectly shared by the complete replay.
The orchestrator is a child subreaper, gives every direct child a parent-death
signal, and rejects PID/start-time-identified adopted descendants, including
children that escape their original process group with `setsid`. The PolyASM
guest is also decoded by its canonical numeric work identity; its reached
lifecycle must join every selected execution to one ready preparation and keep
retained eBPF-kernel, eBPF-user, Verilog-emulator, and internal-Wasm candidates
separate from completed lanes. Four isolated optimal plans supply the
lane-specific actual qualifications; an unused candidate never counts as an
execution. Its normal dependency and process-execution closures must contain
no external WebAssembly runtime.

Performance is a separate fresh-current result. One validation-only source is
compiled twice with exactly one engine feature and separate dependency
closures, giving Wasmtime and PolyASM the same CLI, producer, payload, terminal,
and linked-`dynstat` consumer boundary. Two payload patterns run in both engine
orders with two warmups and nine measured samples, producing 88 independently
replayed raw rows. PolyASM must have the strictly lower median in every
pattern/order cell. Both timers stop immediately after the same terminal
identity check; PolyASM backend-evidence validation runs after that boundary.
The report explicitly marks historical performance as
blocked instead of comparing fresh measurements with an unreproducible
historical manager, kernel, toolchain, or hardware environment. The gate then
runs both `log-filter`
and `log-filter-sha256` exports from the
unchanged ePipe guest over exactly the first 1 GiB of the registered
`/opt/datasets/Thunderbird.log`. The paper's complete 512 B through 1 MiB
12-size chunk sweep runs on one fixed CPU with io_uring depth 1024. Each engine
gets five warmups and 300 measured samples per cell in both a
Wasmtime-then-PolyASM campaign and its PolyASM-then-Wasmtime reverse. Every
timed output must match the native byte oracle, the registered Thunderbird
digest is checked, and PolyASM must be strictly faster in both orderings.
The generic S3 PolyASM gateway uses an operator-configured, runtime-enforced
conservative service envelope, not measured per-request geometry. Each request
has `Q=1`; its Poll and heap allocation/deallocation call ceilings and its
request-local input/output byte ceilings are bound into the demand and
`Workload`. Runtime charges actual calls and conservatively precharges complete
buffered/requested byte lengths, without refunding short or failed transfers,
then fails closed if a ceiling is exceeded. One registered handler reuses the
same selected plan and fixed-memory identity. After each successful typed call,
`complete_execution` reaches real `Dealloc`, verifies integrity, resets the
conservative demand, and reinitializes the handler before reuse. Every
successful request is checked; in a fresh gateway run, each artifact emits its
representative execution-evidence line only for its first successful request.
Only local lanes are admitted; a remote guest-path DRA candidate is rejected
because this envelope cannot authorize its transfer payload.

The S3 evidence reports selected completed lanes separately from retained
eBPF-kernel, eBPF-user, Verilog-emulator, and Wasm candidates. The selected
actual plan may be all-Wasm; retained candidates are not executions. The
separate ePipe validation-only qualification establishes actual completion of
the four lanes with four isolated optimal plans; it is not inferred from an S3
retained candidate. The gate builds and stages all 11 unchanged S3 guests. Its
protected non-multipart campaign runs GET, PUT, and HEAD/STAT at 4 KiB, 16 KiB, 64 KiB, 256 KiB, 1 MiB, 4 MiB, and 16 MiB;
the reachable 10-artifact union supplies actual evidence across this 21-cell
matrix. The otherwise unreachable
`object-post` artifact is separately executed and actually validated by the
direct lifecycle's `POST ?uploads` request. Every matrix cell requires response
parity and a no-slower PolyASM median in forward and reverse engine-order
campaigns on the same CPU. The gate also builds the unchanged Q6 guest for
Wasmtime and PolyASM, runs both over the same 50 Parquet paths with oracle
`123304268884637`, first checks a distinct one-file oracle against
constant-result substitution, then applies the same forward/reverse order, CPU
affinity, output parity, and median gate.
FERIVer throughput, `no_std`, formatting, and strict Clippy are part of the
same gate. Its last line is exactly:

```text
PolyASM validation passed.
```

## Installation

To build the GStreamer bindings or anything depending on them, you need to have `just` installed.
In addition, some of the examples/tutorials require various `GStreamer` or `Python` packages to be available.

### Linux

You need to install `just` with your distributions package manager, or build them from source.

On Debian/Ubuntu they can be installed with

```bash
apt-get install just
```

The other suggested packages can be installed with

```bash
just install-dev
```

### Container images

You can download the latest prebuilt container image with

```bash
docker pull harbor.mobilex.kr/ulagbulag/wasm-direct:latest
```

## Getting Started

### AWS S3-Compatible Object Store

```bash
# Build wasm services
cargo build --release --target wasm32-wasip2 --package 'wasm-direct-service-s3-*'

# Open an gateway
just dev-opt gateway --fs-local-root ./data
```

The PolyASM-only gateway requires all five nonzero service boundaries. This
example admits at most 1,000,000 Poll/heap calls and 64 MiB in each I/O
direction per request; choose values from the API and storage policy rather
than treating these examples as defaults:

```bash
cargo +polyasm-stage1 build --locked --profile production \
    --target polyasm-unknown-unknown \
    --package 'wasm-direct-service-s3-*'

cargo run --locked --profile production \
    -p wasm-direct \
    --no-default-features \
    --features polyasm-engine \
    --bin wasm-direct -- \
    gateway \
    --fs-local-root ./data \
    --watcher-dir ./target/polyasm-unknown-unknown/production \
    --edma-kind blocking \
    --polyasm-max-poll-calls-per-request 1000000 \
    --polyasm-max-heap-alloc-calls-per-request 1000000 \
    --polyasm-max-heap-dealloc-calls-per-request 1000000 \
    --polyasm-max-input-bytes-per-request 67108864 \
    --polyasm-max-output-bytes-per-request 67108864
```

The five values are required operator limits, not inferred measurements or
optional tuning hints. The gateway combines them with `Q=1`, enforces actual
per-request call counts and conservatively precharged buffered/requested I/O
byte lengths, and rejects a request that exceeds its envelope. Its placement is
closed over local fixed-memory lanes;
it rejects a remote guest-path DRA candidate instead of inventing an unbounded
transfer claim.

If you want to run it with containers

```bash
docker run \
        --rm \
        --net host \
        --volume $(pwd)/data:/data:rw \
    "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" wasm-direct gateway \
    --fs-local-root ./data \
    --watcher-dir /var/lib/wasm-direct/services/s3
```

### Real-time Media Streaming with GStreamer

#### Automatic Speech Recognition (ASR)

You can convert voice from audio input with

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

just gst-launch --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="${MODEL_HOME}/ggml-large-v3.bin" \
    ! fdsink
```

If you want to run it with containers

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

docker run \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}$:/data:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink
```

##### Automatic Speech Recognition (ASR) + Apache Kafka Sink

Please modify the Apache Kafka's bootstrap server and topic to your own.

```bash
# TODO(user): To be modified
export KAFKA_BOOTSTRAP_SERVER="127.0.0.1:32100"
export KAFKA_TOPIC="user.localhost.asr-demo.plain"

# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

just gst-launch --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="${MODEL_HOME}/ggml-large-v3.bin" \
    ! fdsink fd=1 \
    | just kafka-sink --bootstrap-server "${KAFKA_BOOTSTRAP_SERVER}" --topic "${KAFKA_TOPIC}"
```

If you want to run it with containers

```bash
# TODO(user): To be modified
export KAFKA_BOOTSTRAP_SERVER="127.0.0.1:32100"
export KAFKA_TOPIC="user.localhost.asr-demo.plain"

# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

docker run \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet autoaudiosrc \
    ! audioconvert \
    ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink fd=1 \
    | docker run -i --rm "docker.io/apache/kafka:latest" /opt/kafka/bin/kafka-console-producer.sh \
        --bootstrap-server "${KAFKA_BOOTSTRAP_SERVER}" \
        --topic "${KAFKA_TOPIC}"
```

##### Automatic Speech Recognition (ASR) + Denoise

Please install `gst-plugin-rsaudiofx` before running the command below.

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

pw-record --format f32 --channels 1 --rate 48000 - \
    | docker run -i \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        --volume "/run/user:/run/user:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet fdsrc \
    ! audio/x-raw,format=F32LE,channels=1,rate=48000 \
    ! queue ! audiornnoise voice-activity-threshold=0.98 ! audioresample \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" language=ko \
    ! fdsink
```

##### Automatic Speech Recognition (ASR) + Record Desktop Audio Source

```bash
# TODO(user): Please download the proper whisper model into the directory.
MODEL_HOME=~/Models

pw-record --format f32 --channels 1 --rate 16000 - \
    | docker run -i \
        --gpus all \
        --rm \
        --privileged \
        --volume "${MODEL_HOME}:/data:ro" \
        --volume "/run/user:/run/user:ro" \
        "harbor.mobilex.kr/ulagbulag/wasm-direct:latest" \
    gst-launch-1.0 --quiet fdsrc \
    ! audio/x-raw,format=F32LE,channels=1,rate=16000 \
    ! queue \
    ! asrfilter device=gpu:0 whisper-model-path="/data/ggml-large-v3.bin" \
    ! fdsink
```

pw-record --channels 1 --format f32 --rate 16000 - | gst-launch-1.0 audiotestsrc ! 'audio/x-raw,format=F32LE,rate=16000,channels=1' ! queue ! asrfilter device=gpu:0 whisper-model-path=/data/ggml-large-v3.bin ! fdsink

## License

Please check the [LICENSE](/LICENSE) file.

## Contribution

Any kinds of contributions are welcome as a pull request.

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion by you, as defined in the GPL-3.0 license, without any additional terms or conditions.
