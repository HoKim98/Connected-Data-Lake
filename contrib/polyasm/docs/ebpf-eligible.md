# Tutorial: an eBPF-eligible function

This tutorial makes the compiler prove eBPF eligibility for one concrete Rust
function. Complete the toolchain setup in the repository [README](../../../README.md)
once, then select that linked toolchain explicitly through ordinary Cargo:

```bash
cargo build --target polyasm-unknown-unknown --color always
```

The target is built into rustc. `rustup target add`, a target JSON file, a
runner script, and a compiler wrapper are neither required nor accepted.

## 1. Require the property on a function item

Add `polyasm` as a dependency and keep the function item concrete:

```rust
use polyasm::property::{EBPF, LinuxSafe, arch, require_always};

fn answer() -> u32 {
    let lhs = 19_u32;
    let rhs = 57_u32;
    lhs ^ rhs
}

pub fn prove_answer() {
    require_always::<EBPF, arch::Ebpf, _>(answer);
    require_always::<LinuxSafe, arch::Ebpf, _>(answer);
}
```

`require_always` has a real `F: Always<Property, Architecture>` bound. rustc
retains the identity of `answer`, analyzes its normalized body, and satisfies
that bound only when every reachable statement is admitted. The call itself
has no run-time effect.

The example deliberately uses a panic-free integer operation and still returns
`42`. In a default debug profile, ordinary `+`, `-`, `*`, and shifts can retain
an overflow or shift assertion in MIR. Such an assertion must itself be proved
unreachable; the compiler does not silently erase it merely because the same
source happens to compile without checks in a release profile. This makes the
tutorial a genuine debug-and-release compile-pass example.

Do not coerce the item to a function pointer before asking for evidence:

```rust
let erased: fn() -> u32 = answer;
require_always::<EBPF, arch::Ebpf, _>(erased);
```

The erased pointer no longer names a unique body and therefore fails closed.

## 2. Function, closure, and statement scopes

Functions and closures use the same method-free `Always` bound. Every
normalized statement also receives an automatic statement scope in the
artifact. `require_statement` does not manufacture that evidence; it asks the
compiler to reject this build unless the exact marked expression range has the
requested property:

```rust
use polyasm::property::{EBPF, arch, require_always, require_statement};

pub fn prove_scopes(input: u32) {
    let closure = || 42_u32;
    require_always::<EBPF, arch::Ebpf, _>(closure);

    let _mixed = require_statement::<EBPF, arch::Ebpf, _>({
        let masked = input & 0xff_u32;
        masked ^ 0x2a_u32
    });
}
```

The block uses only panic-free integer operations, so the same source proves in
default debug and release profiles. A statement is a source/MIR scope rather
than a Rust type; consequently the explicit assertion names its expression
range instead of pretending that all expressions returning the same `u32` have
the same property.

## 3. The required local raw-pointer boundary

The intended local pointer round trip is valid when rustc retains the object's
provenance, size, alignment, lifetime, and non-null allocation identity:

```rust
fn local_pointer() -> i32 {
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c
}

pub fn prove_local_pointer() {
    require_always::<EBPF, arch::Ebpf, _>(local_pointer);
    require_always::<LinuxSafe, arch::Ebpf, _>(local_pointer);
}
```

This is not permission to dereference an arbitrary integer address. Pointer
escape, an unknown base, invalid alignment, or an unproved range is rejected as
shown in the [ineligible tutorial](ebpf-ineligible.md).

The current-source compiler accepts this unchanged proof in an ordinary debug
build with rustc's alignment and null-pointer UB checks enabled. The normalized
proof discharges both compiler assertions from the local allocation's retained
provenance; no disabled pass, wrapper, or target-specific source branch is
needed.

Release preserves the exact signed `I32` result across the semantic graph and
linked Pulley call boundary. Both this function and its `u32` checking caller
contain no `PortableFallback`. The focused release gate executes the signed
body with PolyASM's internal user-space eBPF machine and obtains `42`; the
privileged mixed-artifact gate executes its source-anchored block through the
kernel eBPF lane and joins the unique preparation, route, Linux scope, and
completed backend receipt. These results establish the local round trip above,
not arbitrary-pointer eligibility.

## 4. Kernel eBPF versus user-space eBPF

`Always<EBPF, arch::Ebpf>` proves the instruction and fixed-memory contract
implemented by PolyASM's own eBPF machine. `Always<LinuxSafe, arch::Ebpf>` is
stricter: all calls, pointer classes, stack accesses, loop bounds, and helpers
must also be accepted by the Linux ABI and verifier.

An eDMA/ePipe function can therefore be eBPF-eligible without being
Linux-kernel eligible. Automatic placement retains it as a user-space candidate
while retaining a separate Linux-safe function as a kernel candidate. A region
is prepared only after the complete exact activation-setup, region-preparation,
and per-visit timing tuple, runtime availability, and—on the kernel path—loader
permission and verifier acceptance all pass. The two
functions can remain in the same Cargo library and the same `.poly` module.

Closed graph regions may carry as many as eight proved integer scalar inputs.
The compiler keeps those inputs as the leading region registers; the user-space
ABI places them in eBPF `r1` through `r8`, reserves `r9` for lowering, and reads
the optional integer result from `r0`. Rust `bool` and narrower integer ABI
values are extended to the bytecode's `U32` or `I32` representation before this
boundary. The runtime transfers the low 32 bits for `I32`/`U32`, preserves all
64 bits for `I64`/`U64`, and reconstructs the declared signed or unsigned result
type from `r0`; no host-native integer cast is part of the ABI. Input type,
arity, and region-closure mismatches fail closed before the machine runs. This
scalar ABI is user-space-only: Linux eBPF and XDP retain their strict
parameter-free kernel program contract.

The mixed repository source makes the compile-time distinction explicit:
`ebpf_user_only` performs a fixed static volatile load, proves `EBPF`, and
proves `NotAlways<LinuxSafe, arch::Ebpf>`. It shares one Cargo library and one
`.poly` artifact with kernel-safe, Verilog-capable, universal, and Wasm-only
functions. Those proofs retain separate `Ebpf/UserSpace` and
`Ebpf/LinuxKernel` candidates; they do not prove that either candidate ran.
Execution evidence additionally requires a completed backend receipt joined to
the exact reached preparation.

## 5. Inspect the whole module

After building the package, run the emitted `.poly` once:

```bash
POLYASM_MODULE='target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly'
./target/debug/polytime plan "$POLYASM_MODULE"
./target/debug/polytime run "$POLYASM_MODULE" --show-placement
```

`plan` lists every function's derived scopes, rejected candidates, cost, and
selected regions. These commands intentionally provide no regional telemetry,
so `run --show-placement` reports an internal-Wasm `PortableBootstrap` with
`optimal=false`; the paper's reference-Wasm number is not a current optimum.
The report prints one selected plan identity for each region, including its
function, visits, readiness, scope, target, and device. Source functions
specialized into the entry remain visible as deferred `visits=0`,
`ready=false`, `scope=None` identities.

To obtain a non-bootstrap algorithmic optimum, supply a Prometheus snapshot
containing one unique-latest, positive `polyasm_execution_setup_ns` series for
each activation and matching `polyasm_region_preparation_ns` and
`polyasm_region_execution_ns_per_visit` series for every admitted reached
region. Every series must use runtime generation 2 or newer and match the exact
target, lane, optional device, any required runtime fingerprint, transport, and
nonzero CLI-reported host digest; the region series also match artifact,
function/block, and the complete positive-query workload. The result is
`optimal=true` only within that supplied metric snapshot, not a current or
future wall-clock claim. Zero-demand regions remain `ready=false`, `scope=None`,
and cost zero. See [Cloud-native
placement](../README.md#cloud-native-placement).
The repository's mixed Cargo example demonstrates positive and negative
properties without `cfg` or macro-based device selection:

[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs)

Cargo also writes identical bytes to
`debug/deps/polyasm_cargo_example.poly`; both names are deliberately unhashed.
Use the canonical path above in commands and automation.
