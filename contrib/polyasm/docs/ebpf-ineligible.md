# Tutorial: an eBPF-ineligible function

An eBPF rejection is a compile-time property result, not a failed attempt to
execute unsafe bytecode. This tutorial deliberately requests an impossible
proof, reads the dedicated Rust diagnostic, and then records the same result as
negative evidence.

## 1. Deliberately fail a positive proof

eBPF has no admitted floating-point instruction contract:

```rust
use polyasm::property::{EBPF, arch, require_always};

fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

pub fn require_ebpf() {
    require_always::<EBPF, arch::Ebpf, _>(scale);
}
```

With the linked PolyASM toolchain selected, compile using ordinary Cargo:

```bash
cargo build --target polyasm-unknown-unknown --color always
```

rustc returns a dedicated `E0277` diagnostic at the `require_always` marker.
The built-in target retains the concrete function item and labels the
operation that disproved the property. Its relevant text is:

```text
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` for
`fn(f32) -> f32 {scale}`
note: PolyASM compiler proof rejected this callable: floating-point values are
not admitted by the eBPF/XDP/P4 integer subset
```

`--color always` uses rustc's VT/ANSI diagnostic path; `--color never` emits
the same diagnostic without escape sequences. The
[`cargo_recovery` test](../../polyasm-cli/tests/cargo_recovery.rs) compiles this
failure with the linked stage1 compiler and checks the headline, marker label,
source-located rejection reason, and automatic-derivation help.

## 2. Require negative evidence

When ineligibility is intentional, state it in the same source file:

```rust
use polyasm::property::{EBPF, arch, require_not_always};

fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

pub fn prove_portable_fallback() {
    require_not_always::<EBPF, arch::Ebpf, _>(scale);
}
```

`require_not_always` has the real bound
`F: NotAlways<EBPF, arch::Ebpf>`. The compiler satisfies it only after finding
a concrete rejection in that exact body. A missing positive proof is not by
itself negative evidence, and one body cannot prove both properties.

The proof result is deliberately three-state. A body is proven, concretely
disproven, or inconclusive. A concrete inconclusive callable satisfies neither
`Always` nor `NotAlways`; requesting either bound produces its dedicated
`E0277` headline and the source-located reason that prevented a proof. Generic
callables with unresolved type arguments remain ordinary deferred trait
obligations until they are instantiated.

After that negative assertion lets the package build, inspect why the body was
rejected at bytecode-region granularity:

```bash
./target/debug/polytime plan path/to/module.poly
./target/debug/polytime emit path/to/module.poly \
    --target ebpf -o target/rejected.ebpf.o
```

`plan` reports the derived function/closure/statement scopes and each rejected
region. Strict `emit --target ebpf` fails closed and reports the rejected
function, block/instruction, reason, and debug source location when the module
contains it. These are bytecode-region diagnostics complementary to rustc's
source-level marker diagnostic above.

## 3. Reject one exact statement range

Every normalized statement receives automatic scope evidence. When one
particular expression must be eBPF-compatible, mark that range with
`require_statement`:

```rust
use polyasm::property::{EBPF, arch, require_statement};

pub fn reject_float_statement() {
    let _ = require_statement::<EBPF, arch::Ebpf, _>(
        1.0_f32 + 2.0_f32,
    );
}
```

The default debug build rejects the marker with a dedicated headline:

```text
error: PolyASM cannot prove `Always<EBPF, Ebpf>` for this statement expression
```

The label covers only the marked expression and the following note identifies
its floating-point operation. This is not a trait implementation on `f32`:
another expression with the same result type can have a different statement
scope and rejection reason.

## 4. Common rejection causes

- Floating-point values or arithmetic have no eBPF lowering.
- A loop has no statically verified finite upper bound.
- A call target or function pointer no longer identifies a proved body.
- Allocation, memory growth, or an escaping pointer breaks fixed-memory
  evidence.
- A raw pointer has unknown provenance, alignment, lifetime, or range.
- A byte reinterpretation does not explicitly choose little or big endian.
- An eDMA/ePipe user hostcall prevents `LinuxSafe`, although the function can
  still retain the broader `EBPF` property for user-space execution.

For example, this function cannot prove safe eBPF memory access:

```rust
unsafe fn unknown_pointer(base: *const u32, index: usize) -> u32 {
    unsafe { *base.add(index) }
}
```

Move allocation and range selection outside the offloaded function and expose
the selected bytes through a fixed guest-memory address owned by a closed,
scalar-input eBPF region, or keep this function on the portable lane. The
internally implemented user-space executor accepts proved integer and canonical
Boolean inputs, but neither it nor the kernel/XDP path treats a pointer-shaped
integer parameter as proof of provenance or range.

## 5. Safe fallback and memory guards

An eBPF rejection never weakens the emitted program. `polytime` keeps the
function on a fixed-memory portable lane and retains eligible siblings as
candidates for other devices. A sibling is prepared only when its runtime is
available and all three positive, unique-latest observations are valid:
host-bound `polyasm_execution_setup_ns`, reached-region
`polyasm_region_preparation_ns`, and exact per-visit
`polyasm_region_execution_ns_per_visit`. The generation-2-or-newer activation
identity includes target, lane, optional device, any required runtime
fingerprint, transport, and nonzero host digest; region identity adds nonzero
artifact, function/block, and the complete positive-query workload. A missing,
duplicate, invalid-newest, partial, or mismatched tuple fails closed. Without a
complete exact set, the guest runs
the reference internal-Wasm `PortableBootstrap` with `optimal=false` and
`paper=None`; generation-1 paper values remain reference-only. Graph regions
that admit Wasm use the internal Wasm engine; linked Rust bodies that require the
retained portable image use that
image instead. In internal Wasm, bounds guards are elided only on accesses
carrying a separate `Always<StaticMemory, arch::Wasm32>` proof; every other
access remains checked.

Return to the [eligible tutorial](ebpf-eligible.md) for local pointer and
kernel/user examples, or the [eligibility index](ebpf-eligibility.md) for the
three placement outcomes.
