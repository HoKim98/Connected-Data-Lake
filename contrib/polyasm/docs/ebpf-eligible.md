# Tutorial: prove a function eBPF-eligible

Nothing here asks a kernel at build time whether your Rust function could run
as eBPF. rustc answers that itself while it compiles, and it answers separately
for every function, every closure, and every normalized statement. The answer
is the auto trait `Always<EBPF, arch::Ebpf>`: derived by the compiler like
`Send` and `Sync`, carrying no methods, and impossible to write by hand.

This tutorial builds a package from nothing, proves its one function eligible,
shows how to make the compiler check a function you name, states the rules it
actually applies, and ends with the stricter Linux-kernel proof. Every example
here was compiled; the ones lifted from this repository name their file, and
the starter package in section 1 is reproduced whole.

## Before you start

Complete the toolchain setup in the repository [README](../../../README.md)
once — it builds the compiler and links it as `polyasm-stage1` — then build
with ordinary Cargo:

```bash
cd contrib/polyasm-cargo-example
cargo build --target polyasm-unknown-unknown
```

That command relies on the directory override the README sets. Outside the
repository, or after releasing the override, name the toolchain on the command
line instead — `cargo +polyasm-stage1 build --target polyasm-unknown-unknown`.
The two forms select the same compiler and this tutorial uses the explicit one.

`polyasm-unknown-unknown` is built into rustc. There is no `rustup target add`
step, no target JSON, no runner script, and no compiler wrapper. A hand-written
target JSON cannot borrow the ABI either: claiming `"abi": "polyasm"` is
rejected as *reserved for rustc's built-in PolyASM target*.

## 1. Your first proof

Start with a package of your own. The smallest one that produces a `.poly`
module is a manifest:

```toml
[package]
name = "polyasm-first-proof"
version = "0.0.0"
edition = "2024"

[lib]
crate-type = ["cdylib", "rlib"]

[dependencies]
polyasm = { path = "../Connected-Data-Lake/contrib/polyasm", default-features = false }
```

and one source file, `src/lib.rs`:

```rust
//! One guest function proved eligible for the eBPF lane.

#![no_std]

use core::{
    alloc::{GlobalAlloc, Layout},
    panic::PanicInfo,
    ptr,
};

use polyasm::property::{EBPF, LinuxSafe, arch, require_always};

struct NoAllocation;

unsafe impl GlobalAlloc for NoAllocation {
    unsafe fn alloc(&self, _layout: Layout) -> *mut u8 {
        ptr::null_mut()
    }

    unsafe fn dealloc(&self, _pointer: *mut u8, _layout: Layout) {}
}

#[global_allocator]
static GUEST_ALLOCATOR: NoAllocation = NoAllocation;

#[panic_handler]
fn panic(_information: &PanicInfo<'_>) -> ! {
    loop {}
}

/// Returns the closed integer sum this guest offloads.
#[inline(never)]
pub fn chunk_sum() -> u32 {
    13_u32 + 17_u32
}

/// Proves every lane this guest claims.
fn verify_offload_matrix() {
    require_always::<EBPF, arch::Ebpf, _>(chunk_sum);
    require_always::<LinuxSafe, arch::Ebpf, _>(chunk_sum);
}

/// Returns the guest result.
#[inline(never)]
pub fn polyasm_entry() -> u32 {
    verify_offload_matrix();
    chunk_sum()
}
```

Build it:

```bash
cargo +polyasm-stage1 build --target polyasm-unknown-unknown
```

Cargo prints `Finished` and nothing else — a discharged proof is silent — and
writes `target/polyasm-unknown-unknown/debug/polyasm_first_proof.poly`.

The scaffolding around `chunk_sum` is not PolyASM ceremony, and none of it is
optional. The target is `no_std`; the `cdylib` crate type is what makes Cargo
write a `.poly` at all, so the same source built only as an `rlib` produces an
`.rlib` and no module; and without the allocator or the panic handler rustc
stops before any PolyASM analysis runs, with *no global memory allocator found*
and *`#[panic_handler]` function required, but not found*. The repository's own
example carries exactly this scaffolding around a much larger body.

Everything specific to PolyASM is in the last three items: an ordinary
function, a separate call that asks the compiler to prove two properties about
it, and an entry that reaches that call. Nothing on `chunk_sum` itself marks it
as an offload candidate — no attribute, no `cfg`, no macro.

Break it on purpose and the compiler answers in the same shape every time. Give
`chunk_sum` a parameter and the build stops at the marker with *the current
eBPF/XDP executor admits only closed, parameter-free offload regions*, its
`note:` span sitting on the signature; give it a `for` loop and the note is *a
source loop has no compiler-verified finite iteration bound for eBPF/XDP*, its
span covering the loop. The proof cannot drift away from the body it describes.

The repository's mixed example is the same shape at scale. `universal` is its
simplest eligible function,
[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs):

```rust
#[inline(never)]
pub fn universal() -> u32 {
    19_u32
}
```

Nothing in the function marks it as an offload candidate. The proof is a
separate call, and in that file every proof lives in one private function:

```rust
fn verify_offload_matrix() {
    require_always::<EBPF, arch::Ebpf, _>(universal);
    require_always::<XDP, arch::Xdp, _>(universal);
    require_always::<LinuxSafe, arch::Ebpf, _>(universal);
    require_always::<Verilog, arch::Fpga, _>(universal);
    require_always::<Wasm, arch::Wasm32, _>(universal);
    // ... one group per function in the module
}
```

Those five lines are the whole mechanism — one line per
`(property, architecture)` pair the file claims for `universal`, and the file
holds one such group per function. If `universal` ever grew a float, a loop, or
a parameter, this package would stop compiling. The matching
compile-fail case is `wasm_only` in the same file: it returns `f32`, so the
file asserts `require_not_always::<EBPF, arch::Ebpf, _>(wasm_only)` instead,
and asking for the positive proof would fail the build with the diagnostic
taken apart in the [ineligible tutorial](ebpf-ineligible.md).

## 2. How to check one function you name

Four compiler markers live in `polyasm::property`
([`contrib/polyasm/src/property/function.rs`](../src/property/function.rs)):
the three below decide eligibility, and `bind_static_clock` binds an exact
board schedule to a callable instead of proving a property.

| Marker | Bound it carries | The build fails unless |
| --- | --- | --- |
| `require_always::<P, Arch, _>(f)` | `F: Always<P, Arch>` | `f`'s body is proven |
| `require_not_always::<P, Arch, _>(f)` | `F: NotAlways<P, Arch>` | `f`'s body is concretely *disproved* |
| `require_statement::<P, Arch, _>(e)` | none on the value type | that one expression range is proven |

`require_always` carries a real bound, `F: Always<P, Arch>`, so rustc keeps the
identity of the function item, analyzes that body, and satisfies the bound only
when every reachable operation is admitted. The marker is compile-time only:
the Cranelift backend replaces the call with a jump instead of lowering it
(`3rd/contrib/rust/compiler/rustc_codegen_cranelift/src/driver/polyasm/domain/function/control.rs`),
so no marker call reaches the `.poly` artifact.

Two answers are checked at two different moments, and the difference decides
which Cargo command tells you:

- The `Always`/`NotAlways` bound is answered during type checking, from a
  conservative HIR pre-proof. Trait selection cannot query MIR while the
  callable's owner is still being type checked, so this stage deliberately
  fails closed. `cargo check` already reports it.
- Every concrete code-generation instance is then revalidated against
  normalized MIR before the marker is erased
  (`rustc_monomorphize/src/mono_checks/polyasm.rs`). A failure here is a
  different diagnostic, about a *normalized callable*, and only `cargo build`
  reaches it. `require_statement` is decided only at this second stage, which
  is why its compiler test is marked `//@ build-fail`.

That split has one consequence to internalise before it bites you. Type
checking reads every body in the crate, so a `require_always` or
`require_not_always` obligation fails even inside a function nothing calls.
Monomorphization only visits code that is actually generated, so a
`require_statement` marker in an unreachable function is never reached and the
build succeeds — the one way a PolyASM proof can quietly stop being a proof.
Keep every proof on a path from the module entry. That is why the repository
example calls `verify_offload_matrix()` from `polyasm_entry`, and why the
starter package in section 1 does the same.

Pick the architecture deliberately: `arch::Ebpf` accepts only `EBPF`,
`LinuxSafe`, `StaticClock`, `StaticMemory`, and `StaticMemoryUpper` (`fn
accepts` in the trait-selection source). Asking for anything else is rejected
before the body is even read, with *the requested property is not supported by
this architecture*.

Do not erase the identity by coercing to a function pointer first. The
compiler's own test for this is
`3rd/contrib/rust/tests/ui/polyasm/always-function-pointer.rs`:

```rust
fn require_always<T: Always<EbpfProperty, Ebpf>>() {}

fn erased_function_pointer_is_rejected() {
    require_always::<fn()>();
}
```

That is rejected with *a function pointer has no body identity; pass the
concrete function item or closure directly*.

## 3. What makes a function eligible

`Always<EBPF, arch::Ebpf>` for a whole function means the body is a **closed
region**: it takes nothing in, calls nothing the compiler cannot see, and
always finishes. Each row below quotes the reason string the analyzer prints
and says what it does to the verdict.

A *disproves* row is a hard counterexample: `require_always` fails and
`require_not_always` succeeds. A *defers* row leaves the property unknown, and
then **both** markers fail — see *Proven, disproven, or inconclusive*
in the [ineligible tutorial](ebpf-ineligible.md).

| Requirement | Reason text when broken | Effect |
| --- | --- | --- |
| No parameters | `the current eBPF/XDP executor admits only closed, parameter-free offload regions` | disproves |
| No `f32`/`f64` in the signature | `floating-point values are not admitted by the eBPF/XDP/P4 integer subset` | disproves |
| No floating-point arithmetic | `floating-point arithmetic is outside the eBPF/XDP/P4 integer subset` | disproves |
| No floating-point cast | `a floating-point cast is outside the eBPF/XDP/P4 integer subset` | disproves |
| No `/` and no `%` | `division and remainder are not admitted by the portable eBPF/XDP/P4 proof` | disproves |
| No `loop`, `while`, `for`, or `continue` | `a source loop has no compiler-verified finite iteration bound for eBPF/XDP` | disproves |
| No back edge in normalized MIR | `a backward control-flow edge has no compiler-verified finite iteration bound for eBPF/XDP` | disproves |
| Every reachable assertion discharged | `an unresolved or failing assertion may enter an unmodelled panic path` | disproves |
| No compiler intrinsic in the body | `this compiler intrinsic has no closed PolyASM lowering` | disproves |
| No `extern` function in the body | `this foreign function has no closed PolyASM lowering` | disproves |
| Dereferences match the pointee layout | `this dereference exceeds its allocation extent or violates its pointee alignment` | disproves |
| Calls resolve to owner-local free functions | `only an owner-local free function can be resolved before owner type checking` | defers |
| Dereferences have proven local provenance | `this dereference has no compiler-proven local provenance` | defers |
| No dynamic indexing | `indexed memory has no pre-typeck in-bounds proof` | defers |

Two consequences are worth internalising early.

**Panics count.** In a default debug profile ordinary `+`, `-`, `*`, and shifts
keep an overflow or shift assertion in MIR. That assertion is an unmodelled
panic edge unless its condition is statically known, so the compiler must prove
it unreachable. It does not quietly erase it because the same source happens to
compile without checks in a release profile. `universal` returns a constant and
`ebpf_compatible` below folds to one, which is why the same example proves in
the debug *and* release modules the recovery test builds:

```rust
#[inline(never)]
pub fn ebpf_compatible() -> u32 {
    13_u32 + 17_u32
}
```

**A call is a proof obligation, not a barrier.** A call to a free function in
the same crate is analyzed transitively and merged into the caller's report.
A method call, an associated function, or a call into another crate cannot be
resolved while the caller is still being type checked, so it defers. An
intrinsic and an `extern` function are different: they have no body at all, so
they disprove every property outright.

## 4. Local raw pointers are allowed

A raw-pointer round trip through a local is eligible, because rustc still knows
the object's provenance, size, alignment, lifetime, and allocation identity.
This is `ebpf_only` from the mixed example:

```rust
#[inline(never)]
pub extern "C" fn ebpf_only() -> i8 {
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c as i8
}
```

and its six proofs, from the same `verify_offload_matrix`:

```rust
    require_always::<StaticMemory, arch::Polyasm, _>(ebpf_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_only);
    require_always::<XDP, arch::Xdp, _>(ebpf_only);
    require_always::<LinuxSafe, arch::Ebpf, _>(ebpf_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_only);
```

The proof survives an ordinary debug build with rustc's UB checks enabled: a
`MisalignedPointerDereference` assertion is discharged directly by the retained
provenance, so the panic edge never becomes unmodelled. No pass is disabled and
no target-specific source branch is needed.

This is *not* permission to dereference an arbitrary address. The compiler's
own counterexample suite,
`3rd/contrib/rust/tests/ui/polyasm/always-pointer-provenance.rs`, rejects a
widened pointee, a laundered address, a container projection, and a write
through an immutable origin — one bad path is enough:

```rust
fn one_branch_has_no_provenance(select_valid: bool) -> u32 {
    let value = 42_u32;
    let pointer = if select_valid {
        &value as *const u32
    } else {
        1_usize as *const u32
    };
    unsafe { *pointer }
}
```

`fixed_pointer_filter` is the accepted pattern over a `u32` local:

```rust
#[inline(never)]
pub fn fixed_pointer_filter() -> u32 {
    let record = 0x4552_524f_u32;
    let pointer = &record as *const u32;
    unsafe { *pointer }
}
```

## 5. Kernel eBPF versus user-space eBPF

`Always<EBPF, arch::Ebpf>` says the body fits the instruction and fixed-memory
contract of PolyASM's own eBPF machine. `Always<LinuxSafe, arch::Ebpf>` is
strictly stronger: the memory the body touches must also live inside the
512-byte stack frame the Linux verifier owns.

That single difference separates two functions in the same file. `ebpf_only`
keeps its value in a local, so it proves both. `ebpf_user_only` reads fixed
guest memory, so it proves `EBPF` and is *disproved* for `LinuxSafe`:

```rust
static mut USER_SPACE_VALUE: u32 = 7;

#[inline(never)]
pub fn ebpf_user_only() -> u32 {
    unsafe { ptr::read_volatile(&raw const USER_SPACE_VALUE) }
}
```

```rust
    require_always::<StaticMemory, arch::Polyasm, _>(ebpf_user_only);
    require_always::<EBPF, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<XDP, arch::Xdp, _>(ebpf_user_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<Verilog, arch::Fpga, _>(ebpf_user_only);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_user_only);
```

The compiler's own words for that split are *a fixed guest-memory volatile read
is supported only by user-space eBPF*, and for a plain static read *fixed guest
memory is outside the Linux verifier-owned eBPF stack*. Both disprove `XDP` and
`LinuxSafe` and leave `EBPF` intact, which is exactly what the assertions above
encode. The same pair is checked independently by the compiler in
`3rd/contrib/rust/tests/ui/polyasm/always-ebpf-user-memory.rs`, which also
records that a *narrow* volatile read is not user-space eBPF either: the
machine needs a native-width 32-bit or 64-bit integer scalar.

Both functions live in one Cargo library and one `.poly` module. `polytime`
names those two lanes `ExecutionLane::EbpfKernel` — defined as a program proven
`Always<LinuxSafe>` — and `ExecutionLane::EbpfUser`
([`contrib/polytime-compiler/src/placement.rs`](../../polytime-compiler/src/placement.rs)),
so this one pair of proofs is what separates the two candidates in the plan.
Neither proof says the region *ran*: a candidate is only
prepared once its runtime is available and — on the kernel path — the loader
and the real verifier accept it.

## 6. Closures and single statements

A closure with a unit environment is proved exactly like a function item. Each
closure literal is its own compiler item, so `verify_offload_matrix` in
[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs)
binds each one once and asserts both directions:

```rust
    let closed = || 23_u32;
    let floating = || 2.5_f32;
    require_always::<EBPF, arch::Ebpf, _>(closed);
    require_not_always::<EBPF, arch::Ebpf, _>(floating);
```

A closure that captures state is not. From
`3rd/contrib/rust/tests/ui/polyasm/static-clock-deferred-diagnostic.rs`:

```rust
    let captured = 42_u32;
    let capturing = move || captured;
```

which the compiler rejects with *the current closed device executor has no
binder for a runtime closure environment*.

Statements are different in kind. Every normalized statement already gets its
own automatic scope, so `require_statement` does not manufacture evidence — it
makes the build fail unless one exact expression range has the property. That
is how a function that can never prove `EBPF` as a whole can still pin down an
eligible slice of itself. `verilog_only` takes two parameters and divides, so
it is ineligible end to end, yet its XOR statement proves `EBPF`:

```rust
#[inline(never)]
pub fn verilog_only(lhs: u32, rhs: u32) -> u32 {
    let _ebpf_statement = require_statement::<EBPF, arch::Ebpf, _>(lhs ^ rhs);
    let _wasm_statement = require_statement::<Wasm, arch::Wasm32, _>(lhs & rhs);
    let hardware = require_statement::<Verilog, arch::Fpga, _>({
        let mixed = lhs | rhs;
        mixed ^ 0x74_u32
    }) & 0xff_u32;
    hardware ^ (lhs / 31_u32)
}
```

A block is accepted, so one marker can cover several source statements. The
returned value is unchanged, which is why the markers read like ordinary `let`
bindings. A statement scope is a source/MIR range and not a Rust type: two
expressions of the same type can have different scopes and different verdicts.

## 7. Read the whole module back

The complete example is
[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs).
It proves positive and negative properties for kernel-safe, user-space-only,
Verilog-only, universal, and Wasm-only functions in one `cfg`-free, macro-free
library. After building it, inspect the artifact:

```bash
POLYASM_MODULE='target/polyasm-unknown-unknown/debug/polyasm_cargo_example.poly'
./target/debug/polytime plan "$POLYASM_MODULE"
```

`plan` prints a module header — cost equation, workload, entry, placement
evidence, function count, host and telemetry identity — then one `candidate:`
line per considered region and one `prepared:` line per prepared region, and
finally one block per function
([`contrib/polytime-cli/src/report.rs`](../../polytime-cli/src/report.rs)):

```text
function: index=<n> name=<symbol>
  proofs: <proven capability names>
  scopes:
    kind=Function proofs: <names>
      rejection=<Capability> reason=<Reason> block=Some(<b>) instruction=Some(<i>) source=<file>:<line>:<column>
    kind=Closure proofs: <names>
    kind=Statement block=<b> instruction=<i> proofs: <names>
  regions:
    function=<n> block=<b> lane=<lane> target=<target> ...
```

A `static-cycles:` line appears after `proofs:` only when the function has an
exact schedule. Capabilities always print in one fixed order — `Wasm`, `Rust`,
`EBPF`, `XDP`, `Verilog`, `StaticMemory`, `StaticMemoryUpper`, `LinuxSafe`,
`StaticClock`, `Accelerator`, `Native`, `CUDA`, `DPA`, `PTX`, `P4`,
`LLVMBridge` — and only the proven ones appear. The `kind=Statement` lines are
the automatic per-statement scopes; a `rejection=` line belongs to the scope
above it and carries the bytecode-level reason and, where one exists, the debug
source location.
That is the same verdict the Rust diagnostic gives you, expressed at region
granularity.

Three details of that listing surprise everyone exactly once.

Names are v0-mangled symbols, not source names: `chunk_sum` from section 1
appears as `_RNvCs…_19polyasm_first_proof9chunk_sum`, so search for the source
name as a substring rather than scrolling.

The `proofs:` line and the `scopes:` block come from two different graphs.
`proofs:` reports the *execution* graph — after the markers are erased and the
body is normalized — while `scopes:` reports the *source* graph. A `rejection=`
line under `kind=Function` can therefore sit directly below a `proofs:` line
that lists the very capability it rejects; that is the pre-normalization
verdict standing beside the final one, not a contradiction.

A `rejection=` line prints the internal spelling of a capability — `Ebpf` and
`Xdp`, where `proofs:` prints `EBPF` and `XDP` — and `source=<bytecode>`
replaces the location whenever the rejection carries no debug span.

When the module *entry* itself proves `EBPF` and then `LinuxSafe`, the same
bytes become a kernel-loadable object. The starter package qualifies:

```bash
polytime emit \
    target/polyasm-unknown-unknown/debug/polyasm_first_proof.poly \
    --target ebpf
```

`polytime` is the repository binary — `./target/debug/polytime` when the
repository root is the working directory, as in the command above this one, and
the paths here are relative to the starter package instead. That call writes
`polyasm_first_proof.bpf` beside the module. The check is about the
entry alone, not about the eligible functions inside it: the mixed example
holds many eligible functions but proves `NotAlways<EBPF, arch::Ebpf>` for its
own entry on purpose, so the same command on `polyasm_cargo_example.poly`
stops with the block shown in [Ask the bytecode instead of the
source](ebpf-ineligible.md) and writes nothing.

Cargo also writes identical bytes to
`debug/deps/polyasm_cargo_example.poly`; both names are deliberately unhashed,
and the recovery test rejects a hashed substitute. Use the canonical path in
commands and automation.

## Where to go next

- [Read an eBPF rejection and fix it](ebpf-ineligible.md) — the three compiler
  diagnostics, what each rejection reason means, and four worked repairs.
- [Confirm `Always<EBPF>` at compile time](ebpf-eligibility.md) — the same
  proof stated as a procedure, the way `Send` is proved: the marker, the
  command, the two answers, and what each one lets `polytime` do.
