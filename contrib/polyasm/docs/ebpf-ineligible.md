# Tutorial: read an eBPF rejection and fix it

An eBPF rejection is a compile-time verdict about your source, not a failed
attempt to run unsafe bytecode. Nothing is emitted, nothing is loaded, and
nothing is weakened: the build stops and tells you which operation disproved
the property.

This tutorial makes a proof fail on purpose, takes the compiler's output apart
line by line, explains why the same property can fail in three different
shapes, and then repairs four ineligible functions using bodies that already
compile in this repository.

## 1. Make one fail on purpose

eBPF admits no floating-point instruction, so this can never be proved. It is
the exact source compiled by the `cargo_recovery` regression
[`endian_diagnostics.rs`](../../polytime-cli/tests/cargo_recovery/endian_diagnostics.rs),
in `polyasm_target_reports_dedicated_always_diagnostic`:

```rust
#![no_std]

use polyasm::property::{EBPF, arch, require_always};

fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

pub fn require_ebpf() {
    require_always::<EBPF, arch::Ebpf, _>(scale);
}
```

Build it with the linked toolchain and ordinary Cargo:

```bash
cargo build --target polyasm-unknown-unknown --color always
```

That regression fails the build and then requires all five of these fragments
in rustc's stderr, verbatim:

```text
error[E0277]
PolyASM cannot prove `Always<EBPF, Ebpf>`
this code does not satisfy the requested PolyASM property
floating-point values are not admitted by the eBPF/XDP/P4 integer subset
the compiler derives `Always` for each statement, closure, and function
```

`--color always` selects rustc's VT/ANSI diagnostic path, and the regression
also requires a CSI escape in the output — the PolyASM reason strings travel
that path like any other rustc diagnostic, not around it.

## 2. Read it part by part

This is what that build prints for the eleven-line file above. Nothing is
abbreviated and the line numbers are that file's own; the only edit is the
elided absolute prefix of the dependency path on the last span:

```text
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` for `fn(f32) -> f32 {scale}`
  --> src/lib.rs:10:40
   |
10 |     require_always::<EBPF, arch::Ebpf, _>(scale);
   |                                        ^ this code does not satisfy the requested PolyASM property
   |
note: PolyASM compiler proof rejected this callable: floating-point values are not admitted by the eBPF/XDP/P4 integer subset
  --> src/lib.rs:5:1
   |
 5 | fn scale(value: f32) -> f32 {
   | ^^^^^^^^^^^^^^^^^^^^^^^^^^^
   = help: the trait `Always<EBPF, Ebpf>` is not implemented for fn item `fn(f32) -> f32 {scale}`
   = note: the compiler derives `Always` for each statement, closure, and function; inspect its source-located proof rejection instead of adding a manual implementation
note: required by a bound in `polyasm::property::__polytime_compiler_require_always`
  --> .../contrib/polyasm/src/property/function.rs:17:8
   |
13 | pub fn __polytime_compiler_require_always<P, Arch, F>(_function: F)
   |        --------------------------------- required by a bound in this function
...
17 |     F: Always<P, Arch>,
   |        ^^^^^^^^^^^^^^^ required by this bound in `__polytime_compiler_require_always`

For more information about this error, try `rustc --explain E0277`.
error: could not compile `polyasm-target-case` (lib) due to 1 previous error
```

The compiler keeps its own byte-exact expectation of this diagnostic's shape in
`3rd/contrib/rust/tests/ui/polyasm/always-concrete-non-callable.stderr`. That
file pins the same five parts span by span, on a deliberately trivial case:

```text
error[E0277]: PolyASM cannot prove `Always<EbpfProperty, Ebpf>` for `NonCallable`
  --> $DIR/always-concrete-non-callable.rs:31:22
   |
LL |     require_always::<NonCallable>();
   |                      ^^^^^^^^^^^ unsatisfied trait bound
   |
note: PolyASM compiler proof rejected this callable: this type is not a callable function item or closure
  --> $DIR/always-concrete-non-callable.rs:26:1
   |
LL | struct NonCallable;
   | ^^^^^^^^^^^^^^^^^^
help: the trait `Always<EbpfProperty, Ebpf>` is not implemented for `NonCallable`
  --> $DIR/always-concrete-non-callable.rs:26:1
   |
LL | struct NonCallable;
   | ^^^^^^^^^^^^^^^^^^
note: required by a bound in `require_always`
  --> $DIR/always-concrete-non-callable.rs:28:22
   |
LL | fn require_always<T: Always<EbpfProperty, Ebpf>>() {}
   |                      ^^^^^^^^^^^^^^^^^^^^^^^^^^ required by this bound in `require_always`

error: aborting due to 1 previous error

For more information about this error, try `rustc --explain E0277`.
```

**The headline** names the property and the thing that was analyzed. For a
function item it prints the item type, so `scale` appears as
`fn(f32) -> f32 {scale}` and you always know which body was read. The
architecture prints unqualified, so `arch::Ebpf` appears as `Ebpf`.

**The label** sits on the marker's inferred callable type argument — the `_` in
`require_always::<EBPF, arch::Ebpf, _>` — because `require_always` carries a
real `F: Always<P, Arch>` bound and this is an ordinary unsatisfied-bound span.
The UI test above declares a bare `Always` trait, so it shows rustc's generic
`unsatisfied trait bound`. The shipped `polyasm` crate attaches its own text in
[`property.rs`](../src/property.rs), and that is what you will see: *this code
does not satisfy the requested PolyASM property*.

**The `note:`** is the part that teaches you something. It carries its own
span, anchored at the exact operation or declaration that disproved the
property, and its text is one fixed reason string from the analyzer behind the
prefix `PolyASM compiler proof rejected this callable:`. For `scale` the float
is in the signature, so the note lands on the signature.

**A trailing `= note:`** is the standing advice the `polyasm` crate attaches to
the trait: *the compiler derives `Always` for each statement, closure, and
function; inspect its source-located proof rejection instead of adding a manual
implementation*. Derivation is automatic, so the fix is always to repair the
rejected operation, never to add an implementation. Writing one anyway — even a
negative `impl !Always<..>` — is refused by coherence with *explicit downstream
impls for the compiler-derived PolyASM evidence traits are not permitted*.

**The closing `required by a bound in` note** names
`__polytime_compiler_require_always`, not `require_always`. The marker you call
is a `pub use` alias of that item
([`property/function.rs`](../src/property/function.rs)) and rustc reports a
bound where it is written, so the two names are the same function. Nothing is
wrong when you see the long one.

## 3. The same property, three diagnostics

Which diagnostic you get tells you which stage rejected the body, and therefore
which Cargo command reproduces it.

| Stage | Headline | Reached by |
| --- | --- | --- |
| Type checking, from the conservative HIR pre-proof | ``error[E0277]: PolyASM cannot prove `Always<..>` for `<item>` `` | `cargo check` |
| Monomorphization, from normalized MIR | ``error: PolyASM cannot prove `Always<..>` for normalized callable `<path>` `` | `cargo build` |
| A `require_statement` marker | ``error: PolyASM cannot prove `Always<..>` for this statement expression`` | `cargo build` |

Trait selection cannot query MIR while the callable's owner is still being type
checked, so the first stage is a deliberately conservative pre-proof. Every
concrete code-generation instance is then revalidated against normalized MIR
before the marker is erased, and that second check labels its span *this
positive compiler proof is not satisfied after monomorphization* — or *this
negative compiler proof is not satisfied after monomorphization* for
`require_not_always`.

Statements are only decided at the second stage. Their rejection has its own
headline and its own label, and it is not an `E0277` about the value type,
because a statement scope is a source range and not a type. From
`3rd/contrib/rust/tests/ui/polyasm/always-statement-diagnostic.rs`, a test
marked `//@ build-fail`:

```rust
pub fn statement_rejections() {
    let _ = require_statement::<EbpfProperty, Ebpf, _>(1.0_f32 + 2.0_f32);

    let value = 42_u32;
    let pointer = &value as *const u32;
    let _ = require_statement::<Verilog, Fpga, _>(unsafe { *pointer });
}
```

Both lines fail:

```text
error: PolyASM cannot prove `Always<EbpfProperty, Ebpf>` for this statement expression
error: PolyASM cannot prove `Always<Verilog, Fpga>` for this statement expression
```

with the label *this exact expression does not satisfy the requested PolyASM
property* on the marked range, and a `note:` anchored at the rejected operation
inside that range. That note carries the same reason strings catalogued below,
with **no** `PolyASM compiler proof rejected this callable:` prefix, because a
statement scope is not a callable.

You can watch that stage boundary directly. Take the starter package from the
[eligible tutorial](ebpf-eligible.md), import `require_statement` beside
`require_always`, and give its entry one float statement:

```rust
/// Returns the guest result.
#[inline(never)]
pub fn polyasm_entry() -> u32 {
    verify_offload_matrix();
    let scaled = require_statement::<EBPF, arch::Ebpf, _>(1.0_f32 + 2.0_f32);
    chunk_sum() ^ u32::from_le_bytes(scaled.to_le_bytes())
}
```

The two Cargo commands now disagree about the same file:

```text
$ cargo +polyasm-stage1 check --target polyasm-unknown-unknown
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.46s
$ cargo +polyasm-stage1 build --target polyasm-unknown-unknown
error: PolyASM cannot prove `Always<EBPF, Ebpf>` for this statement expression
  --> src/lib.rs:49:18
   |
49 |     let scaled = require_statement::<EBPF, arch::Ebpf, _>(1.0_f32 + 2.0_f32);
   |                  ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^-----------------^
   |                                                           |
   |                                                           this exact expression does not satisfy the requested PolyASM property
   |
note: floating-point values are not admitted by the eBPF/XDP/P4 integer subset
  --> src/lib.rs:49:59
   |
49 |     let scaled = require_statement::<EBPF, arch::Ebpf, _>(1.0_f32 + 2.0_f32);
   |                                                           ^^^^^^^^^^^^^^^^^

error: could not compile `polyasm-first-proof` (lib) due to 1 previous error
```

`cargo check` is not wrong there; it simply never runs the stage that decides
statements. The same property has a sharper edge: because that stage only
visits code that is actually generated, an identical marker inside a function
nothing calls is never reached, and the build succeeds. A statement proof is
only a proof while its function is reachable from the module entry. The
`Always`/`NotAlways` bounds have no such condition — type checking reads every
body in the crate — so only `require_statement` can go quiet on you.

The two cases fail for unrelated reasons — a float outside the eBPF integer
subset, and a raw-pointer value on an FPGA, where *pointer values are not
admitted by pointer-accelerator lowering*. A verdict belongs to one expression
range under one `(property, architecture)` pair, so a second `u32` expression
elsewhere in the same function can still be admitted.

## 4. Proven, disproven, or inconclusive

The verdict has three states, not two. A body is proven, concretely disproven,
or inconclusive — and an inconclusive body satisfies neither `Always` nor
`NotAlways`. This matters, because "the positive proof failed" is not the same
claim as "the negative proof holds". The compiler test for it is
`3rd/contrib/rust/tests/ui/polyasm/always-deferred-not-negative.rs`, and the
Cargo regression compiles the same shape:

```rust
use polyasm::property::{EBPF, arch, require_always, require_not_always};

fn unresolved_external_body() -> u32 {
    core::hint::black_box(42)
}

pub fn reject_inconclusive_evidence() {
    require_always::<EBPF, arch::Ebpf, _>(unresolved_external_body);
    require_not_always::<EBPF, arch::Ebpf, _>(unresolved_external_body);
}
```

Both markers fail, and both point at the same cause — `black_box` is a free
function in another crate:

```text
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` ...
error[E0277]: PolyASM cannot prove `NotAlways<EBPF, Ebpf>` ...
note: PolyASM compiler proof rejected this callable: only an owner-local free function can be resolved before owner type checking
```

The **Effect** column of the catalogue in section 6 is what separates the two
outcomes: a *disproves* reason gives `require_not_always` real evidence, while
a *defers* reason leaves both markers unsatisfied. Generic callables with
unresolved type arguments are different again: they stay ordinary deferred
trait obligations until they are instantiated.

## 5. Record a rejection you meant

When ineligibility is intentional, say so in the source and the package builds
again:

```rust
use polyasm::property::{EBPF, arch, require_not_always};

fn scale(value: f32) -> f32 {
    value * 1.5_f32
}

pub fn prove_portable_fallback() {
    require_not_always::<EBPF, arch::Ebpf, _>(scale);
}
```

`require_not_always` carries the real bound `F: NotAlways<EBPF, arch::Ebpf>`,
which the compiler satisfies only after finding a concrete rejection in that
exact body. One body cannot prove both directions, so asking for a negative
proof of an eligible body is itself an error. This is the second Cargo
regression, `polyasm_target_reports_unsound_negative_always_diagnostic`:

```rust
fn add() -> u32 {
    20_u32 + 22_u32
}

pub fn reject_unsound_negative_evidence() {
    require_not_always::<EBPF, arch::Ebpf, _>(add);
}
```

It requires these four fragments:

```text
error[E0277]
PolyASM cannot prove `NotAlways<EBPF, Ebpf>`
this code has no compiler-issued negative property evidence
the normalized callable body satisfies the requested property, so negative evidence would be unsound
```

## 6. Rejection catalogue

These are the reasons you will meet on the eBPF path. *Disproves* means the
property is concretely refuted, so `require_not_always` now succeeds;
*defers* means the property is merely unknown, so both markers keep failing
until you remove the uncertainty.

| Reason text | Effect | What to change |
| --- | --- | --- |
| `floating-point values are not admitted by the eBPF/XDP/P4 integer subset` | disproves | Remove `f32`/`f64` from the signature. |
| `floating-point arithmetic is outside the eBPF/XDP/P4 integer subset` | disproves | Do the arithmetic in integers, or keep the function portable. |
| `a floating-point cast is outside the eBPF/XDP/P4 integer subset` | disproves | Drop the cast; move the conversion outside the region. |
| `division and remainder are not admitted by the portable eBPF/XDP/P4 proof` | disproves | Replace `/` and `%` with shifts, masks, or precomputed constants. |
| `a source loop has no compiler-verified finite iteration bound for eBPF/XDP` | disproves | Unroll the loop, or offload one iteration as a closed region. |
| `a backward control-flow edge has no compiler-verified finite iteration bound for eBPF/XDP` | disproves | Same cause seen in normalized MIR; remove the back edge. |
| `the current eBPF/XDP executor admits only closed, parameter-free offload regions` | disproves | Close the region over constants or fixed guest memory, or narrow the claim to a statement. |
| `the current closed device executor has no binder for a runtime closure environment` | disproves | Use a closure with a unit environment, or a plain function item. |
| `this compiler intrinsic has no closed PolyASM lowering` | disproves | Write the operation out; an intrinsic has no body to analyze. |
| `this foreign function has no closed PolyASM lowering` | disproves | Keep `extern` calls out of the region. |
| `an unresolved or failing assertion may enter an unmodelled panic path` | disproves | Make the checked condition statically decidable, or use a wrapping operation. |
| `this dereference exceeds its allocation extent or violates its pointee alignment` | disproves | Match the pointee's size and alignment to the allocation. |
| `fixed guest memory is outside the Linux verifier-owned eBPF stack` | disproves `XDP`/`LinuxSafe` | Keep the value in a local for `LinuxSafe`; otherwise stay on the user-space lane. |
| `a fixed guest-memory volatile read is supported only by user-space eBPF` | disproves `XDP`/`LinuxSafe` | Same split: `EBPF` still holds, `LinuxSafe` does not. |
| `a volatile read requires a native-width 32-bit or 64-bit integer scalar` | disproves | Widen the static to `u32`/`u64`; a narrow volatile read is not user-space eBPF either. |
| `only an owner-local free function can be resolved before owner type checking` | defers | Call a free function defined in the same crate. |
| `an indirect call has no statically identifiable callee body` | defers | Call the concrete function item instead of a pointer. |
| `a function pointer has no body identity; pass the concrete function item or closure directly` | defers | Pass the item to the marker before any coercion. |
| `this dereference has no compiler-proven local provenance` | defers | Point at a local the compiler can still see; do not launder the address. |
| `this pointer cast has no compiler-proven local provenance` | defers | Cast from a borrow of a local, never from an integer. |
| `indexed memory has no pre-typeck in-bounds proof` | defers | Replace dynamic indexing with a fixed address. |
| `thread-local or foreign static memory has no closed device provenance` | defers | Use an ordinary static or a local. |
| `the requested property is not supported by this architecture` | disproves | Ask `arch::Ebpf`, not `arch::Wasm32` or `arch::Fpga`. |

One more rule bites on the eBPF path even though it is not an eBPF rule: the
`polyasm-unknown-unknown` target publishes no native byte order, so an
unspecified byte reinterpretation is rejected everywhere with *PolyASM byte
conversion requires explicit little or big endian; native or unspecified endian
is unsupported*. Use `to_le_bytes`/`from_le_bytes` or their big-endian twins.

## 7. Four repairs, before and after

Each pair is real code, and each names its file.

### Floating point to integer

From
[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs).
`wasm_only` can only ever be a portable function; its result type alone
disproves `EBPF`:

```rust
#[inline(never)]
pub fn wasm_only() -> f32 {
    1.25_f32 + 2.5_f32
}
```

```rust
    require_always::<Wasm, arch::Wasm32, _>(wasm_only);
    require_not_always::<EBPF, arch::Ebpf, _>(wasm_only);
    require_not_always::<Verilog, arch::Fpga, _>(wasm_only);
```

The same computation shape in integers is eligible, and the same file asserts
it positively:

```rust
#[inline(never)]
pub fn ebpf_compatible() -> u32 {
    13_u32 + 17_u32
}
```

```rust
    require_always::<EBPF, arch::Ebpf, _>(ebpf_compatible);
    require_always::<Verilog, arch::Fpga, _>(ebpf_compatible);
    require_always::<Wasm, arch::Wasm32, _>(ebpf_compatible);
```

### Unbounded loop to straight line

From `3rd/contrib/rust/tests/ui/polyasm/always-ebpf-loop-boundary.rs`, which
holds both halves side by side:

```rust
fn unbounded_loop() -> u32 {
    loop {}
}
```

```rust
fn finite_straight_line() -> u32 {
    let first = 19_u32;
    let second = 23_u32;
    first + second
}
```

The test asserts `require_always(finite_straight_line)`,
`require_not_always(unbounded_loop)`, and that `require_always(unbounded_loop)`
is an error whose note reads *a source loop has no compiler-verified finite
iteration bound for eBPF/XDP*. That is the whole repair: eBPF's finiteness
requirement is a property of the control-flow graph, not of the arithmetic.

### Open function to closed region

`verilog_only` fails twice over: it takes parameters, and it divides.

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

```rust
    require_always::<Verilog, arch::Fpga, _>(verilog_only);
    require_not_always::<EBPF, arch::Ebpf, _>(verilog_only);
    require_always::<Wasm, arch::Wasm32, _>(verilog_only);
```

There are two honest repairs, and the example uses both. Close the region so it
needs no inputs:

```rust
#[inline(never)]
pub fn fixed_chunk_sum() -> u32 {
    256_u32 + 256_u32
}
```

```rust
    require_always::<EBPF, arch::Ebpf, _>(fixed_chunk_sum);
```

Or keep the open function and narrow the claim to the slice that is genuinely
eligible. The first marker *inside* `verilog_only` above is that repair:
`require_statement::<EBPF, arch::Ebpf, _>(lhs ^ rhs)` succeeds inside the same
body whose whole-function `EBPF` proof the file asserts must fail.

### User-space eBPF to kernel eBPF

`ebpf_user_only` reads fixed guest memory. That is fine for PolyASM's
user-space machine and impossible for the Linux verifier:

```rust
static mut USER_SPACE_VALUE: u32 = 7;

#[inline(never)]
pub fn ebpf_user_only() -> u32 {
    unsafe { ptr::read_volatile(&raw const USER_SPACE_VALUE) }
}
```

```rust
    require_always::<EBPF, arch::Ebpf, _>(ebpf_user_only);
    require_not_always::<LinuxSafe, arch::Ebpf, _>(ebpf_user_only);
```

Move the value into the frame and both proofs hold:

```rust
#[inline(never)]
pub extern "C" fn ebpf_only() -> i8 {
    let a = 42;
    let b = &a as *const i32;
    let c = unsafe { *b };
    c as i8
}
```

```rust
    require_always::<EBPF, arch::Ebpf, _>(ebpf_only);
    require_always::<LinuxSafe, arch::Ebpf, _>(ebpf_only);
```

### What is not a repair

Handing the region a pointer proves nothing: neither the user-space executor
nor the kernel path treats a parameter, or a laundered address, as evidence of
provenance or range. The compiler's counterexample suite
`3rd/contrib/rust/tests/ui/polyasm/always-pointer-provenance.rs` rejects this
even though one branch is perfectly valid:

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

Select the range outside the offloaded function and expose the chosen bytes
through a fixed guest-memory address, or leave the function on the portable
lane.

## 8. Ask the bytecode instead of the source

Once a negative assertion lets the package build, the same rejection is
available at region granularity:

```bash
./target/debug/polytime plan path/to/module.poly
./target/debug/polytime emit path/to/module.poly --target ebpf
```

`plan` lists each derived scope with its proofs and every rejected
capability/reason/block/instruction plus the debug source location. `emit
--target ebpf` writes `path/to/module.bpf` unless `-o` says otherwise, and it
is strict: it requires `EBPF` and then `LinuxSafe` for the module's *entry*
function, and fails closed with its own dedicated block
([`contrib/polytime-cli/src/diagnostic.rs`](../../polytime-cli/src/diagnostic.rs)):

```text
polytime: error[E0277]: PolyASM cannot prove `Always<EBPF, arch::Ebpf>` for `<symbol>`
 --> <file>:<line>:<column>
  = owner: function
  = scope: statement at block <b>, instruction <i>
  = reason: <rejection reason>
  = note: the compiler derives `Always` for every function, closure, and normalized statement; isolate or repair the rejected operation instead of adding a manual implementation
```

Everything in angle brackets is filled in from the module: a v0-mangled symbol,
the debug location or `<bytecode>` when the module carries none, and the text
of one rejection reason — or *the target architecture does not admit this
property* when the capability was never available for that target at all.
`owner:` is `function` or `closure`; `scope:` is `function`, `closure`, or
`statement at block <b>, instruction <i>`.

The strictness is about the *entry*, and both answers are easy to see. A module
whose entry is eligible emits:

```bash
printf 'uint32_t tier1(void) { return 2; }\n' > target/tier1.c
./target/debug/polytime compile-c target/tier1.c --release -o target/tier1.poly
./target/debug/polytime emit target/tier1.poly --target ebpf
```

That writes `target/tier1.bpf`. The mixed Rust example runs its whole offload
matrix from `polyasm_entry` and asserts
`require_not_always::<EBPF, arch::Ebpf, _>` for that entry on purpose, so the
same command on `polyasm_cargo_example.poly` stops with the block above —
`reason: an instruction has no lowering for this target`, anchored in
`contrib/polyasm-cargo-example/src/lib.rs` — and writes nothing, even though
the module is full of functions that do prove `EBPF`.

The bytecode reasons are a smaller, coarser set than the source reasons,
because by then the source shape is gone. There are thirteen of them: `Call`,
`CompilerEvidence`, `DynamicMemory`, `Float`, `HeapAllocation`, `InvalidGraph`,
`MemoryOutOfBounds`, `MissingClock`, `NonPure`, `NonStraightLine`, `Syscall`,
`UnboundedLoop`, and `UnsupportedInstruction`. Use them when you need the exact
block and instruction; use the rustc diagnostic when you need the exact
expression.

## 9. What a rejection actually costs

Nothing is silently degraded. A rejected function keeps running on the
fixed-memory portable lane, and its eligible siblings stay candidates for other
devices. Graph regions that admit Wasm use the internal Wasm engine; linked
Rust bodies that need the retained portable image use that image. Bounds guards
are elided only where a separate `Always<StaticMemory, arch::Wasm32>` proof
covers the access — every other access stays checked.

## Where to go next

- [Prove a function eBPF-eligible](ebpf-eligible.md) — the rules, the local
  raw-pointer proof, and the kernel/user split.
- [Confirm `Always<EBPF>` at compile time](ebpf-eligibility.md) — the proof
  procedure, the way `Send` is proved, and the three compile-time outcomes.
