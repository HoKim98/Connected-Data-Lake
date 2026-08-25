# Tutorial: confirm `Always<EBPF>` at compile time

`Always<EBPF, arch::Ebpf>` is a compiler-derived, method-free marker, exactly
like `Send` and `Sync`. You confirm it the same way you confirm `Send`: you do
not read the body and judge it yourself, you write the obligation down and let
rustc discharge it while it compiles.

This page is that procedure end to end for one function — the marker, the
command, the two answers, the two ways an answer can mislead you, and the same
verdict read back out of the bytecode. Every transcript below is real output,
with absolute paths elided.
The [eligible-function tutorial](ebpf-eligible.md) goes deeper on the rules a
body must satisfy; the [ineligible-function tutorial](ebpf-ineligible.md)
takes a rejection apart span by span and repairs it.

## 1. Write the obligation, the way you write it for `Send`

Rust ships no command that prints whether a type is `Send`. You make the
compiler answer by writing a bound and instantiating it:

```rust
fn assert_send<T: Send>() {}

fn check() {
    assert_send::<Message>();
}
```

PolyASM's marker is that same item with a longer bound. Its entire definition
is in
[`contrib/polyasm/src/property/function.rs`](../src/property/function.rs):

```rust
pub fn __polytime_compiler_require_always<P, Arch, F>(_function: F)
where
    P: Property,
    Arch: Architecture,
    F: Always<P, Arch>,
{
}
```

`require_always` is a `pub use` alias of it. Empty body, one bound, no methods
— `Always` is an auto trait, so like `Send` it could not carry one.

Two differences follow from *what* is being proved, and both change how the
marker is called:

- **You pass a value, not a type argument.** `Send` is a property of a type;
  `Always<EBPF, …>` is a property of a **body**. rustc keeps that body's
  identity in the function item type `fn() -> u32 {foo}`, so you hand the
  marker `foo` itself — not `foo()`, and never `foo as fn() -> u32`, which
  erases the identity and is refused with *a function pointer has no body
  identity; pass the concrete function item or closure directly*.
- **You name an architecture.** The trait is `Always<Property, Architecture>`.
  The eBPF instruction subset is `arch::Ebpf`.

So the whole confirmation for `fn foo()` is one line:

```rust
use polyasm::property::{EBPF, arch, require_always};

#[inline(never)]
pub fn foo() -> u32 {
    13_u32 + 17_u32
}

fn assert_ebpf() {
    require_always::<EBPF, arch::Ebpf, _>(foo);
}
```

The third parameter stays `_`: it is the callable type, and inference fills it
in from the argument. Nothing on `foo` marks it as an offload candidate — no
attribute, no `cfg`, no macro — exactly as nothing on a struct marks it
`Send`.

That snippet needs the `no_std` scaffolding every PolyASM guest needs: a
`#[global_allocator]`, a `#[panic_handler]`, and a `cdylib` crate type. The
[eligible-function tutorial](ebpf-eligible.md#1-your-first-proof) reproduces
the smallest complete package whole; this page assumes it and shows only what
is specific to the proof.

## 2. Ask the compiler

Build for the PolyASM target with the toolchain the repository
[README](../../../README.md) links as `polyasm-stage1`:

```bash
cargo +polyasm-stage1 check --target polyasm-unknown-unknown
```

`cargo check` is enough for `require_always` and `require_not_always`: their
bound is answered during type checking, from a conservative HIR pre-proof.
`cargo build` additionally revalidates every code-generation instance against
normalized MIR, and it is the only command that decides a `require_statement`
marker.

A discharged proof is silent, exactly as `assert_send::<Message>()` is silent:

```text
    Checking polyasm-format v0.0.0 (/…/contrib/polyasm-format)
    Checking polyasm v0.0.0 (/…/contrib/polyasm)
    Checking polyasm-foo-proof v0.0.0 (/…/polyasm-foo-proof)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 1.54s
```

That silence is the answer: `foo` is `Always<EBPF, arch::Ebpf>`.

## 3. Read a rejection

Give `foo` a floating-point result and the same command answers instead:

```text
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` for `fn() -> f32 {foo}`
  --> src/lib.rs:35:40
   |
35 |     require_always::<EBPF, arch::Ebpf, _>(foo);
   |                                        ^ this code does not satisfy the requested PolyASM property
   |
note: PolyASM compiler proof rejected this callable: floating-point values are not admitted by the eBPF/XDP/P4 integer subset
  --> src/lib.rs:30:1
   |
30 | pub fn foo() -> f32 {
   | ^^^^^^^^^^^^^^^^^^^
   = help: the trait `Always<EBPF, Ebpf>` is not implemented for fn item `fn() -> f32 {foo}`
   = note: the compiler derives `Always` for each statement, closure, and function; inspect its source-located proof rejection instead of adding a manual implementation
note: required by a bound in `polyasm::property::__polytime_compiler_require_always`
```

Four parts, in the order that matters:

1. **The headline** names the property, the architecture, and the item type,
   so you always know which body was read. `arch::Ebpf` prints unqualified.
2. **The `note:`** is the part that teaches. It has its own span, anchored at
   the exact operation or declaration that disproved the property, and its
   text is one fixed reason string from the analyzer.
3. **The trailing `= note:`** is standing advice: derivation is automatic, so
   the repair is always to fix the rejected operation. Writing an
   implementation by hand — even a negative one — is refused by coherence with
   *explicit downstream impls for the compiler-derived PolyASM evidence traits
   are not permitted*.
4. **The closing bound note** names `__polytime_compiler_require_always`, the
   item `require_always` aliases. Nothing is wrong when you see the long name.

The [ineligible-function tutorial](ebpf-ineligible.md) takes this diagnostic
apart span by span and catalogues every reason string with its repair.

## 4. Two ways the answer can mislead you

### The build was not for the PolyASM target

`Always` is a compiler-owned auto trait only under
`target_abi = "polyasm"`. On any other target the `polyasm` crate falls back to
a plain trait over `CompilerEvidence`, which no function item implements, so
the *eligible* `foo` from section 1 is rejected too:

```text
error[E0277]: PolyASM cannot prove `Always<EBPF, Ebpf>` for `fn() -> u32 {foo}`
   --> src/lib.rs:35:40
    |
 35 |     require_always::<EBPF, arch::Ebpf, _>(foo);
    |                                        ^ this code does not satisfy the requested PolyASM property
    |
    = help: the trait `polyasm::property::CompilerEvidence<EBPF, Ebpf>` is not implemented for fn item `fn() -> u32 {foo}`
```

The headline is identical and the verdict is worthless. The tell is the
missing `note: PolyASM compiler proof rejected this callable:` line, which the
compiler emits only on a PolyASM target (`fn explain_rejection` returns
immediately otherwise). Read it as a rule:

> An `E0277` **with** that `note:` is a verdict about your body. One **without**
> it is a verdict about your command line — add
> `--target polyasm-unknown-unknown`.

### The proof went quiet

`require_always` and `require_not_always` are answered during type checking,
and type checking reads every body in the crate, so their obligations fail
even inside a function nothing calls. `require_statement` is decided only
after monomorphization, which visits only code that is actually generated: a
statement marker inside an unreachable function is never reached and the build
succeeds.

Only `require_statement` can go quiet like that, and it is the one way a
PolyASM proof silently stops being a proof — so keep it on a path from the
module entry.

## 5. Ask for a property the architecture can answer

Naming the wrong architecture is rejected before the body is even read, with
*the requested property is not supported by this architecture*. The accepted
sets are `fn accepts` in
`3rd/contrib/rust/compiler/rustc_trait_selection/src/traits/select/polyasm.rs`:

| Architecture | Properties it accepts |
| --- | --- |
| `arch::Ebpf` | `EBPF`, `LinuxSafe`, `StaticClock`, `StaticMemory`, `StaticMemoryUpper` |
| `arch::Xdp` | `XDP`, `LinuxSafe`, `StaticClock`, `StaticMemory`, `StaticMemoryUpper` |
| `arch::Polyasm` (`arch::Current` on this target) | every property |

So `require_always::<Wasm, arch::Ebpf, _>(foo)` is a question about your
spelling, not about `foo`.

## 6. Pin the negative answer too

Rust gives you no marker that *asserts* `!Send`; a failed `assert_send` is all
you get, and it does not distinguish "definitely not" from "could not tell".
PolyASM issues real negative evidence, so its verdict has three states, not
two:

| Marker | Bound it carries | Succeeds when |
| --- | --- | --- |
| `require_always::<P, Arch, _>(f)` | `F: Always<P, Arch>` | the body is proven |
| `require_not_always::<P, Arch, _>(f)` | `F: NotAlways<P, Arch>` | the body is concretely **disproved** |
| `require_statement::<P, Arch, _>(e)` | none on the value type | that one expression range is proven |

A body that is merely *inconclusive* satisfies neither marker: "the positive
proof failed" is not the same claim as "the negative proof holds". Asking for
the negative proof of an eligible body is itself an error, with *the
normalized callable body satisfies the requested property, so negative
evidence would be unsound*. Recording an intentional rejection with
`require_not_always` is therefore a real assertion, and it is how
[`contrib/polyasm-cargo-example/src/lib.rs`](../../polyasm-cargo-example/src/lib.rs)
freezes the ineligible half of its offload matrix.

## 7. What the answer buys you

| Compile-time evidence | Where the code can then run |
| --- | --- |
| `Always<LinuxSafe, arch::Ebpf>` | The Linux verifier and JIT, once the loader permits it and the verifier accepts the emitted object |
| `Always<EBPF, arch::Ebpf>` but `NotAlways<LinuxSafe, arch::Ebpf>` | PolyASM's own user-space eBPF machine — no external eBPF runtime, no separate process |
| `NotAlways<EBPF, arch::Ebpf>` | The fixed-memory portable lane: internal Wasm for admitted graph regions, otherwise the retained linked portable image |

Read the table as legality, not readiness. An `Always` result proves that the
body *may* run on that lane; it says nothing about whether the runtime is
present, whether the region was prepared, or how fast it is. `polytime`
retains the legal candidates and only measured telemetry can promote one of
them; see [Cloud-native placement](../README.md#cloud-native-placement).

A rejection never fabricates a weaker eBPF program and never removes a Wasm
memory guard. Guard removal is a separate, per-access
`Always<StaticMemory, arch::Wasm32>` decision.

## 8. Two eBPF lanes, two ABIs

The kernel lane keeps Linux's parameter-free program contract, and every
access must stay inside the verifier-owned 512-byte stack frame
(`contrib/polytime-compiler/src/capability/analyzer.rs`).

The user-space lane is PolyASM's own machine and has a closed scalar ABI
(`contrib/polytime-compiler/src/emit/ebpf_abi.rs`): zero to eight integer
parameters in `r1..=r8`, `r9` reserved for emitter temporaries, `r10` the
frame pointer, and zero or one integer result in `r0`. Rust `bool` and narrow
integer arguments are already widened to `I32`/`U32` by the compiler-owned
domain ABI, so the bytecode carries no separate Boolean wire type. A float in
the signature, an excess arity, and a region whose leading registers do not
match its own parameter list each raise their own fail-closed error
(`UnsupportedEbpfAbiType`, `UnsupportedEbpfArity`, `OpenEbpfRegion`).

That ABI belongs to bytecode regions, not to Rust source. At the source level
`Always<EBPF, arch::Ebpf>` still requires a parameter-free function item; a
function that takes arguments can only claim eligibility for one of its
statements, with `require_statement`.

## 9. Ask the bytecode the same question

The compiler writes its verdict into the `.poly` module, so you can confirm it
again without recompiling. `polytime plan` prints one block per function:

```bash
./target/debug/polytime plan \
    target/polyasm-unknown-unknown/debug/polyasm_foo_proof.poly \
    | grep -A 1 '3foo$'
```

```text
function: index=7 name=_RNvCs5YbSwNAFlIV_17polyasm_foo_proof3foo
  proofs: Wasm Rust EBPF XDP StaticMemory StaticMemoryUpper LinuxSafe Native LLVMBridge
```

`EBPF` in that list is the fact the silent build reported; `LinuxSafe` beside
it is the stronger kernel verdict the compiler derived for the same body
without being asked. Names are v0-mangled symbols whose embedded crate hash changes from
build to build, which is why the `grep` above matches the source name as a
suffix instead of the whole symbol. Capabilities always print in one fixed
order — `Wasm`, `Rust`,
`EBPF`, `XDP`, `Verilog`, `StaticMemory`, `StaticMemoryUpper`, `LinuxSafe`,
`StaticClock`, `Accelerator`, `Native`, `CUDA`, `DPA`, `PTX`, `P4`,
`LLVMBridge` — and only the proven ones appear. Dropping the `-A 1` shows the
per-scope `scopes:` block and any `rejection=` line, which carries the
bytecode-level reason and the debug source location.

When the module *entry* proves `EBPF` and then `LinuxSafe`, the same bytes
become a kernel-loadable object:

```bash
./target/debug/polytime emit \
    target/polyasm-unknown-unknown/debug/polyasm_foo_proof.poly \
    --target ebpf
```

That writes `polyasm_foo_proof.bpf` beside the module unless `-o` says
otherwise. `emit` is strict about the entry alone, and fails closed with its
own dedicated block
([`contrib/polytime-cli/src/diagnostic.rs`](../../polytime-cli/src/diagnostic.rs))
when the entry is not eligible, even if the module is full of functions that
are.

## 10. Where the rules live

Every reason string quoted by these tutorials is a literal in one of these
files. Check the source before trusting a paraphrase, including this page.

| What you want to check | File |
| --- | --- |
| Every reason string, and whether an operation disproves a property or only defers it | `3rd/contrib/rust/compiler/rustc_trait_selection/src/traits/select/polyasm.rs` |
| Which properties an architecture accepts at all | the same file, `fn accepts` |
| Why a non-PolyASM target never prints the rejection note | the same file, `fn explain_rejection` |
| The statement marker and post-monomorphization diagnostics | `3rd/contrib/rust/compiler/rustc_monomorphize/src/mono_checks/polyasm.rs` |
| The `note: PolyASM compiler proof rejected this callable:` line | `3rd/contrib/rust/compiler/rustc_trait_selection/src/error_reporting/traits/fulfillment_errors.rs` |
| The rendered diagnostic, checked span by span | `3rd/contrib/rust/tests/ui/polyasm/` |
| A whole file of proofs that must keep discharging | `3rd/contrib/rust/tests/ui/polyasm/always-direct-pass.rs` |
| The same diagnostic through ordinary Cargo | `contrib/polytime-cli/tests/cargo_recovery/endian_diagnostics.rs` |
| The bytecode-level rejection printed by `polytime` | `contrib/polytime-cli/src/diagnostic.rs` |

## 11. Independent conformance boundary

The user-space machine calls no libbpf, rbpf, uBPF, bpftime, Wasmtime,
external eBPF runtime, or process, and has no direct libc source path.
Cranelift is the mandated compile-time backend, not a user-space execution
engine.

Its ISA suite embeds all 313 raw programs from the pinned upstream
[`bpf_conformance` positive directory at commit
`5ec6ba9e02fcecb568e617855578710d1fedad87`](https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests)
and all 60 negative cases, of which 45 are raw programs. An offline regression
binds the commit, the subtree IDs, and every source path to its upstream blob
ID and byte length before comparing inventories by case ID and content digest.
A second network-free regression compiles that commit's own `bpf_assembler`
and `bpf_test_parser`, reconstructs every positive program, memory image, and
expected result, and requires byte-for-byte equality across all 313 rows
(`contrib/polytime-runtime/src/ebpf/conformance.rs`).

Each negative case is reproduced at its actual boundary rather than being
called a verifier failure: the production machine rejects the representable
invalid bytes or detects the mismatch, the embedded parser handles the
source-only errors, and the privileged Linux test sends the 48
kernel-representable rejection cases through `BPF_PROG_LOAD`. Kernel loading
is a separate test from internal user-space ISA conformance, and only a
successful privileged run is kernel evidence.

## Where to go next

- [Prove a function eBPF-eligible](ebpf-eligible.md) — the complete starter
  package, the rules a body must satisfy, the local raw-pointer proof, and the
  kernel/user-space split.
- [Read an eBPF rejection and fix it](ebpf-ineligible.md) — the three compiler
  diagnostics, every rejection reason, and four worked repairs.
