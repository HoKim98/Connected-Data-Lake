# eBPF eligibility

PolyASM decides eBPF eligibility while it compiles, per function, per closure,
and per normalized statement. It is never a package-wide switch: one `.poly`
module can hold kernel eBPF, user-space eBPF, Verilog, and fixed-memory Wasm
regions at the same time.

Start with whichever tutorial matches what you have in front of you:

- [Prove a function eBPF-eligible](ebpf-eligible.md) — the rules a body must
  satisfy, how to check one named function with `require_always`, the local
  raw-pointer proof, and the kernel/user-space split.
- [Read an eBPF rejection and fix it](ebpf-ineligible.md) — the three
  diagnostics the compiler emits, every rejection reason, and four worked
  repairs whose before and after halves are both checked into this tree.

Both use the built-in `polyasm-unknown-unknown` Rust target. Neither needs a
source parser, a target JSON, a Cargo runner, or a `rustc-wrapper`.

## The three compile-time outcomes

| Compile-time evidence | Where the code can then run |
| --- | --- |
| `Always<LinuxSafe, arch::Ebpf>` | The Linux verifier and JIT, once the loader permits it and the verifier accepts the emitted object |
| `Always<EBPF, arch::Ebpf>` but `NotAlways<LinuxSafe, arch::Ebpf>` | PolyASM's own user-space eBPF machine — no external eBPF runtime, no separate process |
| `NotAlways<EBPF, arch::Ebpf>` | The fixed-memory portable lane: internal Wasm for admitted graph regions, otherwise the retained linked portable image |

Read the table as legality, not readiness. An `Always` result proves that the
body *may* run on that lane; it says nothing about whether the runtime is
present, whether the region was prepared, or how fast it is. `polytime` retains
the legal candidates and only measured telemetry can promote one of them; see
[Cloud-native placement](../README.md#cloud-native-placement).

A rejection never fabricates a weaker eBPF program and never removes a Wasm
memory guard. Guard removal is a separate, per-access
`Always<StaticMemory, arch::Wasm32>` decision.

## Two eBPF lanes, two ABIs

The kernel lane keeps Linux's parameter-free program contract, and every access
must stay inside the verifier-owned 512-byte stack frame
(`contrib/polyasm-compiler/src/capability/analyzer.rs`).

The user-space lane is PolyASM's own machine and has a closed scalar ABI
(`contrib/polyasm-compiler/src/emit/ebpf_abi.rs`): zero to eight integer
parameters in `r1..=r8`, `r9` reserved for emitter temporaries, `r10` the frame
pointer, and zero or one integer result in `r0`. Rust `bool` and narrow integer
arguments are already widened to `I32`/`U32` by the compiler-owned domain ABI,
so the bytecode carries no separate Boolean wire type. A float in the
signature, an excess arity, and a region whose leading registers do not match
its own parameter list each raise their own fail-closed error
(`UnsupportedEbpfAbiType`, `UnsupportedEbpfArity`, `OpenEbpfRegion`).

That ABI belongs to bytecode regions, not to Rust source. At the source level
`Always<EBPF, arch::Ebpf>` still requires a parameter-free function item; a
function that takes arguments can only claim eligibility for one of its
statements, with `require_statement`.

## Where the rules live

Every reason string quoted by the two tutorials is a literal in one of these
files. Check the source before trusting a paraphrase, including this page.

| What you want to check | File |
| --- | --- |
| Every reason string, and whether an operation disproves a property or only defers it | `3rd/contrib/rust/compiler/rustc_trait_selection/src/traits/select/polyasm.rs` |
| Which properties an architecture accepts at all | the same file, `fn accepts` |
| The statement marker and post-monomorphization diagnostics | `3rd/contrib/rust/compiler/rustc_monomorphize/src/mono_checks/polyasm.rs` |
| The `note: PolyASM compiler proof rejected this callable:` line | `3rd/contrib/rust/compiler/rustc_trait_selection/src/error_reporting/traits/fulfillment_errors.rs` |
| The rendered diagnostic, checked span by span | `3rd/contrib/rust/tests/ui/polyasm/` |
| The same diagnostic through ordinary Cargo | `contrib/polyasm-cli/tests/cargo_recovery/endian_diagnostics.rs` |
| The bytecode-level rejection printed by `polytime` | `contrib/polyasm-cli/src/diagnostic.rs` |

## Independent conformance boundary

The user-space machine calls no libbpf, rbpf, uBPF, bpftime, Wasmtime, external
eBPF runtime, or process, and has no direct libc source path. Cranelift is the
mandated compile-time backend, not a user-space execution engine.

Its ISA suite embeds all 313 raw programs from the pinned upstream
[`bpf_conformance` positive directory at commit
`5ec6ba9e02fcecb568e617855578710d1fedad87`](https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests)
and all 60 negative cases, of which 45 are raw programs. An offline regression
binds the commit, the subtree IDs, and every source path to its upstream blob
ID and byte length before comparing inventories by case ID and content digest.
A second network-free regression compiles that commit's own `bpf_assembler` and
`bpf_test_parser`, reconstructs every positive program, memory image, and
expected result, and requires byte-for-byte equality across all 313 rows
(`contrib/polyasm-runtime/tests/ebpf/conformance.rs`).

Each negative case is reproduced at its actual boundary rather than being
called a verifier failure: the production machine rejects the representable
invalid bytes or detects the mismatch, the embedded parser handles the
source-only errors, and the privileged Linux test sends the 48
kernel-representable rejection cases through `BPF_PROG_LOAD`. Kernel loading is
a separate test from internal user-space ISA conformance, and only a successful
privileged run is kernel evidence.
