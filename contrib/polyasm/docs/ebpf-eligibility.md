# eBPF placement index

`Always<EBPF, arch::Ebpf>` is a compiler-derived, method-free marker, exactly
like `Send` and `Sync`. You confirm it the same way you confirm `Send`: you do
not read the body and judge it yourself, you write the obligation down and let
rustc discharge it while it compiles.

This page is the index: where every rule lives and what the conformance
boundary is.
The [eligible-function tutorial](ebpf-eligible.md) goes deeper on the rules a
body must satisfy; the [ineligible-function tutorial](ebpf-ineligible.md)
takes a rejection apart span by span and repairs it.


## Where the rules live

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

## Independent conformance boundary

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
