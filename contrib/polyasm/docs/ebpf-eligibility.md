# eBPF eligibility

PolyASM derives eBPF eligibility for each function, closure, and normalized
statement. Eligibility is not a package-wide switch: one `.poly` module can
retain kernel eBPF, user-space eBPF, Verilog, and fixed-memory Wasm regions at
the same time.

Read the two tutorials independently:

- [Eligible functions](ebpf-eligible.md) starts with a function that proves
  `Always<EBPF, arch::Ebpf>` and explains the stricter Linux-kernel proof.
- [Ineligible functions](ebpf-ineligible.md) deliberately fails one proof,
  reads the dedicated compiler diagnostic, records negative evidence, and
  distinguishes internal Wasm from a retained linked portable image.

Both tutorials use the built-in `polyasm-unknown-unknown` Rust target. They do
not invoke a source parser, target JSON, Cargo runner, or `rustc-wrapper`.

## The three compile-time outcomes

| Compile-time evidence | Eligible execution candidate |
| --- | --- |
| `Always<LinuxSafe, arch::Ebpf>` | Linux verifier and JIT, subject to loader permission, verifier acceptance, and exact timing evidence |
| `Always<EBPF, arch::Ebpf>` but `NotAlways<LinuxSafe, arch::Ebpf>` | PolyASM's internally implemented user-space eBPF machine, with no external eBPF execution runtime or process and no direct libc source path, subject to exact timing evidence |
| `NotAlways<EBPF, arch::Ebpf>` | Fixed-memory portable lane: internal Wasm for admitted graph regions, otherwise the retained linked portable image |

An `Always` result proves legality, not readiness, execution, or speed.
`polytime` retains the legal candidates and evaluates only non-reference
candidates carrying all three exact positive observations:
`polyasm_execution_setup_ns` for the host-bound activation,
`polyasm_region_preparation_ns` for each reached region, and
`polyasm_region_execution_ns_per_visit` for each visit. The activation identity
contains target, lane, optional device, runtime generation, any required runtime
fingerprint, transport, and host; both region metrics add the exact artifact,
function/block, and workload. Production samples require generation 2 or newer,
nonzero canonical host/artifact digests and any required fingerprint, positive
queries, and a unique greatest sequence. A duplicate or invalid newest value,
partial tuple, or identity mismatch fails closed. Without a complete exact set,
the guest runs the reference internal-Wasm `PortableBootstrap` with
`optimal=false` and
`paper=None`; the generation-1 paper values remain `reference_only` and cannot
select an ordinary region. A complete set establishes `optimal=true` only within
the supplied metric snapshot, not current physical speed. A rejection never
fabricates a weaker eBPF program and never removes a Wasm memory guard. Guard
removal is a separate per-access `Always<StaticMemory, arch::Wasm32>` decision.

The internally implemented user-space lane has a closed scalar ABI: zero to eight
integer or compiler-extended Boolean parameters occupy `r1..r8`, and zero or
one integer result occupies `r0`. Float signatures, excess arity, or a region
whose input/output map does not exactly close its signature receive distinct
fail-closed errors. Linux eBPF and XDP keep their separate parameter-free kernel
ABI.

## Independent conformance boundary

The production user-space machine invokes no libbpf, rbpf, uBPF, bpftime,
Wasmtime, external eBPF execution runtime, or process. It has no direct libc
source path; hosted allocator calls remain isolated inside `wasm-direct-core`.
Cranelift is the mandated compile-time backend, not a user-space eBPF execution
engine. Its ISA suite embeds all 313 raw programs from the pinned upstream
[`bpf_conformance` positive directory at commit
`5ec6ba9e02fcecb568e617855578710d1fedad87`](https://github.com/Alan-Jowett/bpf_conformance/tree/5ec6ba9e02fcecb568e617855578710d1fedad87/tests),
whose own documentation treats Linux as the authoritative implementation. The
offline regression binds that commit, the positive and negative subtree IDs,
and every source path to its upstream blob ID and byte length before comparing
the complete embedded inventories by exact case ID and content digest. A
second, network-free import regression expands the pinned upstream `.data`
sources and compiles that commit's own `bpf_assembler` and `bpf_test_parser`.
It independently reconstructs every positive program, memory image, and
expected result and requires byte-for-byte equality with all 313 executable
rows. It likewise binds all 45 raw negative programs and all 15 source-level
negative outcomes to the original files. The negative set therefore has 60
`.data` cases: 45 raw non-zero-unused-field programs,
two empty programs, eleven assembler/data errors, one verifier rejection, and
one deliberate result mismatch. PolyASM reproduces each at its actual boundary
instead of calling all 60 verifier failures. The internal production
machine rejects all representable invalid bytes or detects the mismatch; the
embedded conformance parser checks the eleven source-only errors. The
privileged Linux test sends all 48 kernel-representable rejection cases through
`BPF_PROG_LOAD`. Source-only syntax errors and the intentional result mismatch
cannot truthfully be presented to the kernel verifier as rejection cases.

The privileged repository gate is designed to send emitted socket-filter and
XDP objects through the real Linux verifier and enabled kernel JIT. Only a
successful privileged run is kernel evidence. Kernel loading is a separate test
from internal user-space ISA conformance; one cannot stand in for the other.
