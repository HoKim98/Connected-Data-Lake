# PolyASM compiler design

Scope: `3rd/contrib/rust/compiler/**`, the `core::polyasm` module and the
`3rd/contrib/<crate>` byte-order overrides it forces (sections 1-5), plus
`contrib/polytime-compiler/src/**` (section 6). What is not here is removed.

## 1. Target

- `polyasm-unknown-unknown` (`spec/targets/polyasm_unknown_unknown.rs`): 32-bit
  pointers, `Arch::Wasm32`, `CfgAbi::Polyasm`, no thread locals, no dynamic
  linking, a `no_std` sysroot of `core`, `alloc` and `compiler_builtins`.
  Artifacts take `.poly`, linked by the Cranelift backend itself, never an
  external linker or LLVM; no shell wrapper, cargo runner or target JSON exists.
  It publishes **no** `target_endian`, so no program reads a native byte order
  and build scripts must tolerate its absence.
- **Session gate.** `is_polyasm_target` is the built-in tuple *and*
  `CfgAbi::Polyasm`, not an ABI string a target JSON may spell. Under it a
  non-Cranelift backend, `-Cprefer-dynamic`, `-Znext-solver=globally` and global
  assembly are refused, `cdylib` implies no dynamic linking, and
  `getrandom_backend` is only ever `custom`, so a `--cfg` forging it or
  `target_endian` is fatal, not a lint.

## 2. Byte-order rule

`rustc_mir_transform/src/polyasm_endian.rs` rejects any reinterpretation between
a wide value and its bytes unless the source names little or big endian.

- **Wide value.** A scalar over one byte, a SIMD vector of them, or an aggregate
  storing one, so `[u32; 4]` as `[u8; 16]` reinterprets as one `u32` does; opaque ABI checks require an exclusive proven byte/wide pair, while addresses use pointee taint and explicit casts.
- **Where it runs.** A constant is decided while its MIR is built, a function
  after monomorphization (`mono_checks/polyasm.rs::check_endian`), once no
  generic parameter hides a wide value as bytes: the timing of `Send`/`Sync`.
- **Sysroot exemption.** `is_polyasm_sysroot_crate` exempts `core`, `alloc` and
  `compiler_builtins`: names and lang items are forgeable, so source or artifact
  provenance must agree; an uninstalled dependency is exempt on the item alone.
- **Analysis.** A pre-scan skips bodies lacking a cast, union read, sensitive call, or
  opposite-category address result. A bounded place fixed point retains cast
  provenance. Coercions and same-category pointees carry it; exact typed round
  trips clear observation taint; two-address subtraction is a distance.
  Reads, value stores, opaque calls and observers reject it; nonunion flag RMW does not.
- **Explicit designation.** `core::polyasm` owns sanctioned `little_endian_`
  byte views and ordered scalar `transmute`; the MIR collector lowers F32/U32 four-byte helper pairs through one typed carrier reinterpret before byte assembly. Distinct little/big opcodes preserve all bits and order identity, never Move/native order. Public verification admits only F32/U32 and F64/U64 both ways; graph, Cranelift, Rust and Wasm (`0xbc..=0xbf`) retain it. Each `3rd/contrib/<crate>` override BLAME.md names one or is gone.

## 3. `Always` proofs

`Always<Property, Architecture>` is a method-free auto trait declared in
`contrib/polyasm`, known through the lang items in `rustc_hir`. Rust forbids a
generic auto trait, so `ast_validation` exempts `polyasm_always` from
`deny_generic_params` and `dyn_compatibility` accepts its longer argument list;
supertraits, where clauses, items and any downstream `impl` of it or the three
evidence traits stay refused.

- **Derivation and selection.** The backend derives the trait for every
  function, closure and normalized statement, with no manual architecture
  assertion helper, and `traits/select/polyasm.rs` answers the obligation from a
  conservative HIR proof, never querying MIR while an owner is type checked; typed reinterprets prove only Wasm, static memory and the Float-class clock.
- **Revalidation and the inlining bar.** `mono_checks/polyasm.rs` re-checks
  every concrete instance against normalized MIR, with parent and supertrait
  evidence, so `F: Always<..>` is as strict as a marker, walking the callee
  graph into dependency crates, so `should_encode_mir` encodes every body here.
  A marker's callable is a proof subject and offload boundary, so
  `polyasm_evidence_def_ids` collects them from HIR through forwarded generics;
  MIR inlining refuses it, any marker, `#[inline(always)]` too, and the entire
  sysroot byte-order helper.
- **Diagnostics.** Failure is a dedicated message, not `E0277`; the headline,
  label, rejected operation and reason distinguish scopes, `NotAlways` and clocks.
- **Tick choice.** `runtime_tick_cmp`/`invoke_runtime_faster` consume observed
  schedules; const comparators and static markers require `Always<StaticClock, Arch>` and emit only the faster call, while crossed `Current` profiles fail compilation.
- **FPGA target ABI.** One registry gives Zynq-7000/100 MHz
  `[1,1,5,1,2,4,1,3]`/serialized, Alveo U250/250 MHz
  `[1,1,6,1,2,3,1,3]`/`ram_style="block"` and Agilex/300 MHz
  `[1,1,7,1,3,3,1,4]`/`ramstyle="M20K"`: a distinct target, timing table and
  vendor atomic unit each, all eight timings nonzero, atomic mandatory.
  `Always<StaticClock, Board>`, lookup, scheduling and emission derive from it;
  every unit carries atomic RTL whose attribute binds it back to one board.

## 4. Cranelift backend

`rustc_codegen_cranelift/src/driver/polyasm/**`. Cranelift is the only
generator; a `cranelift -> LLVM` bridge serves second-tier targets.
`lowering.rs`, `domain.rs` and `domain/` map Cranelift's ABI, linkage and
relocation vocabulary onto the wire's, an unrepresentable one fatal, and build
the graph and provenance from it, admitting a function to eBPF/Verilog.
`interchange/compile.rs` keeps Cranelift interchange compiler-private and decides every type a finished body names — signature,
`SigRef`s, values — before selection, so no `.poly` names a `VReg`; `interchange/module/instruction.rs` exactly pair-lowers `i128` popcount into two `i64` counts before selection.

- **`interchange/`, `merge.rs`** — POBJ v9's Cranelift-private image lives only behind hidden `compiler_private`; final link alone frames named opcode/operand records, maps ordinary operand anchors and Cranelift's instruction-start host-call anchor to its one-byte ID, then closes syscall ABI. Public/runtime code cannot consume that image. A declaration
  reserves a name without storage, taking no mutability or thread-locality but
  the definition's; only two real definitions can disagree, and collapse only as
  CGU-private copies of one compiler instance, or with identical contents and a
  `Preemptible` or private side.
- **`proof.rs`** — builds the numeric work-lifecycle table, using no hash at all
  beyond `polyasm-format`'s `work::compiler_id`, rejecting a collision. Export
  names are compiler input, never reaching the runtime. A guest's
  `manifest-ptr`/`manifest-len` accessors are ordinary `extern "C"` functions,
  so are not const-evaluated; the compiler reads their built MIR constants.
  It accepts optional terminal NULs, rejects interior ones, and emits one for non-empty manifests.
- **`object.rs`, `object/`, `link.rs`, `debug.rs`** — private rlib `POBJ` v9
  flags carry `Unknown` declarations and exact `Function`/`Closure` callable
  `MonoItem` kinds, including constructors and synthetic coroutines; others fail.
  CGU/cross-crate merges refine `Unknown`, reject conflicts and fill `FunctionContract`.
  A semantic graph uses only its retained interchange body; discarded compiler
  copies are never remapped or mixed. Pruned valid calls make the whole sidecar
  opaque; malformed references fail. After fallback materialization, exact
  semantic-callee ABI mismatches transitively demote callers. Missing graphs
  derive roots from contracts; lowering rejects ambiguous, defaults absent roots.

  `object/link.rs` prunes reachability and assigns dense indexes; `link.rs`
  submits local, allocator and dependency `POBJ`s, rejecting an incomplete sysroot.
  Programs require crate-root `polyasm_entry` or Rust entry; only a Work library records the absent-entry sentinel, bound to its verified lifecycle section. An entryless, Work-less `cdylib` requested beside an `rlib` publishes only that rlib companion; a standalone `cdylib` stays invalid.
## 5. Interchange atomics and the closed symbol set

LANG rule 12 makes atomics unconditional: the `.poly` encoding always names them
and the backend always emits them, with no feature gate, no configuration that
removes one and no non-atomic fallback.

- **One table.** The upstream instruction set carries no atomic and no fence, so PolyASM owns
  the 99 extended opcodes at `323..=421`, stable data in
  `contrib/polyasm-format`, enumerated by the support-crate design and decoded
  by `polytime-runtime`; the backend keeps none of its own, so emitter and
  executor cannot disagree, and it emits the `220` escape byte, a little-endian
  `u16` number, then the operands. Byte order is opcode identity (rule 27) — no
  endian field, no mode register, no native variant — resolved before the opcode
  is picked, so omission cannot encode an unnamed order.
- **Operands and semantics.** The upstream memory shape is kept: value register
  first for a load and last for a store, an `AddrO32` of base register and
  signed 32-bit displacement, a destination and source for a CAS or
  read-modify-write, a zero-extending load and so no signed pair. Every atomic
  is sequentially consistent, strengthening a weaker Rust order; widths are 1,
  2, 4 and 8 bytes under a published maximum of 64, a wider one rejected; bounds
  and alignment are the executor's.

`sym::atomic_*` lowers to the five Cranelift shapes the interchange backend cannot select, so
`driver/polyasm/interchange/atomic/` rewrites each into a closed helper call, and
`object/link.rs` closes every reachable bodyless record; the arms below are
complete. Six sites issue an `Import` — `import_function`, `lib_call`, the entry
wrapper, `codegen_panic_inner`, the allocator wrapper, inline assembly — and the
`wasm_import_module` map decides first and alone which is a host call — the only
undefined symbol final linkage accepts. That map names one, marks its sites and
force-mangles it, so no definition collides, and the audit name is the import
pair joined by `::`, less `env`; the closed table fixes socket-stream accept ID 50
as `[ret:i32, fd:i32] -> i32`, then unchanged hello-world bind, connect and listen as IDs 51–53 with `[ret:i32, address:i64] -> i32` or `[ret:i32, fd:i32, backlog:i32] -> i32`; public/private ABI matching is exact.

- **Intrinsics, pointers, vtables.** `codegen_terminator_call` dispatches
  `InstanceKind::Intrinsic` into `codegen_intrinsic_call` before import: a
  fallback body is the collector's item, a must-be-overridden one a `span_bug`,
  an `llvm.*` one a panic. `sig_for_fn_def_coercion` and
  `expect_resolve_for_vtable` keep a reified pointer and a vtable entry from
  naming one, but either may name an addressless host call, so a bodyless
  non-host target, a host-call relocation on a defined record and a stray
  libcall are refused.
- **Helpers, markers and floats.** Four C memory helpers are closed
  `__polyasm_internal_*` bodies. Nonempty copy/move use eight hoisted-base word
  pairs per 64 bytes, then one word and 0–7 bytes; direction preserves overlap.
  Fill broadcasts its low byte once into the same 64/8/1 stores; compare stays
  bytewise; zero touches none. Atomics stay local; `compiler_builtins` supplies others;
  markers own none, so `interchange/compile.rs` drops all seven, refusing survivors.
  Unreliable float widths lack `f16`/`f128` helpers; after the map
  whole-program linkage names ABI widths, not wasm32 return-area structs.
- **Weak, foreign, refused and dropped.** Final linkage resolves `__heap_base`/`__heap_end`
  directly to the 16-byte-aligned static end and page-rounded fixed-memory end, emits no fictitious data record, and refuses input definitions. `get_clif_linkage` issues `Preemptible` only for a
  mono item: a weak function carries a body, another weak static is unresolved and a foreign one stays `Import`. Naked
  functions and assembly are refused at image build; no unwind module, no JIT,
  no thread local. A shape the interchange backend cannot select would fall to another
  object, but rule 12 refuses the escape, condition shapes included, and names
  the miss, keeping a linkage that outranks `Import` in a merge, so it names a
  missing body, not a syscall.

## 6. `polytime-compiler` — placement and re-emission

100 files, `#![no_std]` with `alloc` over `polyasm`, `polyasm-format`,
`wasm-direct-core` and `cranelift-codegen`; features `cranelift` and `std`, neither
default. It re-dialects `.poly`; source parsing is self-authored Rust, no generator.

- **Model and hints.** `graph` macros own atomic operators, their CLIF RMW map and both Wasm marker directions; `lower` builds the typed-register CFG after
  `polyasm::verify`, refining at calls and preserved ranges and publishing each
  retained block's PC. A static, predictable `machine` bound attaches only to a
  loop latch; it and a complete board `MachineClockHint` are both mandatory for
  exact `StaticClock`. A dynamic, predictable `compiler` hint annotates branch
  likelihood; a dynamic, unpredictable `runtime` hint carries the opaque
  `wrap fn` key into telemetry repricing. `normalize` removes only dead code.
- **Proof and repetition.** `capability` proves 16 members; macros own loop membership,
  board cycles, integer div/rem, signature widths and memory classes. Unproven is a located
  `Rejection`; proven is `Verified<C, A>`; failures never panic.
- **Decision.** Rule 15's replaceable exact-integer-nanosecond `cost` fails
  guest-wide optimum closed without `additive`; `partition` cuts closed regions.
  `placement` stamps `GlobalPlacementProof`; only `ExhaustiveFixedCharge`
  exhausts six-lane activation subsets, bounded at 16 ready activations, 65,536
  regions, 16 ready candidates/region and 4,194,304 state-candidate evaluations.
  One validated exact `(function, block, activation)` ordered index serves selection and evidence; rule 13's `collect_metrics` is the Prometheus/kprobe inlet; `OpenTelemetryRelay` only preserves normalized origins and defines no protocol;
  one macro rejects duplicate latest sequences; typed DRA class/slice/claim lifecycles prepare FPGA/DPU/GPU/CXL before cost placement; `ModuleId` names a module, host or runtime generation as a declared 128-byte NUL-padded ASCII value every wire carries verbatim, so two processes agree by naming one thing; nothing is derived from content, `NONE` authorizes nothing, and demand evidence publishes exact roots and region/visit totals, never a multiset digest.
- **Emission.** `bridge` verifies Cranelift IR into `ValidatedClif`; macros own targets/preferences, canonical tags/truth/group values, stack/immediate sources, CLIF type/zero maps, debug-policy modules, and shared native/eBPF ELF64 headers, symbols and sections; `native`
  and `elf` emit relocation-free aarch64, riscv64 or x86_64 objects; `emit` owns the eBPF ABI sibling and every non-`.poly` dialect — `wasm`, `ebpf` in
  kernel and user lanes, `verilog` rejecting subword atomics before sharing graph width bytes and one terminator registry, `rust` restoring scoped debug bindings through one structural path and using
  one closed scalar-spelling macro, `wasm` sharing one unsigned-storage macro, integer-carrier branch, float-reinterpret selection, big-byte loop and load/store opcode table, `ebpf` sharing one memory-flavor definition-error registry, one integer-class and one shift partition, `llvm` sharing one integer scalar/slot spelling registry, `accelerator` sharing one side-effect rejection pattern, one PTX shift partition and one no-float backend partition, with graph-owned relation symbols shared by Rust/accelerator, one signed-divisor registry shared by five checks and one integer-divisor immediate classifier shared by facts and both emitters — each encoder over
  `CanonicalAotFunction` but `llvm` over `ValidatedClif`; C/LLVM share one float-spelling table; `closed_calls` clones closed acyclic direct calls; `performance`
  owns the RV32I models, one RV32 shift-ALU registry, one FERIVer rate/percentage/interval registry, and the sole Linux benchmark-thread affinity API.

No path described here is temporary or verification-only.
