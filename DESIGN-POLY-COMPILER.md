# PolyASM compiler design

Scope: `3rd/contrib/rust/compiler/**`, the `core::polyasm` module and the
`3rd/contrib/<crate>` byte-order overrides it forces (sections 1-5), plus
`contrib/polyasm-compiler/src/**` (section 6). What is not here is removed.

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
  storing one, so `[u32; 4]` as `[u8; 16]` reinterprets as one `u32` does.
- **Where it runs.** A constant is decided while its MIR is built, a function
  after monomorphization (`mono_checks/polyasm.rs::check_endian`), once no
  generic parameter hides a wide value as bytes: the timing of `Send`/`Sync`.
- **Sysroot exemption.** `is_polyasm_sysroot_crate` exempts `core`, `alloc` and
  `compiler_builtins`: names and lang items are forgeable, so source or artifact
  provenance must agree; an uninstalled dependency is exempt on the item alone.
- **Analysis.** A pre-scan skips a body with no cast, union read, call naming a
  byte-order-sensitive `core` operation, or call landing an address in a
  destination of the opposite category. Otherwise a taint fixed point marks by
  `Local` the byte pointers the guest itself reinterpreted, truncated at
  `MAX_TRACKED_PROJECTION`; disagreeing widths make a pointer argument none.
- **Explicit designation.** `core::polyasm` holds the only sanctioned byte
  views, `little_endian_` prefixing `bytes`, `bytes_mut`, `value`, `values`,
  `pointer`, `pointer_mut`, `transmute`; a copy-free view, calling one names it;
  each `3rd/contrib/<crate>` override BLAME.md lists names one or is gone.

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
  conservative HIR proof, never querying MIR while an owner is type checked.
- **Revalidation and the inlining bar.** `mono_checks/polyasm.rs` re-checks
  every concrete instance against normalized MIR, with parent and supertrait
  evidence, so `F: Always<..>` is as strict as a marker, walking the callee
  graph into dependency crates, so `should_encode_mir` encodes every body here.
  A marker's callable is a proof subject and offload boundary, so
  `polyasm_evidence_def_ids` collects them from HIR through forwarded generics;
  MIR inlining refuses it, any marker, `#[inline(always)]` too, and the sysroot
  byte-order helper trusted whole. A cast without an address is closed.
- **Diagnostics.** Failure is a dedicated message, not `E0277`:
  `#[diagnostic::on_unimplemented]` gives headline and label and
  `explain_rejection` a `span_note` at the rejected operation and reason;
  scopes, `NotAlways` and static-clock evidence each differ.
- **Static clock.** `Always<StaticClock, Board>` carries an exact cycle count,
  and comparing two such callables is decided at compile time (rule 17). Being
  proven is not being executed: `polyasm_offload_roots` hands codegen the
  selected callable alone and a clock binding none, so the rejected one is
  proven, reported and absent from the artifact. Nor is a marker body lowered;
  the backend writes its own decision at the call site, a schedule as a constant
  pair and a statement as a copy.

## 4. Cranelift backend

`rustc_codegen_cranelift/src/driver/polyasm/**`. Cranelift is the only
generator; a `cranelift -> LLVM` bridge serves second-tier targets.
`lowering.rs`, `domain.rs` and `domain/` map Cranelift's ABI, linkage and
relocation vocabulary onto the wire's, an unrepresentable one fatal, and build
the graph and provenance from it, admitting a function to eBPF/Verilog.
`pulley/compile.rs` decides every type a finished body names — signature,
`SigRef`s, values — before selection, so no `.poly` names a `VReg`. A contract
admits a scalar signature, MIR decides it, an unlowerable body recording one.

- **`pulley/`, `merge.rs`** — the `.poly` instruction image: functions, data,
  relocations, ABI contracts, `image.rs` merging per-CGU images. A declaration
  reserves a name without storage, taking no mutability or thread-locality but
  the definition's; only two real definitions can disagree, and collapse only as
  CGU-private copies of one compiler instance, or with identical contents and a
  `Preemptible` or private side. Two exports never collapse.
- **`proof.rs`** — builds the numeric work-lifecycle table, using no hash at all
  beyond `polyasm-format`'s `work::compiler_id`, rejecting a collision. Export
  names are compiler input, never reaching the runtime. A guest's
  `manifest-ptr`/`manifest-len` accessors are ordinary `extern "C"` functions,
  so are not const-evaluated; the compiler reads the constant from their built
  MIR, taking an optional terminal NUL, rejecting an interior one.
- **`object.rs`, `object/`, `link.rs`, `debug.rs`** — `POBJ` is the
  compiler-private relocatable object inside rlibs; `object/link.rs` prunes for
  reachability and assembles the image over dense indexes. An executable
  requires an entry: the crate-root `fn polyasm_entry`, never a shim on its
  `DefId`, else the ordinary Rust entry, while a guest library records the
  absent-entry index; section 5 closes the rest. `link.rs` sends the local
  object, any allocator object and every `POBJ` rlib member to `object::link`,
  whose image is written out; an rlib carrying none names an incomplete sysroot,
  other crate types keep archive linkage. `debug.rs` recovers Rust source,
  variable names included, in debug profiles. ## 5. Pulley atomics and the
  closed symbol set

LANG rule 12 makes atomics unconditional: the `.poly` encoding always names them
and the backend always emits them, with no feature gate, no configuration that
removes one and no non-atomic fallback.

- **One table.** Upstream Pulley carries no atomic and no fence, so PolyASM owns
  the 99 extended opcodes at `323..=421`, stable data in
  `contrib/polyasm-format`, enumerated by the support-crate design and decoded
  by `polyasm-runtime`; the backend keeps none of its own, so emitter and
  executor cannot disagree, and it emits the `220` escape byte, a little-endian
  `u16` number, then the operands. Byte order is opcode identity (rule 27) — no
  endian field, no mode register, no native variant — resolved before the opcode
  is picked, so omission cannot encode an unnamed order.
- **Operands and semantics.** Pulley's memory shape is kept: value register
  first for a load and last for a store, an `AddrO32` of base register and
  signed 32-bit displacement, a destination and source for a CAS or
  read-modify-write, a zero-extending load and so no signed pair. Every atomic
  is sequentially consistent, strengthening a weaker Rust order; widths are 1,
  2, 4 and 8 bytes under a published maximum of 64, a wider one rejected; bounds
  and alignment are the executor's.

`sym::atomic_*` lowers to the five Cranelift shapes `pulley32` cannot select, so
`driver/polyasm/pulley/atomic/` rewrites each into a closed helper call, and
`object/link.rs` closes every reachable bodyless record; the arms below are
complete. Six sites issue an `Import` — `import_function`, `lib_call`, the entry
wrapper, `codegen_panic_inner`, the allocator wrapper, inline assembly — and the
`wasm_import_module` map decides first and alone which is a host call — the only
undefined symbol final linkage accepts. That map names one, marks its sites and
force-mangles it, so no definition collides, and the audit name is the import
pair joined by `::`, less `env`.

- **Intrinsics, pointers, vtables.** `codegen_terminator_call` dispatches
  `InstanceKind::Intrinsic` into `codegen_intrinsic_call` before import: a
  fallback body is the collector's item, a must-be-overridden one a `span_bug`,
  an `llvm.*` one a panic. `sig_for_fn_def_coercion` and
  `expect_resolve_for_vtable` keep a reified pointer and a vtable entry from
  naming one, but either may name an addressless host call, so a bodyless
  non-host target, a host-call relocation on a defined record and a stray
  libcall are refused.
- **Helpers, markers and floats.** A helper emitted by C name owns no mono item:
  the four memory helpers are rebound to closed `__polyasm_internal_*` bodies,
  the atomic helpers declared local, every other name one `compiler_builtins`
  supplies; a marker owns none, so `pulley/compile.rs` drops all seven and
  refuses a survivor at build. Both float widths are unreliable, so
  `compiler_builtins` defines no `f16`/`f128` helper and whole-program linkage
  decides after the map: a record whose ABI still spells the width names it, one
  the wasm32 return-area rewrite moved into a struct-return does not.
- **Weak, foreign, refused and dropped.** `get_clif_linkage` issues
  `Preemptible` only for a mono item: a weak function carries a body, a weak
  static is an unresolved data object, a foreign one stays `Import`. Naked
  functions and assembly are refused at image build; no unwind module, no JIT,
  no thread local. A shape `pulley32` cannot select would fall to another
  object, but rule 12 refuses the escape, condition shapes included, and names
  the miss, keeping a linkage that outranks `Import` in a merge, so it names a
  missing body, not a syscall.

## 6. `polyasm-compiler` — placement and re-emission

100 files, `#![no_std]` with `alloc` over `polyasm`, `polyasm-format`,
`wasm-direct-core` and `cranelift-codegen`; features `cranelift` and `std`,
neither default. It places and re-dialects a `.poly` it reads, writing none.

- **Model.** `lower` builds the `graph` CFG of typed virtual registers after
  `polyasm::verify`, refining that statement partition at every call and
  preserved range, publishing each retained block's program counter and binding
  a machine hint's loop bound to a latch alone, one under a header's visits;
  `normalize` drops only unreachable blocks and dead pure definitions; failure
  is a located `error`, not a panic; `target` ranks targets.
- **Proof.** `capability` proves the 16 `Capability` members conservatively:
  unproven is a located `Rejection`, proven is `Verified<C, A>` evidence bound
  to `polyasm::property`, and `MachineClockHint` per `InstructionClass` makes
  `StaticClock` exact.
- **Decision.** `cost` is rule 15's replaceable equation in exact integer
  nanoseconds, an opaque one offering no `additive` decomposition so a
  guest-wide optimum fails closed; `partition` cuts closed single-entry regions;
  `placement` stamps each plan with a `GlobalPlacementProof`: only
  `ExhaustiveFixedCharge` searches every activation subset over six
  `ExecutionLane`s under fixed limits; `telemetry`, `environment` and `feedback`
  are rule 13's protocol-neutral inlet, keyed by `ModuleDigest`.
- **Emission.** `bridge` verifies Cranelift IR into `ValidatedClif`; `native`
  and `elf` emit relocation-free aarch64, riscv64 or x86_64 in a deterministic
  ELF64 object; `emit` holds every non-`.poly` dialect — `wasm`, `ebpf` in
  kernel and user lanes, `verilog`, `rust` restoring debug `let` names, `llvm`,
  `accelerator` — each encoder over `CanonicalAotFunction` but `llvm` over
  `ValidatedClif`; `closed_calls` clones closed acyclic direct calls; the
  verification design gates `performance`'s RV32I ISS and RTL models.

No path described here is temporary or verification-only.
