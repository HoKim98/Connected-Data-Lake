# PolyASM runtime design

Scope: every Rust file under `contrib/polytime-runtime/src/**`; anything not described here is removed from the implementation.

## 1. Shape

- `#![no_std]` over `polyasm`, `polyasm-format`, `polytime-compiler`, and
  `wasm-direct-core/alloc,foreign-lang-items`; final binaries own language items.
- Features `compiler`, `jit` (implies `compiler`, `pinned-memory`, Cranelift),
  `linux-kernel`, `pinned-memory`, `portable`, `std`. `jit`, `pinned-memory`
  and `linux.rs` need `polyasm_supported_host!`, else `compile_error!`.
- `Error` is `{ kind, function, pc }` over a closed `ErrorKind`; `Limits` is
  `{ call_depth: 64, fuel: 10_000_000 }` and bounds every engine.

## 2. Interpreter

- `interpreter.rs`. `Interpreter<'module, H, M>` is the reference semantics
  every other lane is checked against. It verifies the module and attaches
  `PortableArtifact` for `PortableFallback` or initialized data.
- A register machine over fixed 16-byte instructions; its exhaustive opcode
  `match` preserves ordered F32/U32 and F64/U64 bits, so new opcodes fail compilation.
- `invoke` refills fuel and re-checks `MemoryLayout` around the call; a changed
  page count or allocation identity is `MemoryUnavailable`.

## 3. Fixed and pinned memory

- `fixed.rs`, `memory.rs`, `virtual_memory.rs`. One guest process owns exactly
  one linear allocation; LANG's `H3` argument rules out a growable or movable
  mapping. `MemoryLayout` is its identity, re-checked around every invocation.
- `unsafe trait FixedMemory` requires one stable non-empty allocation; core-style
  accessors put `is_empty()` before `len()`. `is_pinned()` promises prefaulted,
  paging-locked pages mapped at `LINEAR_MEMORY_BASE`.
- `LinearMemory` reserves once through `try_reserve_exact`; `PinnedMemory` maps
  and locks `pages * PAGE_SIZE` (`PAGE_SIZE = 65_536`) at `LINEAR_MEMORY_BASE`
  with `MAP_FIXED_NOREPLACE`, through raw `syscall6` alone. `into_executable()`
  is the only W^X transition and is one-way. `DefaultMemory` is `PinnedMemory`
  where feature and platform allow, else `LinearMemory`.

## 4. Syscall ABI

- `syscall.rs`, `direct.rs`, `loopback.rs`. No imports and no exports; the host
  surface is four numbers: `EdmaRead` `0x0100`, `EdmaWrite` `0x0101`,
  `EpipeReceive` `0x0200`, `EpipeSend` `0x0201`.
- `SyscallRequest::from_values` validates arity, rejects any non-`U64`
  argument, and resolves `(offset, len)` into a checked guest range before the
  host sees anything. `SyscallBuffer::GuestRead`/`GuestWrite` fixes direction
  in the type; a count above `request.len()` violates the contract.
- `Host::finalize_work` revokes retained guest pointers once, between a guest's
  `Drop` and `Dealloc` roles, `TerminationPending` its only retryable result.
  `supports_portable`/`portable_call` extend one provider to the numeric
  `polyasm_format::syscall::Id` table used by linked PolyASM code.
- `DirectHost` forwards the borrowed guest pages to a `DirectTransfer` provider
  as a `TransferDescriptor`, copying nothing; `LoopbackHost` is the in-memory
  endpoint and `UnsupportedHost` rejects everything.

## 5. Internal Wasm engine

- `wasm/`. The universal fallback; no external runtime is used or permitted.
  `WasmArtifact::compile` verifies the module, lowers it, emits with
  `WasmEmitter`, then decodes its own emitted bytes back into `wasm/model.rs`.
  Entry index, page count and every signature must agree with the graph.
- The module is import-free: atomics and syscalls travel in PolyASM custom
  sections (`polyasm.atomics`) and decode into `Instruction::Atomic` and
  `Instruction::Syscall`, not into Wasm opcodes.
- Execution shares the one fixed `GuestMemory`. `WasmProtectionPlan` counts the
  guards `WasmMemoryProtection::Automatic` elides — one only where
  `FunctionAnalyzer` proves `Always<StaticMemory, Wasm32>` for its scope —
  against all `Guarded` retains. `WasmExecutionProfile` reports deterministic
  model ticks: one per instruction, three per checked range, never wall clock.

## 6. Cranelift JIT and AOT regions

- `jit.rs` and `native_region.rs` over `value.rs`'s typed registers; Cranelift
  is the only code generator. `JitFunction::compile` takes one function of at
  most eight `I64`/`U64` parameters and one result, with no `Atomic`, `Call`,
  `HeapAlloc`, `Load`, `MemoryGrow`, `Store` or `Syscall`. `NativeAotCompiler`
  emits relocation-free code into an anonymous mapping flipped executable,
  entered by matching void/u64 arity for a region's zero-or-one result.
- `NativeRegionExecutor` is the region-level native lane, keyed on
  `(activation, architecture, block, exact graph function, memory_pages)`, so
  identical CLIF is never recompiled. One predicate gates probe, prepare and
  invoke, including the hidden memory-base argument; that argument names the
  actual stable `FixedMemory` allocation. Rollback is byte-identical.

## 7. Self-authored user-space eBPF machine

- `ebpf.rs`, `ebpf/isa.rs`, `ebpf/kernel.rs`, `ebpf/ebpf_machine/`, `ebpf/region_abi.rs`.
  LANG rule 22: written here with no external library; external loaders and corpora are
  test-only oracles. `ebpf.rs` owns `ebpf/isa.rs` and `ebpf/region_abi.rs`, while `ebpf/ebpf_machine/mod.rs` owns its directory through normal module resolution; siblings follow core/rustfmt lexical order, including conditional
  `tests` among production module names. Production uses only `polyasm`, `polyasm-format`, optional
  `polytime-compiler`, and `wasm-direct-core`; none supplies an eBPF runtime component.
- `Machine` holds 11 registers with per-register initialization tracking, 8 call frames each with a
  512-byte stack, at most 4_096 program and 1_000_000 executed instructions, and guest memory at `GUEST_BASE = 0x1_0000_0000`.
- `validate_code` verifies stream length/alignment, register bounds, jump targets, the two-slot
  `BPF_LD | BPF_DW | BPF_IMM` pair, and a nonzero immediate only for `BPF_ATOMIC`;
  `UserRegionAbi` binds typed region inputs onto compiler-issued physical registers and checks result type.
- Two admission modes: `region` keeps the guards; `verified_region` drops them, admitted only
  when the cached `memory_len` equals the live mapping, so the static-memory proof replaces
  the hot-loop bounds check. Guest memory goes through four explicit-endian load/store helpers; eDMA/ePipe use `Host`.
- `EbpfFixedMemoryExecutor` runs raw eBPF: `r1` base, `r2` length, `r10` frame, no helper ABI; `ebpf/kernel.rs`
  loads kernel regions through raw `bpf(2)` under `linux-kernel`, sharing one probe/loader `loadable_signature` (no parameter, `[]` or one `I32`/`U32`); else Wasm.
- The pinned `bpf_conformance` oracle is exhaustive at its recorded commit: 313 positive
  programs and 60 negative outcomes (45 raw plus 15 source-level) are 373/373 cases. Production
  executes or rejects them through this machine; upstream parser/assembler code and the Linux verifier remain test-only.

## 8. Self-authored Verilog emulator

- `verilog/`. LANG rule 21: lexer, parser, syntax tree, elaborator and
  execution are all written here; Icarus is a test-only oracle.
- `VerilogEmulator::execute` emits the board RTL with `VerilogEmitter`, then
  re-parses its own output; execution consumes only the elaborated design, the
  source graph serving solely as an independent typed contract that must match.
- Elaboration requires exactly two modules, `main` and `{main}_atomic`, the
  eleven fixed atomic ports, and the exact localparam, declaration, expression
  and handshake sets; any RTL mutation is rejected, not emulated. It binds the
  design to the whole board target, never its clock rate alone: rule 12 makes
  `POLYASM_ATOMIC_CYCLES` that board's `Atomic` cycle entry and the `memory`
  array carry `ram_style = "block"` exactly for `InferredDualPort`.
- Combinational assignments settle by dependency; atomics follow request/ready; cycles are `POLYASM_STATIC_CYCLES` or `atomics * (ATOMIC_CYCLES + 3)`.
- The facade, lexer, parser, syntax, model, execution and six elaboration modules are twelve self-authored Rust production units with no simulator ABI.
- Eighteen unit tests and seven Icarus differential tests cover 420 scalar results per board, 108 atomic cells, 36 boundary cells, 60 rejection cells and both schedules.

## 9. PolyASM portable executable

- `portable/` executes only `PolyasmExecutable` v1: public ABI/syscalls and independently framed instructions, never compiler-private code or reverse translation. Legacy section 1 is rejected; fixed-memory execution never
  selects Cranelift. LANG rule 17 forbids dynamic linking. The absent-entry
  sentinel is valid only with one verified `WorkLifecycle`; otherwise an entry
  is required.
- `DomainMemory` owns linked data, read-only ranges and an 8 MiB stack below
  2^32; stacked linear memory is capped at 65,407 pages. Portable32 dereferences
  zero-extend I32 bases while I64 and Portable64 keep their width; G32 stays
  linear-only. `machine/` also keeps unsigned order `<, <=, >, >=`; `work/`
  owns lifecycle. Dispatch finds the predecessor in monotonically linked
  function starts, then proves the function end and exact instruction PC;
  gaps and out-of-range PCs remain invalid.

## 10. Placing one `.poly` module across lanes

- `hybrid.rs`, `hybrid/`, `auto.rs`, `auto/`, `device.rs`, `feedback/`,
  `static_transfer.rs`. `lower_module` lowers once; `HybridExecutor` owns the
  guest process: one memory, one host, one graph, a `GraphPlan` and fallbacks.
- `ExecutionLane` maps to `ExecutionScope`: `EbpfKernel` to `LinuxKernel`;
  `EbpfUser` and `Wasm` to `UserSpace`; `OtherDevice` with no device and a
  native target to `Native`; every other lane to `Device`.
- `RegionExecutor` is the lane trait: `probe_candidate` answers availability
  without changing state, the cost solve selects, then `begin_plan_update_for`,
  `prepare`, `retain_plan_regions` and an all-or-nothing commit publish it.
- `hybrid/lane_measurement.rs` measures a disposable guest through real Dealloc
  and clocked `Ready`, restoring memory. Bootstrap zips availability with
  canonical function/region/candidate order; missing, extra or reordered
  identities fail closed. No candidate or cap changes. Negatives remain exact.
  Only a ready demanded candidate without telemetry defers beside its enabled Wasm reference; only Wasm bootstraps.
  Portable proof requires a selected demanded reference. Publish, discard and
  rebuild the optimum.
- `RegionFailurePolicy::for_function` is fixed before invocation, so recovery
  never guesses whether an external effect committed: `Call` and `Syscall` give
  `FailClosed`; `Atomic`, `HeapAlloc`, `MemoryGrow` and `Store` give
  `RollbackGuestMemory`; anything else `Fallback`, into the exact Wasm region.
- LANG rule 13's heterogeneous DRA classes each reach placement from the same default model: besides Wasm, eBPF, the board's Verilog target and native under `jit`, `AutoPlacement` carries one `OtherDevice` DRA lane for `Cxl`, `Cuda`, `Dpa`, `P4` and `Ptx` at generation 2 with empty configured terms and `requiring_region_telemetry`, so a claimed CXL, GPU or DPU device is enumerated and auditable but priced only by exact region telemetry that arrived through the one unified access, never by a constant transplanted from another lane.
- `Tier1RegionExecutor` is the concrete lane set: user-space eBPF, the Verilog
  emulator, registered DRA device runtimes, and native Cranelift under `jit`.
  `AutoPlacement` supplies the board, environment, model and workload;
  `PolyasmWorkModule::with_cost` binds one `BuiltinCost` (`PaperIndis2026` by
  default) through construction, measured replanning, refresh and workload
  replacement; `with_placement_environment` seeds observations and
  `PolyasmWork::refresh_placement` ingests live `MetricStream` epochs over all three boundaries, published by every
  normalized transport under one table, selected by the `PLYM` scope byte.
  Replans keep entryless `None` as sentinel `u32::MAX`, then solve atomically,
  evidenced by `RegionPreparation`/`RegionExecution`/`BackendExecution` bound to function, identity and digest. `verify_output_oracle`/`WorkOutputReceipt` retain four strict `InternalWasm` lanes. `verify_selected_output_oracle` requires typed equality, nonempty completions and one optimal `ExhaustiveFixedCharge` plan/epoch/evidence. Receipts classify eBPF kernel/user, Verilog emulator, internal Wasm, PolyASM machine or native; preserve activation and actual execution; sequence completions; allow identity repeats. Invocation IDs are consecutive; preparations bind sequence/visits and consume receipts. Fallback has no device cycle; Call/Control has no Backend event.
- `StaticTransferArtifact` is the degenerate lane: a no-argument, no-result,
  single-block eDMA/ePipe entry proven `Always<StaticMemoryUpper>` resolves its
  constants and explicit-endian stores once, then calls the host directly.

## 11. Atomics

LANG rule 12 makes atomics unconditional on an FPGA board: **every lane
implements them all**, `AtomicImplementation` is mandatory board metadata and
`InstructionClass::Atomic` always costs cycles.

- The graph set is the ten read-modify-write opcodes plus `AtomicLoadLittle =
  0x3d`, `AtomicStoreLittle = 0x3e`, `AtomicLoadBig = 0x55` and
  `AtomicStoreBig = 0x56`; byte order is opcode identity alone (rule 27).
- All fourteen exist on every lane: interpreter and Wasm via `memory::atomic`,
  the latter through `polyasm.atomics`, Verilog via `{main}_atomic` and its
  oracle, eBPF via `BPF_ATOMIC`, native Cranelift via four CLIF atomics.
- `portable/` executes PolyASM atomics, reading operation, width and byte order
  from the executable module's named closed opcode registry, never a backend
  numeric table. Widths are 4 and 8 on the graph, 1, 2, 4 and 8 in the portable machine; the guest
  address alone decides alignment, `MemoryOutOfBounds` on every lane, and a
  linear or stack base lacking it is `MemoryUnavailable`.
- All go through `wasm_direct_core::atomic` at `AccessMode::AtomicSeqCst`: a
  load or store is `atomic::load`/`atomic::store`, never a degenerate
  read-modify-write, and every other operation is one `atomic::update`; the
  fence is `core::sync::atomic::fence(SeqCst)` and names no memory.

## 12. Rules this design enforces

- No external execution runtime, simulator, kernel loader stub or `libc` call
  on any lane, no shell script and no native byte order anywhere.
- No temporary, partial or verification-only path. Every path described here is the production path, and an opcode present on one lane is present on all.
