# PolyASM runtime design

Scope: every Rust file under `contrib/polyasm-runtime/src/**`. Anything not
described here is removed from the implementation.

## 1. Shape

- `#![no_std]` with `alloc`, over `polyasm`, `polyasm-format`,
  `wasm-direct-core`, and `polyasm-compiler` behind `compiler`.
- Features `compiler`, `jit` (implies `compiler`, `pinned-memory`, Cranelift),
  `linux-kernel`, `pinned-memory`, `portable`, `std`. `jit`, `pinned-memory`
  and `linux.rs` need Linux on x86_64, aarch64 or riscv64: `compile_error!`.
- `Error` is `{ kind, function, pc }` over a closed `ErrorKind`; `Limits` is
  `{ call_depth: 64, fuel: 10_000_000 }` and bounds every engine.

## 2. Interpreter

- `interpreter.rs`. `Interpreter<'module, H, M>` is the reference semantics
  every other lane is checked against. It verifies the module and attaches
  `PortableArtifact` for `PortableFallback` or initialized data.
- A register machine over the fixed 16-byte instruction, whose opcode `match`
  is exhaustive with no `_` arm: a new opcode is a compile error here.
- `invoke` refills fuel and re-checks `MemoryLayout` around the call; a changed
  page count or allocation identity is `MemoryUnavailable`.

## 3. Fixed and pinned memory

- `fixed.rs`, `memory.rs`, `virtual_memory.rs`. One guest process owns exactly
  one linear allocation; LANG's `H3` argument rules out a growable or movable
  mapping. `MemoryLayout` is its identity, re-checked around every invocation.
- `unsafe trait FixedMemory` requires one non-empty allocation whose base and
  length never change; `is_pinned()` additionally promises prefaulted,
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
  `polyasm_format::syscall::Id` table used by linked Pulley code.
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
  most eight `I64`/`U64` parameters and result, with no `Atomic`, `Call`,
  `HeapAlloc`, `Load`, `MemoryGrow`, `Store` or `Syscall`. `NativeAotCompiler`
  emits relocation-free code into an anonymous mapping flipped executable,
  entered by u64 arity.
- `NativeRegionExecutor` is the region-level native lane, keyed on
  `(activation, architecture, block, exact graph function, memory_pages)`, so
  identical CLIF is never recompiled; one predicate over the arity above gates
  `probe_candidate`, `prepare` and `invoke`, and rollback is byte-identical.

## 7. Self-authored user-space eBPF machine

- `ebpf.rs`, `ebpf_isa.rs`, `ebpf_machine/`, `ebpf_kernel.rs`,
  `ebpf_region_abi.rs`. LANG rule 22: written here with no external library;
  external loaders and corpora are test-only oracles.
- `Machine` holds 11 registers with per-register initialization tracking, 8
  call frames each with a 512-byte stack, at most 4_096 program and 1_000_000
  executed instructions, and guest memory at `GUEST_BASE = 0x1_0000_0000`.
- `validate_code` is the verifier: stream length and alignment, register
  bounds, jump targets, the two-slot `BPF_LD | BPF_DW | BPF_IMM` pair, and a
  nonzero immediate only for `BPF_ATOMIC`. `UserRegionAbi` binds typed region
  inputs onto compiler-issued physical registers and checks the result type.
- Two admission modes: `region` keeps the guards; `verified_region` drops them,
  admitted only when the cached `memory_len` equals the live mapping, so the
  static-memory proof replaces the hot-loop bounds check. Guest memory goes
  through the four explicit-endian load/store helpers; eDMA/ePipe use `Host`.
- `EbpfFixedMemoryExecutor` runs raw eBPF: `r1` base, `r2` length, `r10` frame,
  no helper ABI. `ebpf_kernel.rs` loads kernel-scope regions through raw
  `bpf(2)` under `linux-kernel`, probe and loader sharing one
  `loadable_signature` (no parameter, `[]` or one `I32`/`U32`); else Wasm.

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
- Combinational assignments settle by dependency, atomics follow the
  request/ready handshake, and cycles are exact: a combinational design reports
  `POLYASM_STATIC_CYCLES`, one with atomics `atomics * (ATOMIC_CYCLES + 3)`.

## 9. Linked Pulley image

- `portable/`. The `.poly` container's executable form and in-process fallback;
  LANG rule 17 forbids dynamic linking. `PortableArtifact::decode` decodes it,
  links its sections numerically, predecodes them and validates its host calls.
- `DomainMemory` wraps the fixed allocation with its initialized data,
  read-only ranges (`MemoryReadOnly`) and, with a linked image, a private 8 MiB
  stack outside it at `PORTABLE_STACK_BASE`; each extent is captured once and
  re-proved per access, so an imageless domain still serves linear memory.
  `machine/` runs the predecoded program, `work/` the work-lifecycle table,
  `machine/float.rs` the `FReg` set, `machine/memory.rs` its `o32`, `z`, `g32`.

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
- `hybrid/lane_measurement.rs` measures instead of estimating: one guest run
  trials every demanded region on every lane its executor probes `Ready` and
  on its internal Wasm region, timing activation, preparation and one visit
  from a caller-supplied `MonotonicClock` (`linux::monotonic_ns`). Memory is
  restored byte-identically around each trial; a call or portable-record
  region is timed at its real dispatch, and a lane no demanded region could
  enter is reported as a measured `Available = 0`, never a missing sample.
- `RegionFailurePolicy::for_function` is fixed before invocation, so recovery
  never guesses whether an external effect committed: `Call` and `Syscall` give
  `FailClosed`; `Atomic`, `HeapAlloc`, `MemoryGrow` and `Store` give
  `RollbackGuestMemory`; anything else `Fallback`, into the exact Wasm region.
- `Tier1RegionExecutor` is the concrete lane set: user-space eBPF, the Verilog
  emulator, registered DRA device runtimes, and native Cranelift under `jit`.
  `AutoPlacement` supplies the board, the `PlacementEnvironment`, the
  `CostModel` (`PaperIndis2026` by default, replaceable through `Cost`) and the
  workload; `PolyasmWorkModule::with_placement_environment` seeds that
  environment. `PolyasmWork::refresh_placement` is the live inlet while a work
  runs: one `MetricStream` epoch over all three boundaries, published by every
  normalized transport under one admission table and selected by the `PLYM`
  scope byte. `RuntimeOptimizer::replan` folds it into one atomic solve,
  evidenced by `RegionPreparation`, `RegionExecution` and `BackendExecution`.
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
- `portable/` executes the compiler's own Pulley atomics, reading operation,
  width and byte order out of `polyasm-format`'s `323..=421` table, never its
  own. Widths are 4 and 8 on the graph, 1, 2, 4 and 8 on Pulley; the guest
  address alone decides alignment, `MemoryOutOfBounds` on every lane, and a
  linear or stack base lacking it is `MemoryUnavailable`.
- All go through `wasm_direct_core::atomic` at `AccessMode::AtomicSeqCst`: a
  load or store is `atomic::load`/`atomic::store`, never a degenerate
  read-modify-write, and every other operation is one `atomic::update`; the
  fence is `core::sync::atomic::fence(SeqCst)` and names no memory.

## 12. Rules this design enforces

- No external execution runtime, simulator, kernel loader stub or `libc` call
  on any lane, no shell script and no native byte order anywhere.
- One digest only: `ModuleDigest` over the encoded module, the identity an
  untrusted snapshot must carry; demand-root identity calls `polyasm_compiler`.
- No temporary, partial or verification-only path. Every path described here is
  the production path, and an opcode present on one lane is present on all.
