# Native register storage contract

PolyASM integer registers `R0..R31` are virtual names. Their numeric values
do not require a native machine to have equally numbered physical registers.
A high name alone is not proof that a program needs spilling. Liveness and
the target's actual register and calling conventions decide placement.

`XSpill64` is tag **5151** (`0x141f`). `XRestore64` is tag **5152** (`0x1420`).
They provide invocation-private storage for integer register values:

```rust
XSpill64 {
    slot: spill::Slot { index: 0 },
    value: Banked::<IntegerFile> { register: Register::R6, file: IntegerFile },
}
XRestore64 {
    answer: Banked::<IntegerFile> { register: Register::R1, file: IntegerFile },
    slot: spill::Slot { index: 0 },
}
```

Each row's wire operands are one register byte followed by one little-endian
`u16` slot identity: three operand bytes, five bytes including its tag.
`IntegerSpill` and `IntegerRestore` are separate operand schemas. `SpillSlot`
is its own wire field; it is not an unsigned arithmetic immediate. Every
`u16` slot identity is representable. Actual storage capacity is a target
admission question, not a reason to truncate an identity.

## Meaning and lifetime

`XSpill64` copies one complete integer register value into its named slot.
It changes no register. `XRestore64` copies one slot into the complete
`answer` register, without consuming or changing the slot. Neither operation
converts the value to bytes, changes its interpretation, accesses guest
linear memory, changes the guest stack pointer, calls a function, or chooses
a control-flow destination.

A value includes its provenance and any proof attached to that value, in
addition to all 64 bits. Context identities, original packet start/end
pointers, and the canonical boolean from `PacketDataRange` must survive.
An integer with coincidentally equal bits is not the same pointer proof.
Restoring an old slot after replacing the source register must recover the
stored value. Replacing a slot replaces both its bits and its provenance.

Each record invocation begins with its own undefined slots. A normal or
indirect call creates the callee's slots while preserving the caller's
slots. Returning discards only the callee's slots. Recursion creates another
invocation. `PushFrame`, `PopFrame`, the save/restore frame rows, and
`StackAlloc32`/`StackFree32` do not create, reset or alias these slots. A
whole-program packet abort unwinds them with the invocations it terminates.

A restore requires a reaching spill on the executed path. Otherwise the
program is invalid; there is no implicit zero, previous invocation value,
or machine register fallback. A static verifier can reject this before
execution. At a join, slot initialization and proof must be valid on each
incoming path that reaches a use. A spill is a snapshot of the original
value and does not acquire proof when an unrelated value is checked later.
Path refinement may apply to aliases only where their native value identity
proves that relationship.

No operation materializes a slot address. Guest pointers, ordinary loads,
stores, atomics, copy operations and host-visible buffers cannot alias one.
An implementation may use native stack storage, but must reserve disjoint
space for guest frame bytes, ABI saves, instruction scratch and private
slots. It checks combined stack and call-depth limits before execution.

## Existing operations retain their jobs

* `Xmov` already preserves a full integer value. Renaming or moving values
  that fit native registers requires no new operation.
* `PushFrameSave`/`PopFrameRestore` already state the virtual callee-preserved
  bank and guest frame extent. They are not private spill-slot selectors.
  Lowering must retain their ABI promise, including leaf functions.
* `Call` and `Call1..4` already state transfer and argument placement.
  Argument sources are read before overlapping destinations are written.
  Their return values and the declared ABI remain unchanged.
* Existing full-width guest loads/stores are appropriate for addressable
  Rust stack objects and caller-owned struct-return storage. A returned
  `PacketWindow` must retain both original pointer fields and their layout.
  A slot cannot replace an object whose address escapes to a callee.
* Private spills supply the missing address space when allocation cannot
  retain a value in a physical register. Encoding a private offset as a
  guest address, using a memory helper, or serializing pointers as scalars
  does not implement this contract.

These are compiler placement operations. They require no ordinary Rust
runtime helper or callable Rust wrapper. Rust's existing packet intrinsics
remain the source-level operations; target register allocation inserts the
two storage instructions where necessary.

## Analysis and lowering

`spill::effect` identifies private reads/writes. `written::Written::Spill`
states that `XSpill64` writes no register but does write private state;
`XRestore64` writes `Field::Answer`. Both have absent guest memory access and
absent arithmetic immediate. Absence of guest memory traffic does not make
them pure. Analyses must include slot dependencies, initialization, calls,
branch merges and provenance before eliminating or reordering either row.

The target allocation stage must run before emitting native instructions:

1. Read named register uses/definitions, branch successors, ABI parameters
   and returns, frame preservation, packet effects and private-slot effects.
2. Assign actual enum-valued physical registers. Reserve native-only ABI
   registers and opcode scratch. For BPF, `R10` is the native frame pointer,
   not a writable eleventh value register.
3. Use existing moves and argument operations for placements that fit.
   Where a live value must leave a physical register, insert `XSpill64` and
   restore it through `XRestore64`. Slot reuse requires nonoverlapping live
   ranges and preserves initialization on every path.
4. Preserve caller-live values across native clobbers and preserve the
   virtual callee-save promises. Independent per-function renaming must not
   reinterpret another function's saved-register mask. Either the selected
   native ABI preserves a placement or explicit storage keeps it intact.
5. Recompute instruction positions and all affected branch/call relocations
   after insertion. Feed the final, typed instructions only through the
   trait's default `emit(&OpCode)` dispatcher.

Each native emitter implements the two required inline methods directly.
No generic spill/restore operator argument, emitter delegation, or override
of `emit` is permitted. Allocation and capacity checks belong before native
emission; one emit method spells only its own operation.

Linux BPF storage of a pointer must be aligned, full-width `STX DW` to a
verifier-visible native stack slot, followed by full-width `LDX DW` when
restored. The verifier must see the original pointer type and identity.
Byte stores, endian conversion, general scalar serialization, or a host
side table do not preserve Linux verifier proof. Boolean spilling must also
preserve the generated program's path-sensitive range proof; a successful
scalar result alone is insufficient evidence.

## Required subsequent crate stages

Fresh agents own each affected crate after this core stage:

* PolyASM frontend/machine and both compiler frontends: encode/decode the
  new typed fields without treating a slot as a register or arithmetic
  constant. Keep original Rust packet and aggregate ABI lowering.
* JIT/AOT backend: add required emit methods, slot effects and target
  allocation. Update all register liveness, call clobber, purity and
  relocation analyses. Do not blanket narrow or reject a high virtual name.
* Interpreter: one private slot state per invocation, full value/provenance
  snapshots, undefined-slot refusal, and precise calls/returns/unwinding.
* Linux eBPF and independent uBPF: enum native placement, disjoint native
  stack storage, actual resource limits, caller/callee ABI preservation and
  verification of complete Rust entries. Linux encoding and the independent
  runtime must each implement the same semantics.
* Host architectures, Wasm, Verilog, GPU, DPU and shader machines: implement
  both required methods and invocation lifetime in their own crate. A
  target's explicit refusal is an outstanding capability, not completion.

The compiler must report all missing implementations. No default TODO or
shared fallback implementation is supplied by core.

## Acceptance evidence

Core tests cover the typed fields, register/slot separation, complete `u16`
identity, rejection of wider identities, wire extent, and portable decoding.
They do not prove that target register allocation or native execution works.

Subsequent runtime tests must cover actual LLVM and Cranelift `.poly` from
O0/O3 and default/randomized Rust layouts, high names with low live pressure,
true pressure exceeding the native register set, diamonds and loops,
overlapping call arguments, nested calls, reused slot identities in separate
invocations, callee-preserved virtual registers, and caller-owned window
returns. Include full-width values with nonzero high bits and all alias
combinations among answer and source registers.

For packets, test pointer and boolean storage before/after the predicate,
original-pointer use on true, ordinary Drop continuation on false, empty and
short windows, fragments excluded, and complete 64-bit bounds. Negative
cases must reject undefined slots, forced-success predicates, reloaded or
forged boundaries, false-path packet access, and misaligned or partial native
pointer spills. Linux verifier acceptance plus kernel execution and the
independent uBPF runtime results are separate evidence.

Measure only completed executions. Record compiler/artifact, target,
allocation/spill counts and the actual measured phase in `PERF.csv` when
benchmarking. A build, accepted opcode table, or hand-written native example
is not proof that the complete Rust application runs.
