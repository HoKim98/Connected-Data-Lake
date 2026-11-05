# Native register storage

PolyASM integer registers `R0..R31` are virtual names. A native machine maps
them onto its own physical registers, and liveness together with the
target's register and calling conventions decides placement, so a high name
is a name like any other.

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
`IntegerSpill` and `IntegerRestore` are separate operand schemas, and
`SpillSlot` is its own wire field, apart from the unsigned arithmetic
immediates. Every `u16` slot identity is representable; storage capacity is a
target admission question.

## Meaning and lifetime

`XSpill64` copies one complete integer register value into its named slot
and leaves every register as it was. `XRestore64` copies one slot into the
complete `answer` register and leaves the slot as it was. Both work on the
value itself: guest linear memory, the guest stack pointer, calls and
control flow stay untouched.

A value includes its provenance and any range fact attached to it, in addition to
all 64 bits. Context identities, original packet start and end pointers, and
the canonical boolean from `PacketDataRange` travel through a slot intact.
Restoring an old slot after replacing the source register recovers the
stored value, and replacing a slot replaces both its bits and its provenance.

Each record invocation begins with its own undefined slots. A normal or
indirect call creates the callee's slots and keeps the caller's. Returning
discards the callee's slots alone. Recursion creates another invocation.
`PushFrame`, `PopFrame`, the save and restore frame rows, and
`StackAlloc32`/`StackFree32` leave the slots as they are. A whole-program
packet abort unwinds them with the invocations it terminates.

A restore reads a slot that a spill on the executed path wrote. At a join,
slot initialization and range facts hold on each incoming path that reaches a use.
A spill is a snapshot of the original value, and path refinement reaches an
alias exactly where its native value identity proves that relationship.

Slots live outside every address space a guest names: guest pointers,
ordinary loads, stores, atomics, copy operations and host-visible buffers
reach other storage. An implementation places slots in native stack storage
disjoint from guest frame bytes, ABI saves and instruction scratch, and
checks combined stack and call-depth limits before execution.

## Neighbouring operations

- `Xmov` preserves a full integer value, so renaming or moving values that
  fit native registers uses it.
- `PushFrameSave`/`PopFrameRestore` state the virtual callee-preserved bank
  and guest frame extent, and lowering keeps their ABI promise, leaf
  functions included.
- `Call` and `Call1..4` state transfer and argument placement. Argument
  sources are read before overlapping destinations are written.
- Full-width guest loads and stores serve addressable Rust stack objects and
  caller-owned struct-return storage. A returned `PacketWindow` keeps both
  original pointer fields and their layout.
- Private spills supply the storage a value needs when allocation keeps it
  out of a physical register.

These are compiler placement operations: Rust's packet intrinsics stay the
source-level operations, and target register allocation inserts the two
storage instructions where it needs them.

## Analysis and lowering

`spill::effect` identifies private reads and writes. `written::Written::Spill`
states that `XSpill64` writes private state alone; `XRestore64`
writes `Field::Answer`. Both leave the guest memory and arithmetic immediate
columns empty, and analyses keep both rows in place through slot
dependencies, initialization, calls, branch merges and provenance.

The target allocation stage runs before native emission:

1. Read named register uses and definitions, branch successors, ABI
   parameters and returns, frame preservation, packet effects and
   private-slot effects.
2. Assign physical registers, reserving native-only ABI registers and opcode
   scratch. For BPF, `R10` is the native frame pointer.
3. Use moves and argument operations for placements that fit. Where a live
   value leaves a physical register, insert `XSpill64` and restore it through
   `XRestore64`. Slot reuse takes nonoverlapping live ranges and keeps
   initialization on every path.
4. Keep caller-live values across native clobbers and keep the virtual
   callee-save promises, each function's saved-register mask read as its own.
5. Recompute instruction positions and every affected branch and call
   relocation after insertion, then feed the final typed instructions through
   the trait's default `emit(&OpCode)` dispatcher.

Each native emitter implements the two required inline methods directly, one
method per operation. Allocation and capacity checks run before native
emission.

Linux BPF stores a pointer through an aligned, full-width `STX DW` to a
kernel-tracked native stack slot and restores it through a full-width
`LDX DW`, so the kernel's load-time check sees the original pointer type and identity.
Boolean spilling keeps the generated program's path-sensitive range fact in
the same way.
