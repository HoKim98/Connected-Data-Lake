# Independent native instructions

All ten integer channels, `R0` through `R9`, are writable, and every one of
them belongs to the guest. Each instruction snapshots its named inputs before
writing its named outputs, overlapping inputs and outputs included. The frame
pointer is the separate, immutable eleventh BPF register.

`assemble` encodes canonical BPF assembly into instruction words. Labels
resolve in instruction slots, including both halves of each LDDW constant.
The encoder accepts arithmetic, memory, byte-order, branch, helper-call,
and local-call forms. Signed offsets retain their field bounds, and source
errors identify their line and operand. Raw-word and ELF inputs share the
machine's instruction admission and execution paths.

`Bswap16` emits a native 16-bit reversal and writes a zero-extended answer.
`Bswap32` and `Bswap64` stay distinct instructions.

An independent arithmetic word uses byte `0x10` and the exact PolyASM tag in
the 16-bit offset field. That pair identifies one instruction, so the operator
is fixed at emission. The register byte names the destination and first
source. The remaining field holds either the exact unsigned 32-bit immediate or
the remaining register nibbles. Double-width instructions name both
destinations and snapshot all four source halves before either write.

An independent atomic word uses byte `0x11`. The immediate's low 16 bits
contain the exact atomic instruction tag and bits 16 through 19 name its
operand register. The register byte names the answer and address base. Its
signed 16-bit displacement has the same range as the adopted BPF memory
instructions. Each dedicated runtime instruction performs its one fixed
read-modify-write role and returns the old memory value. Every other register
keeps its value.

Both envelopes take known tags and defined register fields alone; anything
else ends the run with an error. These are independent uBPF instructions,
apart from the Linux BPF encodings. Linux and upstream uBPF instruction streams
keep their own decoding rules.

A selected branch table occupies one instruction cell followed by one cell per
arm. `select` returns the complete cell count. Branch targets stay logical
PolyASM step ordinals; the machine resolves them across table data, wide
constants and private-slot words. A table missing its default arm or a target,
an orphan landing cell and a truncated table each end emission with an error.

The ten little-endian `O32` integer memory instructions use byte `0x12`, their
exact tag in the offset and a signed 32-bit displacement. The base is read at
the opcode's declared 32-bit width. A borrowed packet address above that width
keeps its full width and its prefix check.

`bind_stack(Stack { address, bytes })` lends a separate guest stack window.
Linear memory keeps address zero, and the gap between both windows stays
inaccessible. `XmovFp` and local calls use that window's actual guest address.
Full-width pointer stores keep their range facts; overlapping partial stores
erase them. Invocation-private slots stay outside both guest windows.

`set_execution_profile(ExecutionProfile::Safe)` selects runtime provenance
for canonical BPF instructions and the register-selected helper-call extension.
The extension resolves its ordinal through the bound helper metadata.
Its register tags carry the originating
region, accessible window, and read/write/atomic permissions. Full-width
aligned stack stores preserve tags; overlapping writes erase them. Local
returns restore the four preserved-register tags and classify the five
argument registers as scalars. The instruction image fixes the profile.

`bind_safe_helpers` supplies result kinds and region windows for the trusted
helper dispatcher. `bind_safe_regions` lends external host storage through
an unsafe API with explicit lifetime, exclusivity, and disjoint-storage
requirements. Helper dispatch retires stack spill tags because helpers
receive writable stack access. This runtime profile and the sigBPF symbolic
signal analysis carry separate responsibilities.

The optional `native` feature lowers canonical BPF words into x86-64 Linux
CPU code through Cranelift. Each instruction lowers into an IR basic block;
local calls use a bounded BPF return-frame array. Function-specific stack
sizes retain the caller's frame pointer and four preserved registers.
Arithmetic, branches, memory operations, and atomic operations execute as
native instructions. Access guards cover the complete input or stack range,
and atomic accesses also check alignment. Instruction fuel bounds execution.

`NativeOptions::register_order` selects the physical integer-register
allocation order. Zero uses Cranelift's ordinary allocation path. Other
values permute the allocator's register coordinates, including fixed operands,
clobbers, preferences, and scratch registers. Range-constrained operands keep
their candidate sets. The allocator's operand locations, inserted moves, and
debug locations return to hardware coordinates before emission. Cranelift's
symbolic allocation checker then checks the original instruction constraints.
This option changes physical allocation within Cranelift's SSA compiler;
upstream uBPF's fixed BPF-to-CPU register map remains a separate mechanism.

`NativeImage` owns the compiled bytes and constant-blinding key. Immediate
values use a randomly split encoding when blinding is enabled. Helpers use
an indirect invocation-local dispatcher and retain the original input
context through register changes. `Executable` publishes writable pages as
readable executable pages. `InstructionImage` owns separate instruction
pages and supports read-only protection. Their owners release the mappings.

`NativeImage::execute_at` accepts a live copy of the image's CPU code. Its
unsafe interface requires valid storage lifetimes, exclusive writable
access, and trusted helper behavior. Native execution selects the Legacy
profile; the Safe profile uses the interpreter's provenance tags.
`bind_frame_sizes` supplies interpreter frame sizes, and `bind_tracer`
observes the register file and stack at each instruction boundary.
