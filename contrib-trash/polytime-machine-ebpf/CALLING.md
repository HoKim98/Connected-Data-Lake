# Linux local calls

PolyASM X0 through X8 occupy Linux R1 through R9. Native R0 is private and
carries Linux's return value, so kernel entry receives its context in X0. X5
through X8 occupy Linux's four callee-saved registers.

`Call1` through `Call4` read every named argument before placing any argument.
Native 64-bit stack stores and loads preserve packet and caller-stack pointer
types. The staging slots follow the caller's declared frame, rounded to eight
bytes, and end at or above offset -448; the bottom 64 bytes stay with the skb
packet instructions. The machine reports the combined frame peak. Resolved
local calls stay within eight native invocations and Linux's combined 512-byte
stack bound, with each frame rounded to 32 bytes. A recursive call ends the
record with an error. The Linux kernel checks the linked program at load,
before it runs.

The callee receives arguments in X0 through X3. Plain `Call` uses arguments
already in place. `Ret` copies X0 to native R0; each call copies native R0 back
to X0. Kernel helper calls use the same register placement and return
adaptation. A caller-owned output pointer carries structured returns with
packet pointers kept in registers.

The native interface returns one register. A Rust aggregate returned in X0 and
X1 takes a return convention of its own. A saved-register mask naming X16
through X31 and a body using more than nine guest registers end with an error;
the scalar and caller-owned output-pointer convention covers the rest.

`PacketDataRange` results survive the original pointer's moves, native spills,
local calls and nullable pointer returns. The false path stays in the caller.
Linux skb ABS/IND loads keep their entry-program zero termination; a
subprogram using them carries BTF function metadata from the loader.

`XSpill64` and `XRestore64` each emit one native aligned `STX DW` or `LDX DW`.
Their `u16` slot identities map independently in each record; identity 65535
takes one slot, the same as any other identity. The complete guest frame and
argument staging peak precede the private slots, and all of them fit above
offset -448, which leaves room for 56 private slots when the other regions are
empty. Closing a record assigns the offsets, and a restore reached before a
spill on some incoming control-flow path ends the record with an error. Slot
contents survive frame allocation/free operations and calls; each callee
starts with every slot undefined. Slot addresses stay inside the machine.

Private storage admission follows statically bounded local stack aliases,
full-width pointer storage, branches and loops. A guest access or an escaping
local stack pointer extends the guest region before private offsets are
placed. Borrowed-object accesses and pointer arguments stay at or above their
original boundary; unbounded stack or borrowed-pointer arithmetic ends the
record with an error. The admission also visits callees that hold no private
instruction, independent of record emission order. Caller-specific
object-range analysis admits further programs; the emitter treats arbitrary
guest pointer arithmetic as unbounded.
