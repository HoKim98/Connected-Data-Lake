# Position-relative PE programs in SPM

The resident loader offers `device.chips[].cache_programs=true` for
position-relative PE objects. Each active task receives a4096B-aligned
slot in physical SPM `[0x100000,0x200000)` on its cluster lead.
The next region is `[0x300000,0x380000)`; the two regions supply1.5MiB.
The first RUN copies the image from its resident HBM allocation.
Later RUNs enter that slot directly and retain the instruction cache.
The shared callback and allocator region remains at0xeb000..0x100000.
Programs use PC-relative branch, ADR and ADRP references for their code
and static descriptors, and absolute addresses for the runtime callbacks.
TUC operands therefore receive the relocated descriptor addresses directly.

The LOAD table at0x2c0000 retains HBM address, size and entry offset.
A separate u32 table at0x2d0000 records each task's SPM slot.
STATE+0xd0 holds the next slot; STATE+0xd8 holds the cache selection.
The INIT word at byte40 keeps the1MiB task limit in bits0..31 and
carries the cache selection in bits32..63. LOAD clears its task's slot.
Cache capacity follows the actual execution order. An image that exceeds
the remaining space uses the original execution window at address0.
SPM program slots use page attribute0x407 with MAIR_EL1=0xff44.
A fresh copy performs DC IVAC over its destination, DMA, DSB and IC IALLU.
A resident invocation retains the established code and data locations.

The first128 object demonstrates the addressing split:
entry branch at0 targets0x16a4;0x1758 ADRP plus0x1760 ADD forms
static descriptor0x7690. At0x51c8 ADRP plus0x51d0 ADD forms callback0x4524.
The store at0x51d4 publishes that callback through fixed address0xffff8.
Program initialization0x50c4 clears its shared task state before execution.
Read these instructions with:

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x16a4 --stop-address=0x17b4 /mnt/build/polytime-goal3-qwen/root-first-instructions.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x50c4 --stop-address=0x5204 /mnt/build/polytime-goal3-qwen/root-first-instructions.bin
```

The object bytes come from first128.edf's Npu.task_binaries_map.binaries.
The existing CBOR decoder returns its payload offset; add8 for the file offset.
The code resides in runtime/pe_bootstrap.rs; the host flag resides in driver.rs.
