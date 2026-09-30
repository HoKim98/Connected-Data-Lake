# PE local-copy tail alignment

`runtime/pe_bootstrap.rs` emits the resident PE's `copy_program` routine.
The routine sends each complete 256-byte region through the local DMA queue
at `0xc00000`. It finishes the remaining bytes through scalar HBM accesses.
The translation table selects Device memory for HBM, so scalar accesses obey
their natural address alignment.

On 2026-09-29, the four-card prefix-view deployment reported
`ESR_EL1=0x96000061` and `FAR_EL1=0xc14d0df204` on every lead PE.
The report followed resident padding copies. A smaller I32 prefix moves the
padding start by four bytes; a previous 88-element prefix becoming one element
starts its clear at buffer+4. The old tail loop issued an eight-byte store at
that address alignment. This source path accounts for the reported store fault.

The emitted tail now combines the source and destination addresses, masks
with 7, and selects byte accesses whenever either address requires them.
Aligned tails retain their eight-byte loop; the last zero through seven bytes
use byte accesses. Every path returns the complete requested byte extent.

The exception handler stores ESR_EL1 at runtime state+`0xb0` and FAR_EL1 at
state+`0xb8`. The runtime state starts at PE SPM+`0x2b0000`.
Management READ32 supplies the fields; combine FAR's low and high words.
`native_boot.rs::report` in the Linux7 module reads those same offsets.
[MANAGEMENT_SFR.md](MANAGEMENT_SFR.md) supplies the ioctl and SPM pointer.

Read the implementation and memory attributes with:

```sh
rg -n 'copy_program|copy_tail|copy_loop|tables\[512' contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs
rg -n 'previous_prefix|current < previous|clear_chunks' contrib/polytime-machine-npu/src/runtime/resident.rs
```
