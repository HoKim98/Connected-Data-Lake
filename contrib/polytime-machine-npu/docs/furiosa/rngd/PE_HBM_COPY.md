# Resident HBM copy command

The authored PE protocol uses opcode4 for local HBM copies.
The request contains the normal16-byte header, followed by24-byte records:
source address u64, destination address u64 and length u64 in that order.
One command carries1..41 records; a single-record request occupies40bytes.
All fields use little-endian order. Task ID is0; the normal16-byte reply
returns opcode4, task0 and signed status0 after DMA completion.
`runtime/wire.rs::copy` writes this frame; `RngdSession::copy_hbm`
bounds both spans to its HBM arena and submits to cluster lead0.
`copy_hbm_many` groups resident cache and tensor-padding initialization.

`runtime/pe_bootstrap.rs` handles `copy_hbm` before task-ID lookup.
Registers X25/X26/X27 carry source/destination/remaining byte count.
X28 bounds each chunk to8 MiB, fitting the DMA's16-bit count of256-byte units.
The common `copy_program` routine uses SPM descriptor0x2b0200 and generic
DMA controller0x00c00000. [PE_PROGRAM_DMA.md](PE_PROGRAM_DMA.md) gives
descriptor fields and modulo32 producer/completion registers.
Each chunk waits for the published completion tail, then acknowledges its head.
The final unaligned extent uses8-byte and1-byte load/store copies.
Completed copies return through the normal host CQ publication path.

`ResidentProgram` keeps one zero-filled HBM allocation per chip.
It uploads that source during warmup and grows it with the largest required
compiled mutable-cache extent. New cache contents use HBM-to-HBM copies
from this resident source, followed by the current host prefix.
Source and destination addresses use the PE ATU address space.
The host PLDA bounce-copy path retains its own separate transfer contract.
