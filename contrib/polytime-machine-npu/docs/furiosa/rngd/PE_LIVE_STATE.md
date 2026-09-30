# Live PE state

The authored runtime keeps its state in each lead PE's SPM mapping.
Read through management command 100 while the serving process owns that group.
The management transport and pointer reader are in `runtime/sfr.rs`.

For management image base `0xffffffc010000000`, the SPM pointer for PE `p`
is the u64 at `base + 0x836e08 + 24*p`. Leads 0 and 4 represent the two groups.
Resolve this pointer for every chip and lead, then add these byte offsets:

| SPM offset | Width | Meaning |
| --- | --- | --- |
| `0x2a0004` | u16 | Last command: INIT=1, LOAD=2, RUN=3, COPY=4 |
| `0x2a0008` | u32 | Task ID for LOAD and RUN |
| `0x2a0010` | u32 | RUN argument count |
| `0x2a0018` | u64 array | RUN argument values |
| `0x2b0000` | u64 | Saved runtime stack pointer |
| `0x2b0008` | u64 | Active task flag: 1 during the call, 0 on return |
| `0x2b00a0` | u64 | Next PE DMA request ID |
| `0x2b00a8` | u64 | Peer completion timeout ticks |
| `0x2b00b0` | u64 | Saved ESR_EL1 from the exception entry |
| `0x2b00b8` | u64 | Saved FAR_EL1 from the exception entry |
| `0x2b00c0` | u64 | Most recent program-copy ticks |
| `0x2b00c8` | u64 | Most recent task-run ticks |
| `0x2c0000 + 16*id` | 16 B | Program u64, byte count u32, entry offset u32 |

`pe_bootstrap.rs` sets CNTFRQ_EL0 to 25,000,000: divide ticks by 25 for µs.
The RUN reply stores copy ticks at byte 16 and execution ticks at byte 24.
Read a u64 as low u32 plus high u32 shifted by 32; fields may advance between reads.
The GPT placement reached idle flags and zero ESR/FAR on all eight groups.
