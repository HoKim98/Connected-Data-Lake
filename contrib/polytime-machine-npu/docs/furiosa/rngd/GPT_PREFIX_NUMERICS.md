# GPT prefix-cache arithmetic

The 2026-09-29 capture uses the same 64-vCPU, 104-GiB VM and four cards.
The guest is `gpt-http-prefix.poly`; the native runtime is
`wasm-direct-copy-tail`, with strict tensor layouts and complete KV downloads.
The request prompt has 88 tokens. Increasing the generation limit allocates a
fresh Decode; the following smaller request reuses the first 87 prompt rows.

## Captured results

The model has 36 layers, width 2880, 64 query heads, and 8 KV heads of width64.
Each captured KV array contains 88 logical rows of 1024 bytes each.
At every layer, fresh-prefill KV equals the following reused-prefill input.
Reused prefill preserves rows0 through86 byte for byte.
Layer0 recomputes row87 exactly. Layer1 differs in162 key and286 value BF16
elements; the discrepancy grows through the later layers.

| First-layer boundary | Changed BF16 elements in the final prompt row |
| --- | ---: |
| First tokenwise query | 1 of4096, index3830: 0xb96f to0xb96e |
| First tokenwise hidden | 0 of2880 |
| Attention output | 0 of4096 |
| Following mid tokenwise query | 1925 of4096 |
| Following mid tokenwise hidden | 1306 of2880 |

Fresh prefill selects tokenwise T256; one-row cache continuation selects T4.
The matching attention output locates the larger first discrepancy inside the
following tokenwise MoE computation. The fresh run matches supplied response
values; the reused run preserves all16 token IDs while changing probabilities.

## Native capture procedure

Artifacts reside under `/mnt/build/polytime-goal3-gpt/root-prefix-kv/` and
`root-prefix-first/` on the development host. Each file stores little-endian
BF16 elements. Compare the final fresh row to the reused single-row output.
The VM gateway executable is PID842 for this capture. Its guest module base
is0x700a8147d000; obtain a new base from `/proc/PID/maps` after each launch.
The source Decode::run entry has module offset0x2cc700.
The first, attention, and mid marker returns have offsets0x2ce112,0x2ce480,
and0x2cea29. The native resident callback entry is0x5e1d241684b0 in this image.

At callback entry, rdi points to the u64 guest argument-array offset and rsi
holds the guest-memory base. Read argument words from `rsi + *(u64*)rdi`.
First words11/12 are KV pointers,14/15 query/hidden outputs,17 rows,23 end.
Mid words25/26 are KV pointers,28/29 query/hidden outputs,32 rows,44 end.
Attention word6 is output,8 rows,9 attention extent. Add rsi to each pointer.
Capture calls with end88. First rows88 marks the fresh run; rows1 marks reuse.
Read output arrays at their marker return. Use one persistent return breakpoint
per call site and clear its pending capture after each return.
Read 88*1024 bytes per KV array, rows*4096*2 per query/attention output,
and rows*2880*2 per hidden output. Read snapshots through GDB read_memory.

Use the existing benchmark script with one request, zero warmup, a fresh
generation limit greater than the previous allocation, then limit16 for reuse.
Debugger-attached durations describe capture overhead. Performance measurement
starts after detaching and restoring ordinary execution.
