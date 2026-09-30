# Combined resident copies and execution

The authored PE wire opcode5 combines HBM copies with a RUN.
It carries the usual16B header, argv count u32 at16, copy count u32 at20,
then argv words from24, followed by24B source/destination/length records.
The complete frame fits1000B. The reply carries opcode5, task ID, status,
program-preparation ticks at16 and task-execution ticks at24.
Each copy completes before the program starts.
The PE splits lengths above8MiB into local DMA chunks.

`RngdSession::run_tasks_with_copies` uses this frame for one cluster lead.
Multiple leads use a completed copy phase before their parallel RUNs.
Oversized frames also use the completed copy phase.
Both source and destination stay inside the session HBM address window.

`ResidentProgram::execute` separates two kinds of padding initialization.
Input replacement clears its old device extent before the host upload.
A resident output reused as a padded input keeps its active bytes and
clears only the complementary device ranges immediately before execution.
The latter ranges travel with RUN and use the resident zero allocation.
This preserves the source tensor's visible contents and the bucket's zeros.

Implementation locations:
`runtime/wire.rs`, `runtime/driver.rs`, `runtime/resident.rs`,
`runtime/pe_bootstrap.rs` in contrib/polytime-machine-npu/src.
The bootstrap keeps task metadata in X23/X24 throughout the copy prelude;
X25/X26 hold copy addresses, X28 the remaining length, and X27 the record.
The existing local DMA routine retains X16..X28.

The same-VM16-token request uses one warmup and three timed calls.
Result: experiments/rngd-gateway-20260929T090842/qwen-gateway-run-copies.json.
