# Resident KV cache padding

Qwen decode EDF public cache ports 4 and 6 use BF16
`[131172,1,2,64]`, or 33,580,032 bytes each. The ordinary source
supplies the active prefix `[B*A,1,2,64]`. The runtime allocates the
compiled extent and preserves it across calls.
`runtime/resident.rs::ResidentProgram::invoke` initializes the complete
allocation with zero bytes before uploading a mutable prefix. This also
applies when a different device layout receives the current host prefix.
Subsequent calls retain the device cache through its generation counter.
The initialization belongs to allocation/upload, so resident calls retain
their existing transfer schedule.
The prefix rule follows `runtime/resident.rs::host_transfers`: its final span
ends at the supplied host length. Full initialization gives every remaining
compiled cache element the same zero value as tensor padding.

The deployment ABI supports `index_padding_overrides` by input ordinal.
Qwen uses `index_base: 1`, `index_padding: 0`, and
`input_leading_rows: {"4":1,"6":1}` in both attention calls.
Source cache row j occupies device row j+1; source indices receive +1.
Source sentinel −1 and padded indices become device sentinel 0.
Mask port 9 relocates the active current-key column to compiled column 1023
through `current_key_column: "last"`.

Primary coordinates:

- `/mnt/build/polytime-goal2-qwen/target-contracts/full_attention-3476f596a0b1cfa91c102191cb3356d4.edf`
- `/mnt/build/polytime-goal3-qwen/calls.json`
- `crates/wasm-direct-dylib-polytime/src/offload.rs::ports`, `copy_tensor`
- `contrib/polytime-machine-npu/src/runtime/resident.rs::tensor_layout`, `host_transfers`

At generated-token position 3, the first attention call receives finite
Q/K/V and cache values for rows 0..49, gather indices 0..48, scatter 49,
and 50 mask bytes equal to 1. Cache row 48 matches the preceding K/V input.
Complete-cache initialization produced 16 finite generated tokens; token 3
still differed from the supplied model before the index-base deployment.
Installed `furiosa/models/core/attention/ops/paged_attention.py:163..250`
in the b7 package passes dummy_index=0 to sparse_select_v1_5.
Its `ltw_backends/llm.py:292..338` loads cached rows, writes current K/V,
then concatenates loaded and current tensors in that order.
