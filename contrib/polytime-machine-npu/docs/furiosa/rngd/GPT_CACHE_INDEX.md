# GPT TCL cache indices

Primary installed source is on `furiosa-npu-sandbox`, beneath
`/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/`.
Use the following paths relative to that directory.

`furiosa/kernels/gpt_oss/optimized/gpt_oss_120b_qkv_projection_rope.py`
imports `kv_cache_scatter_naive` at16 and calls it for K/V at102/105.
`furiosa/kernels/common/naive/cache_scatter.py:6..17` takes the
caller-supplied I32 indices and uses `tcl.scatter(..., Nb, init=kv_cache)`.
It copies the resulting cache into the original mutable allocation.

`furiosa/kernels/gpt_oss/optimized/full_attention_bf16.py:85..103`
applies `mask_kv_gather_index` before both cache gathers.
`furiosa/kernels/common/attention.py:145..160` defines its exact rule:
the mask is `range(Nb)` repeated over flattened B×A;
index0 becomes `index | mask`, and each nonzero index retains its value.
For B1, the mask element at column j is j modulo Nb.
Actual cache row0 at column0 therefore remains row0.

`furiosa/kernels/common/naive/cache_gather.py:21..32` reshapes the cache
from `[Nb,1,Hkv,Dh]` to `[Nb,Hkv,Dh]`, then uses `tcl.gather` along Nb.
The separate valid-length function at36..48 adds the supplied valid length.
`furiosa/tcl/_tcl.py:780..813` describes the indexed table operation.

The legacy EDFs used by the current target are
`/mnt/build/polytime-goal2-gpt/target-contracts-legacy/first_tokenwise_tw4.edf`
and `full_attention_b1_a128_kv0.edf` in that directory.
Their PE arrays have shapes `[4,2,1,71936]` and `[4,2,1,50944]` respectively.
Each binary arena starts at EDF byte60. Decode the length-prefixed CBOR with
`examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py::decode`;
read `Edf.nodes[*].Npu.task_binaries_map` for chip/cluster sizes and bytes.
The deployment's gather-padding choice follows this TCL mask rule.
The original runtime's scatter-padding and selected token buckets remain
separate fields for direct runtime observation before GPT deployment.
