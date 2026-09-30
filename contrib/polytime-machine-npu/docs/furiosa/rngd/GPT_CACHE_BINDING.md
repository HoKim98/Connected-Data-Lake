# GPT legacy KV index placement

The SDK3 legacy object uses a reserved cache row at index0.
Read the installed source on `furiosa-npu-sandbox` under
`/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/`.
`furiosa/kernels/common/attention.py:145..160` defines
`mask_kv_gather_index`: an input0 at column j becomes j modulo Nb;
positive indices preserve their value. Its output feeds both K and V
gathers in `kernels/gpt_oss/optimized/full_attention_bf16.py:85..103`.
`kernels/common/naive/cache_scatter.py:6..17` writes each indexed row
through `tcl.scatter` and copies the updated tensor into the mutable cache.
Repeated padded scatter entries therefore own the reserved row.

The ordinary source uses logical rows0..end and sentinel−1.
The gateway translates every supplied index by+1, pads with0, and places
logical cache row0 in physical row1. CPU-visible mutable downloads strip
that leading row. Attention masks retain their actual causal values and
zero-fill the compiled extent. The following deployment fields express
the complete coordinate change in `/mnt/build/polytime-goal3-gpt/calls.json`:

| Entry | Index inputs | Leading-row inputs |
|---|---|---|
| `gpt_first_tokenwise` |10|11,12|
| `gpt_mid_tokenwise_moe` |24|25,26|
| `gpt_attention` |1|2,3|

Each entry sets `index_base:1`, `index_padding:0`, and
`input_leading_rows` to an object mapping the listed port numbers to1.
The EDF cache shape is `[8192,1,8,64]`; the translated active prefix must
fit inside8192 rows. The gateway applies its extent condition before DMA.
Source conditions read the original logical indices before translation.

Inspect the source with `ssh furiosa-npu-sandbox 'sed -n "145,160p"
/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/kernels/common/attention.py'`
as one shell line. `offload.rs::ports` calculates leading bytes;
`invoke` applies the translation and restores logical mutable bytes.
This coordinate derivation precedes the GPT resident response measurement.
