# Furiosa NPU machine

`polytime-machine-npu` is the Polytime machine of the Furiosa RNGD card: the
target a record the placement leaves to the card runs on. The crate exposes one
`pub` item, `RngdMachine`, and everything it does answers through the
`polytime-core` trait impls of that struct.

## RngdMachine

`RngdMachine` implements `Machine` over `Emitter` and `Environment`. It spells
float arithmetic, integer division and bulk memory beside the integer base,
accelerates bulk memory on its transfer engine, and demands `BOUNDED_MEMORY`
and `BOUNDED_LOOPS` of every record it takes.

- `open` names the fresh registers and labels of a record and clears its body.
- `emit` joins each instruction of a spelled family to the open record whole,
  and stops an instruction of a family another machine owns.
- `close` writes the command image of the record and answers its byte length.
- `From<&RngdMachine> for Vec<u8>` answers the command image of every record it
  closes, in order: each record's ring counts, its command words and its
  operand words, little endian.
- `Environment::enter` runs the stages of a record over linear memory and the
  globals, answering the typed results or `Interrupted` where the run traps or
  reaches past linear memory.
- `RngdMachine::try_from(&program)` lays linear memory and the globals ahead of
  compilation.

A bulk memory operation runs on the transfer engine as a `DMA_W` to the fused
engines of the cluster and its `WAIT`. The base families run on the PE core.

## Inside the crate

| Module     | Content                                                         |
| ---------- | --------------------------------------------------------------- |
| `arch`     | the device architectures, RNGD first: the PEs of a cluster      |
| `consts`   | the families, the TUC opcodes and the `DMA_W` words             |
| `emit`     | the Emitter: each spelled instruction joins the open record     |
| `schedule` | the TUC command and operand ring of a record's device stages    |
| `run`      | the run of a record over linear memory and the globals          |

The knowledge base of the device, the driver and the compiler lives in
[docs/furiosa/rngd](docs/furiosa/rngd/README.md).

## Extension instructions on the card

`RngdMachine` accelerates the extension instructions whose device composition
the card holds, each named by its set and its name, the selector of every
instruction in its name: the memory copies and the fill on the transfer
engines; the binary32 sum, dot product and `axpy` of the matrix set, the
binary32 functions of the math set and the binary32 runs of the vector set
(`map_f32_*`, `zip_f32_*`, `reduce_f32_*`) on the vector unit; the runs of the
function set on the Exp unit and the FPU, with `exp2_f32_run_within_micro`,
`log2_f32_run_within_micro`, `rsqrt_f32_run_within_micro`,
`silu_f32_run_within_micro` and `gelu_f32_run_within_milli` on the units of
one Map Single Main (Mul0 and the Exp unit, the FPU Log and Mul0, the FPU
Sqrt and the divider, the FPU Sigmoid and the ring product, the FPU Erf,
the FMA, Mul1 and the divider); the product of two binary32 matrices
on the DPE. The lane, tensor and transfer instructions take the rows of the
official compositions as plans: the integer widenings of a run on the
fetch conversions (the float widenings and narrowings keep their bodies:
the card answers apart from them in some bit, the narrowings over zero,
subnormal, infinite and NaN inputs), the bitwise and integer runs on the Logic
and FXP units, `select_f32` on the Select row, the gated activations and
`gated_clamped_silu_f32_within_milli` on the Gated row, `rms_norm_f32_within_milli`,
`rms_norm_offset_f32_within_milli` (its offset attribute: the gain plus one), `layer_norm_f32_within_milli`
and `residual_rms_norm_f32_within_milli` on the Normalize row, `quantize_i8_f32` on the
Quantize row, the eight scans on the Scan row,
`rows_softmax_f32_within_micro` and `rows_softmax_f32_within_milli` on the
Softmax row, `rows_mean_f32_within_milli` on the Reduce row (the statistic
Main of the official RMS statistic with its divider by the row width), `compact_f32` and `compact_positions_f32` on the Compact row
(the count lands in the scratch of the run, and the session reads it back
as the answer of the call), `top_largest_f32` and
`top_smallest_f32` on the Top K row, the poolings on the Pooling row,
`dequantize_mxfp4_bf16` on the vector units of the fused PEs in the
dequantization of the official mid_tokenwise_moe tasks (its BF16 rows
straight into linear memory, the DPE idle),
`rotate_f32` on the Rotate row, `attend_bf16_within_milli` on the Attend row, the
convolutions on the Convolution row, `gemm_grouped_bf16_within_milli` on the grouped
product, the BF16 products on the DPE, and the transposes, the strided copy
and the gather and scatter of rows on the transfer engines. The operator
set reaches the Map Ternary row with dense binary32 runs (every stride
one): `fma_f32`, `addcmul_f32`, `addcdiv_f32` and `clamp_f32`.

The dense set reaches the same rows through the operand records of its
calls, each operand read from linear memory (its address, its encoding, its
rank, its extents and its strides): the binary32 zips `zip_add_single`,
`zip_sub_single`, `zip_mul_single`, `zip_max_single` and `zip_min_single` on
the Map Binary row (the quotient keeps its body: the card quotient stands
apart from it in some bit), the maps `map_identity_single`,
`map_neg_single`, `map_abs_single`, `map_square_single`,
`map_reciprocal_single` (the divider), `map_relu_single` (Clip Max of 0),
`map_hard_sigmoid_single` (the divider by 6, Clip Add of 0.5, Clip Max of 0
and Clip Min of 1), `map_clamp_single` (Clip Max and Clip Min of its two
scalars) and `map_affine_single` (Mul0 of its first scalar, the FMA sum of
its second) on the Map Single row, `fold_max_single` on the reduce unit, `copy_kept` on the Convert row
(the transfer engines within one encoding; a copy across encodings keeps
its body), `fill` on the Fill row, `select`, `take` and `put`
on the Select, Gather and Scatter rows, `gemm_single` over two BF16
matrices on the DPE (a product of 256 channels or more, `DEAL_CHANNELS`,
deals its channels over both clusters, its bias row with them), and
`expert_linear` on the MXFP4 Gemm row: the vector
units dequantize the MXFP4 codes into BF16 rows of the scratch, the DPE
walks the product over them, and the vector unit adds the bias row to the
BF16 product rows, one card call a projection whose BF16 weights stay on
the card; a projection of 256 channels or more in whole flits of 16 a
cluster (`DEAL_MXFP4_RUN`) deals its channels over both clusters, each
dequantizing half the weights. These are the rows whose card answer equals
the fallback answer bit for bit; a sum in another order or a function on the
Exp unit or the FPU keeps the dense body, which names no tolerance class.
A map, a fill or a take of fewer than 4096 output elements, and a put of
fewer than 4096 source elements (`DENSE_LEAST`, a decode step of one
position), runs its body on the host, which costs less than one card call;
so does a zip of fewer than 16384 output elements (`DENSE_ZIP_LEAST`), the
residual sum of a decode step, which the host norm reads next. A
copy keeps its card row at every size: the GPT-OSS-20B serve answers the
official ids only with its small copies on the card.

The attention of a decoder, `attention` and `attention_biased`, reaches the
Attend row as the official attention tasks compose it where its mask stands
causal over the last query positions: the grouped query heads of a
position-major query, the keys and the values read in place in the
head-major cache (each key head its own run of positions) or position-major,
and the position-major output. A call of more query positions than the 256
query rows of one run (`DEALT_SLICES`) takes runs of query positions of its
own, each reading the rows of its queries in the BF16 mask in place. One run
over the head-major cache reads its keys up to a whole flit of 16 positions,
the keys past the count hidden through the Lengths slot, so a decode step
takes the decode attention composition of the official tasks, one run of
the text for each four key heads (`CELLS_DMA`). Every other
call of them runs its body on the host in one call.

The gated activation `gated_silu` of a BF16 or binary32 gate and BF16 runs of
4096 output elements or more (`DENSE_LEAST`) reaches the Gated row as the
official MLP Mains compose it: the SiLU Main of the gate in its lane
committed in BF16, then the pair Main of its product with the up
projection. A call whose slices pass the 64 of the lead PE at more than
14336 elements a slice (`GATED_SEGMENT`), such as the prefill of a long
prompt, takes the row in parts of whole rows, one run of its text a part. A
call of fewer elements runs its body on the host, which costs less than one
card call, and every other call of it runs its body on the host in one
call, as do the layer functions `rms_norm`, `rms_norm_wide`,
`gated_clamped`, `rotary_cos_sin` and `rotary_embedding`: one host call each
in place of the instructions their bodies compose.

The cache write `cache_update` of 4096 source elements or more
(`DENSE_LEAST`) in heads of 128 channels or more (`DENSE_CACHE_CHANNELS`) at
positions one after the other, the keys and the values of a prefill step,
reaches the Convert row of the transfer engines as the official cache
writes of the tokenwise tasks move them: the keys and then the values, each
one strided copy from its head-major view into the window of the cache from
the first position, one run of its text each. A smaller call, a decode
step, and a call of narrower heads run their body on the host.

A call whose shape the row leaves runs the fallback body of its instruction
through the specialized trait of its set, over linear memory; a record whose
bulk copy names a region or a length no parameter holds runs off the card
whole. The card session (feature `linux`) carries every row, polling the
completion queue of its ring for the end of each card command, so the
completion work of the PE queue and the channels runs at its next entry of
the ring; without it each call runs its fallback body. The session gathers
the pages of linear memory into transparent huge pages of the host ahead of
its write watch, so the page map scan of each call walks one entry a huge
page of the rows the node leaves unwritten.
