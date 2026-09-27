# RNGD Model Architecture and Checkpoint Encoding Usage

**Contents**

- [1. Scope](#section-1)
- [2. CALLING CONVENTION](#section-2)
- [3. USAGE](#section-3)
- [4. EXPECTED RESULTS](#section-4)
- [5. EXAMPLES](#section-5)
- [6. Evidence](#section-6)

<a id="section-1"></a>

## 1. Scope

This specification defines how a caller runs one decoder architecture under
one checkpoint encoding on RNGD: the bytes the caller places in device
memory, the field widths and offsets those bytes occupy, the ordered calls
that make the chip decode one prompt, the values the hardware answers for
every checkpoint encoding, and worked examples reproduced byte for byte from
a device run.

The unit under specification is the architecture case. A case pairs one
entry of `ARCHITECTURES` with one `CheckpointEncoding`, declared in
`src/arch/furiosa/rngd/model.rs`. Checkpoint packing, the packed-stream
digest and the receipt record are declared in
`src/arch/furiosa/rngd/tensor.rs`. The driver that runs the whole case list
in one session is `examples/rngd-architectures-probe.rs`.

Every number in sections 4 and 5 is taken from `architectures.jsonl`,
sha256
`1b2e49fddecd3716b11d2474331c8c3614bf14b24bcfad7475deff6c03e6b3e1`,
34 JSON lines printed by `rngd-architectures-probe CHIP BOOT FIRMWARE` in
one session on the accelerator host, where that session wrote them to
`/mnt/build/polytime-npu-work/runs/architectures.jsonl`. The repository
carries the same 34 lines under the same digest, at
`tests/reference/runs/architectures.jsonl` inside this crate, and a reader
of this specification opens that file. Each number carries the
line of that file that answers it. Section 6 states exactly what that run
reaches and what it leaves open.

<a id="section-2"></a>

## 2. CALLING CONVENTION

### 2.1 Device window

The caller owns a 64 KiB DRAM window, declared at model.rs:83-86, and
places two records in it.

| Name | Address | Source |
| --- | --- | --- |
| `ARCHITECTURE_PROBE_WINDOW` | `0xc0109a0000` | model.rs:86 |
| `ARCHITECTURE_PROBE_SOURCE` | `0xc0109a0000` | model.rs:89 |
| `ARCHITECTURE_PROBE_RESULT` | `0xc0109a8000` | model.rs:94 |

`ARCHITECTURE_PROBE_SOURCE` holds the 256-byte receipt the caller uploads.
`ARCHITECTURE_PROBE_RESULT` holds the 256 zero bytes the caller uploads
before the task runs and the 256 bytes the caller reads back after it
retires. The window sits above every other probe arena, so an architecture
case and any other hardware probe hold separate device memory.

### 2.2 Identity record

`Architecture::identity` writes a 32-byte record, `IDENTITY_BYTES` at
model.rs:97, laid out at model.rs:1253-1266.

| Byte range | Width | Content | Source |
| --- | --- | --- | --- |
| 0 | 1 | Case index in `model::cases()` order | model.rs:1259 |
| 1 | 1 | Count of Ollama catalog families, `0xff` above 254 | model.rs:1260 |
| 2..16 | 14 | Axis codes, in `AXIS_NAMES` order | model.rs:1262 |
| 16 | 1 | `CheckpointEncoding::code` | model.rs:1263 |
| 17..24 | 7 | Zero | model.rs:1258 |
| 24..32 | 8 | The ASCII marker `ARCHPROB` | model.rs:1264 |

`record[2 + codes.len()]` at model.rs:1263 is byte 16, because
`Architecture::axis_codes` answers fourteen codes. Bytes 17 through 24 keep
the zero `record` opens with at model.rs:1258, which no later write reaches.

The fourteen axis codes occupy bytes 2 through 15 in the order
`AXIS_NAMES` declares at model.rs:1150-1165, which is the order
`Architecture::axis_codes` emits at model.rs:1210-1226.

| Byte | Axis | Code source |
| --- | --- | --- |
| 2 | `attention_shape` | model.rs:138 |
| 3 | `head_norm` | model.rs:252 |
| 4 | `normalization` | model.rs:319 |
| 5 | `residual_form` | model.rs:397 |
| 6 | `feed_forward` | model.rs:574 |
| 7 | `rotary` | model.rs:728 |
| 8 | `mask` | model.rs:821 |
| 9 | `attention_logits` | model.rs:881 |
| 10 | `attention_scale` | model.rs:923 |
| 11 | `logit_policy` | model.rs:959 |
| 12 | `projection_bias` | model.rs:994 |
| 13 | `embedding` | model.rs:447 |
| 14 | `vocabulary_head` | model.rs:485 |
| 15 | `mixer` | model.rs:186 |

An axis code is a `u8` below the length of that axis `ALL` array, and the
codes of one axis are a permutation of `0..ALL.len()`. Thirteen axes number
their values in `ALL` order. `feed_forward` does not: `mlp-gelu-tanh` holds
`ALL` position 4 and carries code 7, `mixture-softmax-top-k` position 5 and
code 4, `mixture-softmax-shared` position 6 and code 5, and
`mixture-sigmoid-shared` position 7 and code 6, at model.rs:536-549 against
model.rs:574-589.

### 2.3 Checkpoint encoding codes

`CheckpointEncoding::ALL` at model.rs:1037-1044 fixes the code, the label,
the published file type, the block geometry and the dedicated case name.

| Code | Label | File type | Values per block | Bytes per block |
| --- | --- | --- | --- | --- |
| 0 | `f16` | `F16` | 1 | 2 |
| 1 | `bf16` | `BF16` | 1 | 2 |
| 2 | `q8-0` | `Q8_0` | 32 | 34 |
| 3 | `q4-0` | `Q4_0` | 32 | 18 |
| 4 | `q4-k-m` | `Q4_K_M` | 256 | 144 |
| 5 | `mxfp4` | `MXFP4` | 32 | 17 |

The label comes from model.rs:1047-1056, the file type from
model.rs:1060-1069, the code from model.rs:1073-1082, the block value count
from model.rs:1085-1091 and the block byte count from model.rs:1094-1102.
The dedicated case name `encoding-<label>` comes from model.rs:1112-1121.
Each block geometry sits on its own line: the value counts 1, 32 and 256 at
model.rs:1087, model.rs:1088 and model.rs:1089, and the byte counts 2, 34,
18, 144 and 17 at model.rs:1096, model.rs:1097, model.rs:1098, model.rs:1099
and model.rs:1100. Section 4.3 reads the 144 at model.rs:1099.

One tensor of `values` elements occupies
`values.div_ceil(block_values) * block_bytes` bytes, at model.rs:1106-1108.
A checkpoint packs each tensor separately and concatenates the packed
tensors in name order, so a checkpoint of `t` tensors rounds up `t` times.

### 2.4 Receipt record

`SyntheticCheckpoint::receipt` writes a 256-byte record, `RECEIPT_BYTES` at
tensor.rs:1044, laid out at tensor.rs:1636-1650.

| Byte range | Width | Content |
| --- | --- | --- |
| 0..32 | 32 | The identity record of section 2.2 |
| 32..64 | 32 | The packed-stream digest of section 2.5 |
| 64..256 | 192 | The leading bytes of the packed stream |

`WITNESS_BYTES` is 192 at tensor.rs:1047. A packed stream shorter than 192
bytes fills the witness from its start and leaves the remaining bytes zero.

### 2.5 Packed-stream digest

`SyntheticCheckpoint::digest` at tensor.rs:1617-1630 answers a 32-byte
record from four 64-bit lanes. Lane `k` absorbs the stream bytes whose index
leaves remainder `k` on division by four. Each lane starts at the
Fowler-Noll-Vo offset basis `0xcbf29ce484222325`, and each absorbed byte
sets `lane = (lane ^ byte) * 0x100000001b3` in wrapping arithmetic. The four
lanes land in the record as little-endian 8-byte groups, lane 0 first. One
changed stream byte therefore moves the record.

### 2.6 Transfer descriptor

`task::dma_copy_rows` at task.rs:46-64 encodes the Tensor DMA descriptor the
case launches.

| Descriptor field | Value |
| --- | --- |
| `source` | `ARCHITECTURE_PROBE_SOURCE` |
| `destination` | `ARCHITECTURE_PROBE_RESULT` |
| `source_limits` | `[8, 1, 1, 1, 1, 1, 1, 1]` |
| `source_strides` | `[32, 0, 0, 0, 0, 0, 0, 0]` |
| `destination_limits` | `[8, 1, 1, 1, 1, 1, 1, 1]` |
| `destination_strides` | `[32, 0, 0, 0, 0, 0, 0, 0]` |

The first-axis limit is `RECEIPT_BYTES / 32`, which is 8. The first-axis
stride is 32 bytes on both sides, because the SRAM path requires a 32-byte
first-axis stride even at limit 1. `dma_descriptor_task` at task.rs:73 wraps
the 256-byte descriptor in a 512-byte task that requires an idle TUC queue,
exclusive ownership of registers 0 through 3 and a task load address aligned
to 256 bytes. The task answers status 1 when the queue is busy, 2 when
polling expires and 0 after DMA_W and WAIT leave the queue.

### 2.7 Session entry point

`Session::execute_task` at runtime.rs:524-536 takes the task bytes, the
uploads as `(device address, bytes)` pairs, the device address to read from
and the host buffer to read into. It writes every upload, launches the task
and reads the output range. The caller supplies two uploads for an
architecture case: the receipt at `ARCHITECTURE_PROBE_SOURCE` and 256 zero
bytes at `ARCHITECTURE_PROBE_RESULT`.

<a id="section-3"></a>

## 3. USAGE

One unit of work is one case: one architecture decoded under one checkpoint
encoding, from a three-token prompt to a 16-entry logit vector, with a
device-resident receipt of the encoded checkpoint that ran.

### 3.1 What the caller supplies

| Input | Value | Source |
| --- | --- | --- |
| Case | One entry of `model::cases()` | model.rs:2634 |
| Case index | Its position in that array | model.rs:2610 |
| Plan | `Plan::uniform` over `Dimensions::tiny` | probe:2114-2121 |
| Constants | `Constants::PROBE` | tensor.rs:589 |
| Checkpoint | `SyntheticCheckpoint::build_encoded` | tensor.rs:1105 |
| Prompt | `SyntheticCheckpoint::prompt` | tensor.rs:1682 |
| Device window | The two addresses of section 2.1 | model.rs:86-94 |

`model::cases()` answers `CASE_COUNT` cases at model.rs:2626: every entry of
`ARCHITECTURES` under the encoding its table position selects, followed by
one dedicated case for each encoding that holds the architecture axes fixed.
`CASE_COUNT` is therefore `ARCHITECTURES.len() + CheckpointEncoding::ALL
.len()`, and the dedicated cases separate the encoding from everything else
the decoder does.

### 3.2 The ordered sequence

1. Take the case and its index from `model::cases()`.
2. Build the plan: `Dimensions::tiny(architecture)`, then
   `Plan::uniform(architecture, dimensions, Constants::PROBE)`. An
   architecture whose rotary is `LongRope` also carries a `LongRope` scheme
   over `dimensions.rope_dim / 2` pairs.
3. Build the checkpoint with `SyntheticCheckpoint::build_encoded
   (architecture, encoding)`. Every source value lands on a multiple of one
   eighth inside a unit interval, and each tensor holds the values its
   encoding reproduces.
4. Build the identity with `case.identity(index)`, which writes the 32 bytes
   of section 2.2.
5. Build the receipt with `checkpoint.receipt(&identity)`, which writes the
   256 bytes of section 2.4.
6. Encode the transfer with `task::dma_copy_rows(ARCHITECTURE_PROBE_SOURCE,
   ARCHITECTURE_PROBE_RESULT, 8)`.
7. Run it with `Session::execute_task`, uploading the receipt at
   `ARCHITECTURE_PROBE_SOURCE` and 256 zero bytes at
   `ARCHITECTURE_PROBE_RESULT`, reading 256 bytes back from
   `ARCHITECTURE_PROBE_RESULT`.
8. Compare the readback with the receipt. Equality publishes the identity
   and the receipt, so the chip holds the encoded checkpoint that ran.
9. Decode with `decoder::logits(session, &plan, &mut cached, &prompt)` at
   decoder.rs:2400. Every linear projection runs through
   `Session::matvec_large` on the DPE, and every normalization, activation,
   softmax, gate and residual sum runs through `compute::Program` on the
   floating-point cluster.
10. Compare the answered logits against the software model of the same case
    under the rule of section 4.1.

### 3.3 What the caller gets back

One row per case, carrying the case identity, the encoded checkpoint and
both logit vectors.

| Field | Width | Meaning |
| --- | --- | --- |
| `case` | text | Case name, unique inside one run |
| `index` | integer | Position in `model::cases()` order |
| `architecture` | text | Architecture the case ran |
| `axes` | 15 labels | Fourteen architecture axes and the encoding |
| `checkpoint_encoding` | text | Label of section 2.3 |
| `checkpoint_file_type` | text | Published file type of section 2.3 |
| `catalog_families` | list | Ollama families this architecture decodes |
| `identity` | 64 hex | The 32 bytes of section 2.2 |
| `checkpoint_digest` | 64 hex | The 32 bytes of section 2.5 |
| `receipt` | 512 hex | The 256 bytes of section 2.4 |
| `encoded_bytes` | integer | Length of the packed stream |
| `checkpoint_values` | integer | Count of checkpoint elements |
| `tensors` | integer | Count of packed tensors |
| `prompt` | 3 integers | Token identifiers the case decodes |
| `logits` | 16 floats | The vector the accelerator answers |
| `model_logits` | 16 floats | The vector the software model answers |
| `argmax` | integer | Index the accelerator vector selects |
| `model_argmax` | integer | Index the model vector selects |
| `max_absolute_difference` | float | Peak difference between them |
| `tolerance` | float | Base agreement bound, `1/64` |
| `identity_published` | boolean | The readback equals the receipt |
| `receipt_published` | boolean | The readback equals the receipt |
| `matches_model` | boolean | The rule of section 4.1 holds |

`axes` carries one entry per `AXIS_NAMES` name followed by
`ENCODING_AXIS_NAME`, at probe:2160-2167, so a row a run prints today carries
fifteen. The run of section 6.1 predates three of those names and carries
twelve.

A case whose host side refuses, and a case whose accelerator run refuses,
answer `error` in place of the fields the refused stage would have filled.
The driver prints one row for every case it reaches, so a single refusing
architecture leaves the rest of the sweep intact.

<a id="section-4"></a>

## 4. EXPECTED RESULTS

### 4.1 Agreement rule

A case matches when all five conditions hold, at probe:2257-2272.

1. The readback equals the receipt.
2. Every answered logit is finite.
3. The answered vector and the model vector carry the same length.
4. `max_absolute_difference <= tolerance * (1 + peak)`, where `peak` is the
   largest absolute value in `model_logits` and `tolerance` is `1/64`.
5. `argmax` equals `model_argmax`.

This rule reproduces `matches_model` on all 32 complete rows of the run, and
on none of them does it disagree. Line 1 carries
`max_absolute_difference` `0.4905548095703125` against a peak of
`2.472726821899414`, so its bound is `0.054261356592178345` and its
`matches_model` is `false`.

### 4.2 Per-encoding answers

The table carries all 32 complete rows of the run, one row per case, and
the two refusing cases appear in section 4.5 instead. `Tensors` is the row's
`tensors` and `Bytes` its `encoded_bytes`, the host-side shape the chip
received, and `peak diff` is `max_absolute_difference`, the device answer.
Section 4.3 carries `checkpoint_values` for one case of every encoding.

| Line | Case | Encoding | Tensors | Bytes | Peak diff |
| --- | --- | --- | --- | --- | --- |
| 1 | llama-grouped-query | f16 | 25 | 10528 | 0.4905548095703125 |
| 7 | dynamic-ntk-rope | f16 | 25 | 11552 | 0.8546142578125 |
| 13 | cohere-parallel-block | f16 | 33 | 10592 | 0.7439346313476562 |
| 19 | granite-scaled-residual | f16 | 25 | 10528 | 0.0 |
| 25 | deepseek-latent-attention | f16 | 57 | 35760 | 0.413818359375 |
| 31 | gemma-multi-head-unit-offset | f16 | 25 | 11552 | 0.352783203125 |
| 2 | llama-multi-head | bf16 | 25 | 11552 | 0.427001953125 |
| 8 | partial-rotary | bf16 | 25 | 10528 | 1.034637451171875 |
| 14 | cohere2-sliding-interleave | bf16 | 25 | 10528 | 0.42242431640625 |
| 26 | gpt-oss-attention-sink | bf16 | 55 | 29376 | 0.71514892578125 |
| 32 | gemma3-bidirectional-embedding | bf16 | 29 | 10560 | 0.2958984375 |
| 3 | llama-multi-query | q8-0 | 25 | 5474 | 0.21789002418518066 |
| 9 | llama4-no-positional-mixture | q8-0 | 53 | 19006 | 0.837677001953125 |
| 15 | mistral-sliding-window | q8-0 | 25 | 5746 | 0.49277782440185547 |
| 21 | phi2-parallel-layernorm | q8-0 | 44 | 5916 | 0.10395002365112305 |
| 27 | qwen3-next-gated-recurrent | q8-0 | 53 | 19550 | 1.3054051399230957 |
| 4 | llama3-rope-scaling | q4-0 | 25 | 3042 | 0.3980712890625 |
| 10 | learned-absolute-positions | q4-0 | 45 | 2772 | 0.394805908203125 |
| 16 | gemma-unit-offset-norm | q4-0 | 25 | 2898 | 3.0400390625 |
| 22 | nemotron-squared-relu | q4-0 | 32 | 2628 | 0.43928611278533936 |
| 28 | bert-bidirectional-encoder | q4-0 | 45 | 3204 | 0.62188720703125 |
| 34 | phi2-qk-layernorm | q4-0 | 52 | 3276 | 0.193603515625 |
| 5 | linear-rope-scaling | q4-k-m | 25 | 4464 | 0.3586156368255615 |
| 11 | qwen2-projection-bias | q4-k-m | 31 | 5328 | 0.21737229824066162 |
| 17 | gemma2-soft-capped-logits | q4-k-m | 25 | 4464 | 0.47336339950561523 |
| 23 | mixtral-softmax-routing | q4-k-m | 47 | 10224 | 0.8691298961639404 |
| 29 | starcoder2-layernorm-rope | q4-k-m | 44 | 6912 | 0.5502572059631348 |
| 6 | yarn-rope-scaling | mxfp4 | 25 | 2873 | 0.5074462890625 |
| 12 | qwen3-query-key-norm | mxfp4 | 29 | 2941 | 0.4599609375 |
| 18 | gemma3-local-global-rope | mxfp4 | 29 | 2941 | 0.58209228515625 |
| 24 | granitemoe-shared-expert | mxfp4 | 53 | 9503 | 0.0 |
| 30 | nomic-bert-mixture | mxfp4 | 80 | 8704 | 0.922515869140625 |

Two rows answer exactly: line 19 and line 24 answer `0.0`, and their
`logits` equal their `model_logits` entry by entry. They are the run's only
two rows whose `matches_model` is true. The largest answer of the run is
line 16 at `3.0400390625` and the next largest is line 27 at
`1.3054051399230957`.

### 4.3 Encoding block geometry the run confirms

The byte counts above follow the per-tensor rule of section 2.3.

| Encoding | Line | Values | Bytes | Rule |
| --- | --- | --- | --- | --- |
| f16 | 19 | 5264 | 10528 | `5264 * 2` |
| bf16 | 2 | 5776 | 11552 | `5776 * 2` |
| q8-0 | 3 | 5008 | 5474 | `161 blocks * 34` |
| q4-0 | 4 | 5264 | 3042 | `169 blocks * 18` |
| q4-k-m | 5 | 5264 | 4464 | `31 blocks * 144` |
| mxfp4 | 6 | 5264 | 2873 | `169 blocks * 17` |

Packing one tensor of 5008 values as `q8-0` would take 157 blocks, and one
tensor of 5264 values as `q4-0` would take 165, as `q4-k-m` 21 and as
`mxfp4` 165. The run answers 161, 169, 31 and 169 because each of the 25
tensors rounds up on its own.

Every one of the 34 rows divides the same way. Its `encoded_bytes` is a
whole multiple of its encoding's block byte count, and the quotient sits
between `checkpoint_values` divided by the block value count and rounded up,
which is the count one tensor would need, and that count plus `tensors`
minus one, which is the count reached when every tensor rounds up alone.

### 4.4 Published receipt

Every one of the 32 complete rows answers `identity_published` true and
`receipt_published` true, so the 256-byte readback equalled the uploaded
receipt on every case the accelerator ran. Every one of those rows answers
a 16-entry finite `logits` vector, and 28 of the 32 answer an `argmax`
equal to `model_argmax`. The four that disagree are line 12
`qwen3-query-key-norm`, 9 against 15, line 16 `gemma-unit-offset-norm`, 5
against 12, line 25 `deepseek-latent-attention`, 1 against 2, and line 26
`gpt-oss-attention-sink`, 3 against 2.

### 4.5 Refusals

Two cases of the run answered an `error` in place of their device fields.

| Line | Case | Encoding |
| --- | --- | --- |
| 20 | olmo2-post-norm | bf16 |
| 33 | gemma3n-altup-per-layer | q8-0 |

Line 20 answers `head normalization weight length disagrees`. Line 33
answers `the weight source carries no per-layer input table`.

Both rows carry their `identity`, `checkpoint_digest`, `receipt`,
`encoded_bytes`, `checkpoint_values`, `tensors` and `model_logits`, so the
host side of each case completed and the refusal came from the accelerator
run alone.

<a id="section-5"></a>

## 5. EXAMPLES

Every example below is reproduced from `architectures.jsonl`. Each example
names its case, its checkpoint encoding, the line of that file the bytes and
the answer come from, and the packed-stream digest of section 2.5 that the
line carries. All six checkpoint encodings appear.

The run predates three additions to `AXIS_NAMES`, so its identity records
carry eleven axis codes in bytes 2 through 12 and place the encoding code at
byte 13, in place of the fourteen codes and byte 16 of section 2.2. The
eleven codes it carries are the first eleven rows of the table in section
2.2, in that order. The marker at bytes 24 through 32, the digest at bytes
32 through 64 and the witness at bytes 64 through 256 are unchanged.

### 5.1 granite-scaled-residual under f16

- case: granite-scaled-residual
- checkpoint encoding: f16
- run-file line: 19
- digest: c551c83366ecda2fed1c220d9bcdb7ed0506cbf8297096de5f040ef06d9586b7

Input. The prompt is `[7, 11, 1]`. The checkpoint packs 25 tensors holding
5264 values into 10528 bytes. The 256 receipt bytes the caller uploads to
`0xc0109a0000` are

```
1201010000010000000001010000000000000000000000004152434850524f42
c551c83366ecda2fed1c220d9bcdb7ed0506cbf8297096de5f040ef06d9586b7
00b000b40030003600b600b4003000b400b600000036003400340000003600b8
0038003000b400b600b600b000300030003800b400000038003600b400b40000
003400b00034003600b800000000003600b60036000000360030000000340036
00b600b800b0000000b400b000380038003400b400000034003600b600b000b8
003400b600b4003600b600380038000000b00038003400340030000000b00038
00b400340034000000b0003600360036000000b4000000b400360036000000b0
```

Byte 0 is `0x12`, the case index 18. Byte 1 is `0x01`, one catalog family.
The first eight witness halves `00b0 00b4 0030 0036 00b6 00b4 0030 00b4`
decode as binary16 to `-0.125, -0.25, 0.125, 0.375, -0.375, -0.25, 0.125,
-0.25`, each a multiple of one eighth.

Hardware answer. The readback equalled the receipt, so `identity_published`
and `receipt_published` are true. The accelerator answered

```
[ 1.4588356018066406,  0.2950630187988281, -1.7278060913085938,
  0.12546157836914062, 0.5123291015625,    -0.392486572265625,
  0.47115325927734375, 0.4893150329589844, -0.7660331726074219,
  1.610321044921875,   0.30054473876953125, 0.5882034301757812,
 -1.3832588195800781, -0.8437156677246094, -0.18911361694335938,
  1.2821273803710938]
```

which equals `model_logits` entry by entry. `max_absolute_difference` is
`0.0`, the peak is `1.7278060913085938`, the bound is
`0.042621970176696777`, `argmax` and `model_argmax` are both 9, and
`matches_model` is true.

### 5.2 granitemoe-shared-expert under mxfp4

- case: granitemoe-shared-expert
- checkpoint encoding: mxfp4
- run-file line: 24
- digest: 7e0e4167fbf8940743dded260cbbeb25565481f5386aec277a365434a9a6e980

Input. The prompt is `[4, 4, 5]`. The checkpoint packs 53 tensors holding
17688 values into 9503 bytes. The 256 receipt bytes are

```
1701010000010500000001010005000000000000000000004152434850524f42
7e0e4167fbf8940743dded260cbbeb25565481f5386aec277a365434a9a6e980
7cc0a2656cdc666ee54c6d20eaea5446027c5eed45ea5a00a42de6c062ddaaae
d06c7cd42e46c5cc4e052cad4c50654054aeec7cde420040d2e426ed46e0ce2a
5225e2aa7cce20ecca4d54e022066e4ee5d66265d57c0e6620d065d20c6a2da4
4c2a2e6ade647c02eddeeeee2ed4ca265d045caac46a0d7c0e654064d4a642a4
0cc620c526a640e57d050606050606060605050606060505067c0a4d5aee2aae
40d5c42406e2ad222cd67cd22d6ee6ea5dc6c2eac0ead52400e0e27c24d0dca4
```

Byte 0 is `0x17`, the case index 23, and byte 13 is `0x05`, the encoding
code for `mxfp4`. The witness opens on byte `0x7c`, the
eight-bit exponent scale of the first 32-value MXFP4 block, followed by the
16 bytes of packed four-bit floats that block carries.

Hardware answer. The readback equalled the receipt. The accelerator
answered

```
[ 1.6811599731445312, -0.07855224609375,    1.09112548828125,
 -0.16175079345703125, 0.5698928833007812, -0.5108642578125,
  1.8830337524414062, -1.0259857177734375, -0.20061492919921875,
 -0.9348220825195312,  0.5550155639648438, -0.6261749267578125,
  0.37071990966796875, -2.1797103881835938, -0.0321807861328125,
  0.3111419677734375]
```

which equals `model_logits` entry by entry. `max_absolute_difference` is
`0.0`, the peak is `2.1797103881835938`, the bound is
`0.049682974815368652`, `argmax` and `model_argmax` are both 6, and
`matches_model` is true.

### 5.3 llama-multi-query under q8-0

- case: llama-multi-query
- checkpoint encoding: q8-0
- run-file line: 3
- digest: c230c559352d89cf9495dc5a21a0012c2a8fe20ae93cf00c0f8fe4299417f59d

Input. The prompt is `[3, 7, 2]`. The checkpoint packs 25 tensors holding
5008 values into 5474 bytes. The 256 receipt bytes are

```
0200020000000000000000000002000000000000000000004152434850524f42
c230c559352d89cf9495dc5a21a0012c2a8fe20ae93cf00c0f8fe4299417f59d
081c4081e0e081a1207f00c07f00e07fe0c0c07f005fc000a15f812040c0a140
5f81081c5fe07fc08120e020007f00e02020405fe0a1e040207f4081c0c05f7f
2020c000081c0081c0e05f5f81a120817f008120402040817f20815f5f81c07f
7fe0c0e040e0081c00e0a15fc081405fe05f81a1e0815f40818120208120c081
7f5fc07fa17f81c0081ca1e081e000205f405fc07f405f7f7fc000a120e040a1
20a181407f7f81c0c020081c207f20c000c07f7f7fe0c07fa1205f814040a140
```

Byte 0 is `0x02`, the case index 2. Byte 1 is `0x00`, no catalog family.
Byte 2 is `0x02`, the attention-shape code for `multi-query`, and byte 13 is
`0x02`, the encoding code for `q8-0`.
The witness opens on the binary16 scale `081c`, which is
`0.003936767578125`, followed by the 32 signed quants of the first block.
The first eight are `64, -127, -32, -32, -127, -95, 32, 127`, which the
scale reproduces as `0.251953, -0.499969, -0.125977, -0.125977, -0.499969,
-0.373993, 0.125977, 0.499969`.

Hardware answer. The readback equalled the receipt. The accelerator
answered `argmax` 12, which equals `model_argmax`, with
`max_absolute_difference` `0.21789002418518066` against a peak of
`2.5056180953979492` and a bound of `0.054775282740592957`. Condition 4 of
section 4.1 therefore fails and `matches_model` is false.

### 5.4 llama3-rope-scaling under q4-0

- case: llama3-rope-scaling
- checkpoint encoding: q4-0
- run-file line: 4
- digest: 483112e7962dae2cf2dbee098e96548a9879e9e65cd71b85ecd83901c65eb358

Input. The prompt is `[12, 6, 8]`. The checkpoint packs 25 tensors holding
5264 values into 3042 bytes. The 256 receipt bytes are

```
0300010000000002000000000003000000000000000000004152434850524f42
483112e7962dae2cf2dbee098e96548a9879e9e65cd71b85ecd83901c65eb358
002cf0ef2e22a4faaa2a6482224a8846af42002cfe66ca46c6aca6088280e4aa
20a62cca00ac82c602a00efe684eaca4c86fc6cc8c28002c0604000846af8f8f
00468afc4eafff0e00ac4844000628c6fec6c0400a0464e6ff4600acfcaa4604
c8ccf68c886a802eea0684f4002cf2cca68084c4a80a880a628888c840cf00ac
c0c8c2662e484cc06e00404fa6a40e4e00b18081838182828083838383828382
828300ac686acacc048e42e8e08e26f4f4e20ece002c4cf6c40080a6a80402c0
```

Byte 0 is `0x03`, the case index 3. Byte 7 is `0x02`, the rotary code for
`llama3`, and byte 13 is `0x03`, the encoding code for `q4-0`.
The witness opens on the binary16 scale `002c`, which is
`0.0625`, followed by the 16 bytes of packed nibble pairs. The first eight
low nibbles carry an offset of eight and decode as `-8, 7, 6, -6, -4, 2, 2,
2`, which the scale reproduces as `-0.5, 0.4375, 0.375, -0.375, -0.25,
0.125, 0.125, 0.125`.

Hardware answer. The readback equalled the receipt. The accelerator
answered `argmax` 11, which equals `model_argmax`, with
`max_absolute_difference` `0.3980712890625` against a peak of
`2.8284912109375` and a bound of `0.059820175170898438`, so
`matches_model` is false.

### 5.5 linear-rope-scaling under q4-k-m

- case: linear-rope-scaling
- checkpoint encoding: q4-k-m
- run-file line: 5
- digest: 331edff99529068b4d99c41d958b8e7baad71236fee39edaebf47eb2a29114de

Input. The prompt is `[12, 4, 5]`. The checkpoint packs 25 tensors holding
5264 values into 4464 bytes. The 256 receipt bytes are

```
0400010000000001000000000004000000000000000000004152434850524f42
331edff99529068b4d99c41d958b8e7baad71236fee39edaebf47eb2a29114de
56141020fffffff7ffffffffffffffff262f7f27d604d69b949d6440627064d4
9b4277f6ff229b4db444264f97f994020d06d74bff2997b92fb0d9906f94ddb0
b7474f0bbbd7d7f064472b27442fb9b647274f26b26d6b76f9b4994bbb2007f0
26b02f0644202b9b2b27227079b44b22d69f7d0647d6d6b7069f206d4472b749
f0922ff09244642d6d66bb7d74dd942d261500803f0000000000000000000000
0d0c0d0a0c0b0f0f0e0f0a0f090d0e0f00000000000000000000000000000000
```

Byte 0 is `0x04`, the case index 4, and byte 13 is `0x04`, the encoding
code for `q4-k-m`. The witness opens on the binary16
superblock scale `5614`, which is `0.0010585784912109375`, and the
binary16 superblock minimum `1020`, which is `0.0079345703125`, followed by
the eight six-bit scale and minimum pairs and the 128 bytes of packed
nibbles that the 256-value superblock carries. The 31 superblocks of this
checkpoint occupy `31 * 144 = 4464` bytes, which the row confirms.

Hardware answer. The readback equalled the receipt. The accelerator
answered `argmax` 15, which equals `model_argmax`, with
`max_absolute_difference` `0.3586156368255615` against a peak of
`3.1721935272216797` and a bound of `0.065190523862838745`, so
`matches_model` is false.

### 5.6 llama-multi-head under bf16

- case: llama-multi-head
- checkpoint encoding: bf16
- run-file line: 2
- digest: 550e00e8a484778319ed2e9744c74d91c58967abefa1d362147c0ea58fdfe4d3

Input. The prompt is `[3, 8, 12]`. The checkpoint packs 25 tensors holding
5776 values into 11552 bytes. The 256 receipt bytes are

```
0100000000000000000000000001000000000000000000004152434850524f42
550e00e8a484778319ed2e9744c74d91c58967abefa1d362147c0ea58fdfe4d3
80be003f80be003f0000003f0000803e803e003f003e00000000003f0000003e
00be803e00bec0bec03e00bec03e003f803ec0be00bec03ec0be803e003fc03e
c03ec03e003ec0be80be003ec03ec0be803e00bf80be0000c03e003fc0be003f
00bfc03e00bf00bec0bec03ec0be003ec0be0000003e80be0000c03e003f003e
00be00bf0000803e00bfc03ec0be003e0000003e803e80bec0bec0bec0bec03e
803ec03ec03e803e00bf00be803e803e00be0000003ec0be00bfc0bec03e00be
```

Byte 0 is `0x01`, the case index 1. Byte 1 is `0x00`, no catalog family,
and byte 13 is `0x01`, the encoding code for `bf16`.
The first eight witness halves `80be 003f 80be 003f 0000 003f 0000 803e`
decode as brain float to `-0.25, 0.5, -0.25, 0.5, 0.0, 0.5, 0.0, 0.25`.

Hardware answer. The readback equalled the receipt. The accelerator
answered `argmax` 14, which equals `model_argmax`, with
`max_absolute_difference` `0.427001953125` against a peak of `3.515625` and
a bound of `0.070556640625`, so `matches_model` is false.

<a id="section-6"></a>

## 6. Evidence

### 6.1 The run this specification reads

`Path` below is relative to `contrib/polytime-machine-npu`, the crate this
document belongs to, and `Host path` is where the session that printed the
run wrote it on the accelerator host.

| Property | Value |
| --- | --- |
| Path | `tests/reference/runs/architectures.jsonl` |
| Host path | `/mnt/build/polytime-npu-work/runs/architectures.jsonl` |
| sha256 | `1b2e49fddecd3716b11d2474331c8c3614bf14b24bcfad7475deff6c03e6b3e1` |
| Lines | 34 |
| Indices | 0 through 33, contiguous, no repeat |
| Complete rows | 32 |
| Rows answering `error` | 2, at lines 20 and 33 |
| Rows answering `matches_model` true | 2, at lines 19 and 24 |
| Encodings reached | all six, at 6, 6, 6, 6, 5 and 5 rows |

### 6.2 What the run leaves open

The driver prints one row for every case it reaches, including a case whose
host side or accelerator run refuses, so a case with no row is a case the
driver never reached. The run prints index 33 last and then exits.
`/mnt/build/polytime-npu-work/runs/architectures.err` carries one line,

```
Error: Invalid("synthetic checkpoint tensor is absent")
```

which is the debug spelling of the `Error::Invalid` that
`SyntheticCheckpoint::packed` answers at tensor.rs:1591-1596 when a plan
reads a tensor name the encoder did not pack.

Held against the axis tables `model.rs` declares today, this run reaches
57 of the 80 enumerated architecture-axis values and all six checkpoint
encodings. The fourteen values it leaves untouched on the eleven axes its
rows carry are `feed_forward = mlp-gelu-tanh`, `mixture-clamped-swiglu`,
`mixture-sigmoid`, `mixture-sigmoid-top-one-shared` and
`mixture-sigmoid-shared-squared-relu`; `rotary = long-rope`,
`yarn-interleaved`, `default-local-only` and `partial-interleaved`;
`residual_form = post-norm-sum` and `parallel-block-split-norm`;
`head_norm = rms-norm-unweighted`; `mask = chunked`; and
`normalization = layer-norm-unit-offset`. The run carries no `embedding`,
`vocabulary_head` or `mixer` axis at all, so the nine values those three
axes declare stay untouched as well, which completes the 23 the run does
not reach.

The count follows from the rows alone. Across the 34 rows the eleven axes
carry 5, 6, 4, 6, 7, 11, 5, 3, 4, 3 and 3 distinct labels in `AXIS_NAMES`
order, which sums to 57, against the 5, 7, 5, 8, 12, 15, 6, 3, 4, 3 and 3
those axes enumerate, which sums to 71 and leaves the fourteen values named
above. The three axes the run carries no label for enumerate 2, 2 and 5,
which brings the source total to 80 and the untouched values to 23.

`/mnt/build/polytime-npu-work/runs/architectures-rehearsal.jsonl` carries a
modification time of 1790066067.115265234 seconds since the epoch against
the run file's 1790064951.873236078, so the rehearsal followed the run by
1115.24 seconds. Under the next revision of the source the rehearsal names
`phi2-gelu-tanh` and `phi2-qk-layernorm-gelu-tanh` as the two cases that
follow index 33 in the same order, and both carry `mlp-gelu-tanh`.

The count of cases the case table declared at the time of this run is not
recoverable from this host. The source has advanced at least twice since:
the rehearsal already prints 67 rows, over the same twelve axis labels the
run carries, and the source the crate carries today declares 79 cases
across fifteen axis labels. This specification therefore states where the
run stopped and which axis values it leaves untouched, and it does not
state a case count for the table the run executed.

### 6.3 Held against the pinned evidence

`tests/reference/rngd-architectures.json` carries 79 cases and pins a run
whose sha256 is
`e677ec5023032c1929dde43c6620b75e7548309af149a2a650691e853b046e17`.
It declares `run_rows` 79 beside that digest, and
verify-rngd-architectures.py:2711-2713 writes the digest and the row count
from one file in one statement, hashing the bytes it read and counting the
lines it read. The pinned run therefore carried 79 lines, one for each case
it published.

Hashing every file between 1 KiB and 20 MiB under
`/mnt/build/polytime-npu-work` and under `contrib/polytime-machine-npu`
finds none carrying that digest, so the run behind the pinned evidence is
absent from those trees. The same search over the same scope finds the
digest of section 6.1 on eight files, and one of them is
`contrib/polytime-machine-npu/tests/reference/runs/architectures.jsonl`, so
the repository carries the run this specification reads.

The run of section 6.1 is shorter than the pinned run by 45 lines, and it
answers differently over the 34 lines it holds: no row agrees with the
pinned case of its own name at every field, and 2 of its 34 rows answer
`matches_model` true against 79 of 79 in the pinned evidence. The pin names
a run this host does not carry, and it stands unchanged.

This specification states no file count for that scope.
`/mnt/build/polytime-npu-work` is a live build tree that grows while the
search runs, and two counts taken minutes apart in one session answered
247477 and 247581. Section 6.5 carries the search itself, which stands
whatever the count. The two artifacts agree where the source is unchanged
and differ where it advanced.

Each row of the table below compares the 34 rows of the run against the case
of the same name in the pinned evidence. Witness bytes are receipt bytes 64
through 256, and that row counts the 32 complete rows alone; every other row
counts all 34.

| Property | Result |
| --- | --- |
| Case names of the 34 rows present in the pinned evidence | 34 of 34 |
| Witness bytes equal | 30 of 32 complete rows |
| `checkpoint_digest` equal | 30 of 34 rows |
| `catalog_families` equal | 27 of 34 rows |
| `identity` equal | 5 of 34 rows |
| Whole receipt equal | 4 of 34 rows |

The two complete rows whose witness bytes differ are
`bert-bidirectional-encoder` at line 28 and `nomic-bert-mixture` at line 30.
Of the 192 witness bytes, 40 differ for `bert-bidirectional-encoder`, every
one of them at offset 146 or above, and 43 differ for `nomic-bert-mixture`,
every one at offset 136 or above. Both rows belong to the four
architectures whose tensor set changed: this run packs
`bert-bidirectional-encoder` as 45 tensors holding 5248 values in 3204
bytes against the pinned 50 tensors holding 5584 values in 3420 bytes, and
`nomic-bert-mixture` as 80 tensors holding 15784 values in 8704 bytes
against the pinned 93 tensors holding 16376 values in 9044 bytes. The
witness carries the leading bytes of the packed stream, which concatenates
the packed tensors in name order, so the two artifacts hold identical
witness bytes up to the offset where the first moved tensor lands. The
other two architectures whose tensor set changed,
`deepseek-latent-attention` and `gpt-oss-attention-sink`, carry identical
witness bytes, so their streams agree over the whole 192 although their
totals differ.

Both rows answer `identity_published` and `receipt_published` true in their
own artifact, and section 2.6 makes the accelerator's part of a case a
256-byte copy from `ARCHITECTURE_PROBE_SOURCE` to
`ARCHITECTURE_PROBE_RESULT`, so each chip returned exactly the bytes its
host uploaded. The difference therefore sits in the checkpoint each host
packed, which the pinned axes name: the pinned rows carry
`embedding = segment-and-norm`, `vocabulary_head = transform-projection`
and `residual_form = post-norm-sum`, and this run's rows carry
`residual_form = post-norm` and no `embedding` or `vocabulary_head` axis.

The four whole receipts that agree are lines 7, 13, 19 and 31:
`dynamic-ntk-rope`, `cohere-parallel-block`, `granite-scaled-residual` and
`gemma-multi-head-unit-offset`. The seven rows whose `catalog_families`
differ are lines 1, 8, 9, 21, 22, 23 and 27: `llama-grouped-query`,
`partial-rotary`, `llama4-no-positional-mixture`, `phi2-parallel-layernorm`,
`nemotron-squared-relu`, `mixtral-softmax-routing` and
`qwen3-next-gated-recurrent`.

The five identity records that agree are the `f16` rows whose catalog family
list is unchanged: `dynamic-ntk-rope`, `cohere-parallel-block`,
`granite-scaled-residual`, `deepseek-latent-attention` and
`gemma-multi-head-unit-offset`. The `f16` encoding code is zero, and the
three axis codes the source added are zero for those architectures, so
moving the encoding code from byte 13 to byte 16 leaves their records
unchanged. Every other identity record differs, in the byte the encoding
code occupies, in byte 1 where the catalog family count changed, or in both.
The four digests that differ belong to the four architectures whose tensor
set changed: `deepseek-latent-attention`, `gpt-oss-attention-sink`,
`bert-bidirectional-encoder` and `nomic-bert-mixture`.

### 6.4 Verifier state

`hack/polytime/furiosa-npu/verify-rngd-architectures.py` refuses this run at
`confirm_source`, because the axis tables and case list it pins disagree
with `model.rs` as the crate carries it today: the case
`nemotron-h-selective-scan` gained the catalog family `nemotron_h_omni`
after the tables were pinned. The verifier reads the run only after its
pinned tables and the source agree, so the run reaches no verifier decision
while that disagreement stands.

The refusal is `ValueError: model.rs declares other cases`, raised at
verify-rngd-architectures.py:2485. The bound the probe declares, the axis
tables and the name prefixes all agree. One case of the 79 differs, and it
differs in two fields alone: `catalog_families`, `['nemotron_h_moe']` pinned
against `['nemotron_h_moe', 'nemotron_h_omni']` derived, and the identity
byte that carries the family count, `0x01` pinned against `0x02` derived.

### 6.5 Recomputing every count

Every count this specification states recomputes from the run file of
section 6.1, from `model.rs` as the crate carries it, or from the pinned
evidence of section 6.3. The identity of the run recomputes with

```
sha256sum /mnt/build/polytime-npu-work/runs/architectures.jsonl
wc -l < /mnt/build/polytime-npu-work/runs/architectures.jsonl
```

and the digest search of section 6.3 with

```
find /mnt/build/polytime-npu-work contrib/polytime-machine-npu -type f \
  -size +1023c -size -20971521c -print0 \
  | xargs -0 -P 12 -n 32 sha256sum \
  | grep e677ec5023032c1929dde43c6620b75e7548309af149a2a650691e853b046e17
```

which prints nothing and exits 1. The same search carrying the digest of
section 6.1 in place of that one prints the run file and exits 0.

The checker that holds this specification to its own run and its own
source, sentence by sentence, is
`tests/reference/derive/document_checks.py` inside this crate, which the
repository carries and `check_architecture` enters. It reads the
run of section 6.1, the worked examples of section 5 and the tables of
sections 2 and 4, and recomputes every claim from that run or from
`src/arch/furiosa/rngd/model.rs` and `tensor.rs`.

The accelerator host also carries
`/mnt/build/polytime-npu-work/derive/architecture-claims.json`, which
states the same claims one assertion at a time. That file stands outside
the repository, so it answers no condition of this specification and a
reader needs only the checker above.
