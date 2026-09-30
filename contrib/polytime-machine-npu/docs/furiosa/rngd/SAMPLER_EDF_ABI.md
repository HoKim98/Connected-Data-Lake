# GPT native sampler EDF ABI and arithmetic

2026-09-28. Coordinates below come from the supplied FXB ZIP, its EDF CBOR and PE bytes, current portable Rust source, and static b7 ELF fields. Raw field values and their arithmetic interpretation have separate scopes.

## 1. Primary inputs and source binding

Supplied FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`.
Its directory contains the Apache License 2.0 text in `LICENSE`; `config.json` supplies EOS200002.
The manifest has TP32/PP1 and372 EDFs: first13, mid13, last13, full-attention161, sliding-attention161, sampler11.
The exact sampler role is `random_sample`; each bucket is `{"sampler":{"input_size":N}}`.
Members are `edfs/random_sample_samplerN.edf`, for N4,8,16,32,64,128,256,512,1024,2048,4096.

Own linked artifact: `/mnt/build/polytime-goal2-gpt/compiled-gpt-semver.fxb`.
Its manifest contains372 bindings and373 ZIP members, including `manifest.json`.
`extras.polytime_pe_object_link` records sampler entry `gpt_random_sample`, record3061,1089 typed steps, closure `[111,1094,1095,3061]`, and17 source words.
The first sampler member is `edfs/polytime-00000.edf`; its role/bucket remains `random_sample`/`sampler4`.
Compiler provenance is `versions.furiosa_compiler.version="0.1.0"`, revision `polytime-source-pe-object-link`.

Portable entry: `examples/ai-inference/gpt-oss-120b/serving/src/model.rs:330`.
`src/lib.rs:15` places its call under marker stage4; stage5 selects the separate `gpt_greedy_sample` entry.
`contrib/polytime-fxb-compiler/src/pe_object.rs:131` binds a marked source entry, source word arguments, checkpoint ports and original public ordinals to the licensed object's private program.
The resulting EDF contains the object's PE, constants, distributed shapes, Copy nodes and private I/O blocks; source metadata describes the linked callable and public entry.

## 2. Public ports and private argument table

Every sampler bucket has10 immutable inputs and2 outputs. V=201088; the logits row pool has4096 rows independently of N.

| Word/port | Name | Public dtype and shape | Device distribution |
|---|---|---|---|
| 0 | logits | Bfloat16[4096,V] | Four vocabulary pieces, each padded to51200 |
| 1 | logit_indices | RawInt32[N] | Full vector broadcast to four chips |
| 2 | noise | Float32[N] | Contiguous N/4 samples per chip |
| 3 | penalty | Bfloat16[N,V] | N/4 rows, each padded to204800 |
| 4 | structured_mask | Bool[N,V] | N/4 rows, each padded to204800 |
| 5 | apply_min_length | RawInt32[N] | N/4 samples per chip |
| 6 | temperature | Float32[N] | N/4 samples per chip |
| 7 | top_k | RawInt32[N] | N/4 samples per chip |
| 8 | top_p | Float32[N] | N/4 samples per chip |
| 9 | min_p | Float32[N] | N/4 samples per chip |
| 10/output0 | result | RawInt32[N] | N/4 samples per chip, public concatenation |
| 11/output1 | log_probs | Float32[N,V] | N/4 complete vocabulary rows per chip |

For sampler4, public IDs1498..1507 map to device IDs `[0,129,130,3,4,131,132,133,134,135]`.
Device result1497 and log_probs1495 map to public1508/1509.
`Npu.task_data.inputs/outputs` use block ordinals0..11 in that same order; each offset is0.
Outputs use `NpuDramShared`; the ten inputs use `NpuDram`.
The private table has weight+0, reserved+8, DRAM stacks+16/+24, then input i at32+8i and output o at112+8o.
Sampler4 PE entry0 branches to0xa054, which calls0x4db4. Entry retains argv in x20;0x4db4 retains it in x19.

| PE PC | Argument load | Logical port |
|---|---|---|
| 0x5088 | x19+40 | logit_indices |
| 0x51c8 | x19+64 | structured_mask |
| 0x539c | x19+56 | penalty |
| 0x5764 | x19+32 | logits |
| 0x5c48 | x19+72 | apply_min_length |
| 0x5ccc | x19+80 | temperature |
| 0x5d10 | x19+88 | top_k |
| 0xc8cc | x20+120 | log_probs output |
| 0xd038 | x20+112 | result output |

Source words12/13 are FP32 score scratch and usize index scratch;14=N,15=V,16=EOS.
The source layout places scratch13 at804352B=4V after scratch12 and reserves2413056B=12V in total.
These source workspaces drive portable source execution; the licensed object's private stack allocation comes from its EDF.

## 3. Chip placement, padding and copies

The sampler's binary shape is `[4,2,1,PE_span]`: four chips, two clusters, one image per location.
TP32 remains the model mesh setting; the sampler tensor signature independently states each inter-chip axis.
Logits use chip stride51200 vocabulary entries and intra-chip shape[4096,51200].
Chip0..2 Copy widths are102400B; chip3 copies94976B=47488 BF16 entries into the same102400B row pitch.
Host row pitch is402176B=2V; source bases are0,102400,204800,307200B.
All four chips receive the same4N bytes of logit_indices, selecting rows from their local vocabulary piece.

Penalty/mask/scalar inputs instead partition samples: chip c owns sample rows c*N/4 through(c+1)*N/4−1.
Penalty host/device row pitches are402176/409600B; mask pitches201088/204800B.
Result copies concatenate four contiguous4*(N/4)B pieces.
Log_probs device/host row pitches are819200/804352B, with four chip destinations c*(N/4)*804352B.
Thus the PE schedule joins vocabulary pieces into complete sample scores while assigning completed samples across chips.
That interpretation follows the complementary input/output shape axes and Copy geometry; the per-hop collective cadence is a further PE scheduling detail.

For sampler4, per-chip I/O block sizes are `[419430400,16,4,409600,204800,4,4,4,4,4,4,819200]`B.
The logits block remains419430400B per chip for every N.
At sampler4096, penalty419430400B, mask209715200B, result4096B and log_probs838860800B are per-chip extents.
Sampler4 carries9568256B of constant data per chip and DRAM stacks2052096/409600B.
Sampler4096 carries16158720B of constants per chip and stacks419446784/419430400B.
The sampler's weight block holds compiled constants; public checkpoint-backed model projections remain in the preceding first/mid/last roles.

| N | EDF file bytes | Padded PE span |
|---:|---:|---:|
| 4 | 39968087 | 162304 |
| 8 | 46197119 | 156928 |
| 16 | 43247603 | 173568 |
| 32 | 43255326 | 176640 |
| 64 | 52813194 | 185600 |
| 128 | 53008970 | 202240 |
| 256 | 97366539 | 250368 |
| 512 | 97351142 | 246528 |
| 1024 | 68076678 | 292352 |
| 2048 | 68710491 | 300032 |
| 4096 | 68218862 | 293632 |

## 4. Sampler4 arithmetic images

`task_binaries_map.binaries` is a CBOR byte string at payload offset52, hence EDF file offset60.
Chip0/cluster0 actual PE length162200B; each subsequent location advances by padded span162304B.
All SPM values below are offsets within that PE; EDF byte address for chip0/cluster0 is60+SPM+field.
Mode fields are little endian. Main+0x338 is FP routing,0x340 FMA,0x360 FPU,0x378 Exp,0x3b0 Reduce.
Main+0x1c2 is VRU cast;0x100 is Commit conversion;0x10c/10d are Commit input/output widths.

| SPM image | Direct packed fields | Arithmetic boundary |
|---|---|---|
| 0x11ce0 | Logic0x11000231, scalar−inf(0xff800000), cast0x16, widths16/16 | Selector output stored as BF16 |
| 0x12208 | FProute0x206040, FPU0x0010000000020001, Mul0x0011000000020021, readers13/11 | Conditional RF multiplication/division, FP32 commit32/32 |
| 0x19958 | Reduce0xc8440125, init−inf/−inf, fetch0x00080080 | BF16 expansion→FP32 FloatMax, limit200/depth2 |
| 0x19f00 | route0x300106, FMA0x00f0000000010002, Exp0xf0000101, Reduce0xc8330125 | FP32 subtract→Exp1→FloatAdd, limit200/depth2 |
| 0x1a428 | route0x200136, same FMA/Exp, FPU0x00f0000000010001, cast0 | FP32 subtract→Exp1→RF division→FP32 commit32/32 |
| 0x21b50 | Same FP route and modes, cast0x16, conversion0,widths16/16 | FP32 softmax→BF16 probability storage |
| 0x23678/0x23ba0/0x240c8 | FloatMax/ExpSum/division family, fetch0x80, commit32/32 | Further FP32 softmax path |
| 0x245f0 | route0x200060, FPU0xf0000108, commit32/32 | Mainstream FP32 natural Log→FP32 output |
| 0x24b18 | Reduce0x320330105, init0, cast0 | FP32 temporal FloatAdd, limit800/depth0 |

FP route0x200136 means FMA←I/O, Exp←FMA, FPU←Exp, I/O←FPU.
The subtract/Exp/divide order supplies the usual `exp(score−peak)/sum(exp(score−peak))` interpretation when its RF operands carry peak and denominator.
The packet-level arithmetic units, cast and commit boundaries are direct bytes; full top-k/top-p/min-p policy wiring continues through RF and branch predicates.
The CBOR backtrace metadata names `_top_p_filter_tied_prefix` at profiles258/312 and `sample_token_group_prefix` at284/404.
Its bound tensor IDs and LIR indices connect those phases to the PE schedule; the names give a policy label alongside the actual instructions.

### FPU8: source, typed and hardware enums

Source parser7e07cdd..7e07cf2 reads RO9d6e93 `Log`(3B) and emits UnaryOp9;7e07d6d stores that byte.
Lowerer3aea9d3 reads this op at+0x18, and3aebb0b maps it through RO786d8b `[03,00,00,02,04,00,05,00,06,07,08,09]`.
Entry9 becomes typed FPU ordinal7; constructor3ac7520 passes family14 to GOTa8e6920→83081c0.
The family14 branch83081e2 reads RO9eb2f8 `[00,01,02,04,05,06,07,08,09,0a]`: typed7 becomes hardware8.
The source calculator7e04d60 uses relative table9d6974; entry9=0x0742e4a4 reaches7e04e18.
That instruction calls GOTa8dd9e0, whose ELF relocation names `logf@GLIBC_2.2.5`: the source operation is FP32 natural logarithm.
Original Main245f0 has FPU word`0x00000000f0000108`: bits0..3 op8, bits4..7 arg0, bits8..9 reg0_cmp=True1, bits24..27 execution_id0, bits28..31 mask15.
The remaining comparator/ID/mask fields and scalar slots main368/36c/370 are0; RF module/indexer bytes448..457 are0.
Unary argument formatter3b85090 maps raw0→`Mainstream`(RO788487,10B), raw1→`Operand0`(RO5d8330,8B).
Argument mapper8306f80 with arity1 and source tag0 returns arg0 at8307066;8304f65..8304f76 places it into bits4..7 of the mode.
Route0x200060 selects FPU←cluster I/O and cluster I/O←FPU; fetch mode0x80 supplies FP32 words, cast0/Commit0 preserve32/32B packets.
Thus this image computes `log(stream_fp32)` into FP32 storage. The full-policy RF/branch join separately selects the probability stream and temperature-zero path.
The software unary9, typed FPU7 and hardware8 coordinates preserve their three enum domains; unary7 has its own SigmoidFast calculator.

## 5. CDF noise and token index

The final SFR sequence contains0x261d8 FloatMax,0x26700 MulF,0x26c28 Equal-selector and0x27150 IntMin.
Main261d8 Reduce=`0x0000000320440105`, init`0xff800000` in both rows, cast0, Commit8/8.
Its accumulation limit is `(word>>24)&65535 = 0x320 = 800`, rows1/depth0; VRUsource0x1543, route group8.
Main26700 FMA=`0x0088000000020023`, RF common reader4/writer5 module10, read/write23/02, compaction0x8821.
Main26c28 Logic=`0x0011000010020231`, scalar`0x00032000`=204800, reader0 module1/op26.
Main27150 Reduce=`0x00000000c8220125`, init`0x7fffffff` twice, rows1/depth2, limit200, IntMin in both rows.
ELF formatter82ea000 reads names via length table9e93d8 and relative table9e9408: raw2=IntMin, raw4=FloatMax.
PE0xcd60..0xcd78 builds LOAD source0x26c28;0xcde4..0xcdfc builds source0x27150;0xd038 loads result argv+112 for the final copy.
CBOR profiles420/422/424 carry the last three TuExec outputs1104→1035→772;428 copies into1389 and436 into1496.
`io_block_map[1496]=[10,0,4]`; device1497 shares block10 and the DtoH Copy produces public result1508 RawInt32[4].
Main261d8 reduces the CDF maximum;26700 scales public noise by it. Branch311/26c28 retains natural index i exactly when CDF_i>u and replaces other cells with204800;27150 IntMin selects the first retained index. Equality advances to the next eligible index. [SAMPLER_POLICY.md](SAMPLER_POLICY.md) gives the direct PE/helper and conditional-selector addresses.

## 6. Portable arithmetic and execution scope

Ordinary Rust `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_random_sample` expands BF16 logits/penalty, applies mask/minimum length, divides by ordered max(temperature,FP32(2edbe6ff)) and rounds scores to BF16. Ordered16-bit score keys preserve equal-value ties.
Positive top-k uses a16-pass key threshold; key>=cutoff survives. FP32 softmax uses800-cell ascending partial sums; each mass and public top_p become nearest/half-away saturated-I32 Q30.
Top-p searches cutoff c by selected Q30 mass. H=sum(q_i for key_i>c), B=sat_I32(P−H), Z_i=exclusive wrapping-I32 prefix of cutoff ties; retained cells satisfy key_i>c or (key_i==c and Z_i<B).
The next softmax stores BF16 probabilities. Min-p retains p_i>=min_p×max(p); the final softmax supplies FP32 public log_probs=ln(p_i), with zero mapped to−inf.
Grouped800-cell CDF uses local ascending FP32 prefixes plus exclusive group offsets; its add flushes subnormals and canonicalizes NaN. u=noise×max(CDF); the token is min{i|CDF_i>u}, with padded vocabulary sentinel for an empty eligible set.
[SAMPLER_POLICY.md](SAMPLER_POLICY.md), [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md), [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) and [SAMPLER_TOPP_MASK.md](SAMPLER_TOPP_MASK.md) connect these equations to original fields; Count's initial logbit3 retains one precise producer edge.
The372-stage object route carries the public17-word source contract. The separate greedy role uses5 words and a strict BF16 maximum leaf; [PE_OBJECT_NATIVE_GREEDY.md](PE_OBJECT_NATIVE_GREEDY.md) describes its emitter.
SDK caller scope stays explicit: [NATIVE_SAMPLER_CONTRACT.md](NATIVE_SAMPLER_CONTRACT.md) records host sampling callbacks; [SDK_SAMPLER_DISTRIBUTION.md](SDK_SAMPLER_DISTRIBUTION.md) records public compilation/integration scope.

## 7. Direct reproduction

Run from the repository root; the reader uses Python standard library and the existing EDF decoder.

```sh
python3 - <<'PY'
import io,json,os,runpy,struct,subprocess,zipfile
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
with zipfile.ZipFile(p) as z:
    print(json.loads(z.read('manifest.json'))['kernels']['random_sample'])
    raw=z.read('edfs/random_sample_sampler4.edf')
e=r['decode'](io.BytesIO(raw[8:]))['Edf']; n=e['nodes'][0]['Npu']
print(e['signature']); print(n['task_data']['inputs'],n['task_data']['outputs'])
b=n['task_binaries_map']; x=b['binaries']; span=b['binary_shape'][-1]
pe=raw[8+x.offset:8+x.offset+b['binary_info']['chip0_cluster0'][0]['actual_binary_size']]
for base in (0x19958,0x19f00,0x1a428,0x21b50,0x261d8,0x26c28,0x27150):
    print(hex(base),[(hex(o),hex(struct.unpack_from('<Q',pe,base+o)[0])) for o in (0x100,0x1c8,0x338,0x340,0x360,0x378,0x3b0)])
fd=os.memfd_create('gpt-sampler-primary');os.write(fd,pe)
print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64','--start-address=0xcd5c','--stop-address=0xd070',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
PY
```

```sh
objdump -d --start-address=0x3aebb0b --stop-address=0x3aebb26 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x83081c0 --stop-address=0x83081f6 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg 'a8dd9e0|a8e6920'
```
