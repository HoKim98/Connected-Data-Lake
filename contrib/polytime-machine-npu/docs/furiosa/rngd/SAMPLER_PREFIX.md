# GPT sampler prefix RF and token coordinates

2026-09-29. This document connects the supplied sampler4 EDF, its constant arena, PE instructions and b7 field formatters. It closes the physical prefix schedule, branch seed, numeric RF ownership, exclusive group-offset fold, natural vocabulary labels and terminal strict comparison.

## Primary objects and coordinates

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`; ZIP member `edfs/random_sample_sampler4.edf`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
The EDF has an8B frame; CBOR payload `Edf.nodes[0].Npu.task_binaries_map.binaries` begins at payload52/file60. Chip0/cluster0 PE has162200B, padded span162304B. PE byte coordinate is `60+SPM+field`.
`task_data.weight_block.block.buffer` begins at payload1678888/file1678896 and has38273024B. The chip stride is9568256B=`0x920000`; each chip has two `0x490000` constant regions. Each region has256 records of `0x4900`B.
The existing decoder is `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py`. [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) closes public10-input/2-output placement and the private argument table. [SAMPLER_POLICY.md](SAMPLER_POLICY.md) closes the threshold/noise consumer.

## Constant labels and branch seed

Within chip c, cluster-copy k and record s, constant record byte base is `c*0x920000+k*0x490000+s*0x4900`, with c=0..3,k=0..1,s=0..255.

| Record bytes | Direct content | PE destination or use |
|---|---|---|
| `+0x0000..0x0c7f` | u32[800]: first0, then798 words`0x33333333`, last`0x11111111` | SRAM8000; phase284 branch RF seed |
| `+0x0c80..0x2c7f` | F32[256,8]: packet j contains0 for j≤s and1.0 for j>s | SRAM8c80; phase386 triangular selector1411 |
| `+0x3ae0..0x475f` | Int32[800], value`800*s+i` at element i | SRAMbae0; phase336 index RF |

For s0, indices are0..799; s1 gives800..1599; s63 gives50400..51199; s255 gives204000..204799. The next cluster-copy repeats0..204799. Each chip carries the same complete label table. These are original padded vocabulary labels. The label table preserves token identity through the physical prefix/selector schedule.
PE0x6340 loads private weight argv+0.0x635c/6364 chooses SRAM`0x10008000`;0x6380..6408 constructs four constant DMA sources at weight offsets0,0x124000,0x248000,0x36c000. A0x124000 group contains64 records of0x4900B. Hence record-relative3ae0 becomes SRAMbae0 and record-relative0 becomes SRAM8000.
Phase336 has1419→1319. PE0xb684..b6ac builds StoVRF operands`[0x0000000c8000bae0,0x0000000400000800,0x00640000]`; helper3fe4 emits opcode13. The vector RF shape has100 rows starting at row0.100×32B stores800 Int32 labels.
Phase284 has1409→1168. PE0x7b78..7ba4 builds `[0x0000000c80008000,0x0000000400000800,0x0064009c]`; helper3294 emits opcode13 at3324..3370. Row base0x9c=156 and100 rows place the branch bitmap at byte`156*32=0x1380`, spanning0xc80B.
ELF82edee0..82ee05e names the generic LoadRegisterFileArg2 row base/count fields;82ee060..82ee0e6 reads the vector form's two u16 fields. Names are RO9e9a8d `register_file_write_row_base` and RO9e9aa9 `register_file_write_row_count`.

## Arithmetic RF and branch RF ownership

| PE/image field | Direct value | Interpretation |
|---|---|---|
| Main25788+448/+44d |16/16 | ClipAdd common reader4 and writer5 |
| Main25788+454/+455 |23/02 | OperandRead/access2; OperandWrite |
| Main25788 indexers4/5 | limits[32,25,1...],strides[32,0,0...] |32 RF positions,25 temporal repetitions |
| PEc970..c980 |`ff1c60←0x0f800f80` | Main1+460 gives common reader4 and writer5 numeric RF basef80 |
| Main25788+400 |`0x00d1000000020003` | Float ClipAdd with conditional RF operand |
| PEc8b8/c924/helper40f8 |`ff1a30←0x0c80138000000003` | ConditionByLog3, read base1380,read limitc80 |
| Main25788+248 |`0xf103000000000000` | Separate branch RF write condition |

Main25788 fetch and Commit each have limits[800,1...] and stride32B. Both handle80032B physical cells. Cast0 and Commit32/32 preserve FP32 storage. Numeric RF sequencer address for counter tuple(a,b) is `0xf80+32*a`, a=0..31,b=0..24; b has stride0. Reader4/writer5 share the address range. The branch bitmap at1380 supplies the operation's per-cell condition independently of the numeric RF.
The ClipAdd common mode's bits16..17 carry Equal2, bits48..51 carry execution ID1, bits52..55 carry mask13. Branch IDs0/3/1 in the constant words give `(ID&13)==1` outcomes false/true/true. This closes the first-cell branch seed and subsequent conditional-add eligibility at the packed-ID level. Numeric carry initialization and the exclusive group-offset fold use their own RF and tensor schedules.
The branch bitmap's first zero word supplies the initialization predicate; its terminal11111111 word supplies the final predicate. The common RF reuse expresses temporal prefix accumulation. The numeric RF sequencer supplies local accumulation; the triangular selector and ascending G256 fold below supply the preceding-group offset.

### RegisterFileWriteMode formatter

VAU82f7a0f..82f7a2a binds Main+248 to vtablea811938+24→82e92d0. That thunk uses GOTa8f4880→82e8e30. RO9e8e51 names the structure `RegisterFileWriteMode`;82e8e57..82e8f6b extracts its fields.

| Bits in Main+248 | Field | Prefix value |
|---|---|---:|
|0|branch_write_mode|0|
|16..31|branch_write_base|0|
|32..47|branch_write_limit|0|
|48..49|write_cmp_op|3,NotEqual|
|56..59|write_execution_id|1|
|60..63|write_execution_id_mask|15|

Names occupy RO9e8e66/77/88/9a/a6/b8. Main+234 is `branch_read_base`, named at RO528550; VAU82f7734 binds that u16. Main+236 is `branch_read_limit`, RO9ea750. Thus `0x0c80138000000003` publishes read_base1380/read_limit3200 alongside ConditionByLog3. The mode table9e8a64 maps hardware3→82ea6c0→typed3; formatter82ea9d0 names typed3 `ConditionByLog` at RO9e92a7. Numeric `indexer_base` starts at Main+458 and uses separate dynamic patches.

## Group offset and second ClipAdd

| Profile/LIR | Tensor connection | Direct schedule |
|---|---|---|
|378/264|1165→1171|Initial per-group reduction|
|380/266|1382→1383|Aligned repartition|
|382/267|1170→1301|StoVRF; PEc400..c430 uses sourceD600 and row base1/count100|
|386/270|1411,1301,1492→1174|Main251a0; triangular selector SRAM8c80→SRAM12d00 with RFc80 and distributed Add|
|384/268|1165→1493|ParallelCopy retains the probability stream|
|404/280|1165,1168,1169,1493→1166|Main25788 local RF prefix|
|406/281|1176→1302|StoVRF publishes the final group offset|
|408/282|1166,1302,1166→1177|Main25cb0 adds RF offset|

At phase406, PE0xca98..cacc emits `[0x000000002000ca00,0x0000000400000800,0x00010064]`: sourceCA00 and row_base100,row_count1 publish a32B offset row at RFc80. Main25cb0 reader0 has module16 ClipAdd/op26,limits[800,1...] and strides0. PEcb6c passesc80 to helper2454, whose LOAD patches Main0+458. Its ClipAdd word`0x00f0000000010003` supplies an unconditional FP32 RF addition over the80032B cells.
This closes the local-prefix→stored group-offset→FP32 corrected prefix join. Main251a0 has Logic258=`0x0010000011020231`,scalar0,reader0 LogicAnd1/op26,limits[256,1...]/strides0,VRU1543/group8 and VRD10005. PEc3d4..c430 loads this image into Main0 and patches fetch8c80/commit12d00. c46c..c480 publishes Branch111 toff1230; c494..c4c8 patches RF reader0 basec80; c594..c5a0 emits EXEC2000002b for phase386. The separate phase390 helper40f8 copies E400→private DRAM+0 and loads Main1 image15f40 with fetchc7a0/commitc900 at c624..c6d0. These writes distinguish group-offset output12d00 from the public log-probability stream E400.

### Exact exclusive group-offset equation

Let `g_s` be the preceding phase378/380 group total delivered through input1170/D600 and phase382 RF1301, for physical record s=0..255. The constant matrix at record+c80 supplies eight identical FP32 words per cell:
`M[s,j,lane] = 0.0 if j≤s, else 1.0`, j=0..255,lane=0..7.
Record0 has8 zero words then2040 one words; record127 has1024 zero words then1024 one words; record255 has2048 zero words. The same equation follows all256 record positions, both constant cluster copies and the chip stride.
Branch111 selects hardware ConditionEnable1/Float1/Equal comparator0, scalar0. Formatter82ea660's jump table9e8a64 maps raw1→82ea6c9→typed1;82ea9d0 names typed1 `ConditionEnable` at RO9e9286. Comparator formatter82ea580/table9e94e8/9e9520 names Equal1. The input mask therefore produces log0=`(M[s,j]==0)`.
Logic mode's reg0 tuple is Equal/ID1/mask1, while RHS-or-RF tuple is Equal/ID0/mask1. Reader0/op26 supplies `g_s` when log0=0; log0=1 selects scalar0. AND uses the selected operand on both sides, preserving the chosen4B word. The per-record value reaching distributed Add is thus `V[s,j]=g_s` for s<j and `V[s,j]=+0.0` for s≥j. Conditional iterator687b410..687b4d5 and actual AND686d08d/store686cfc6 close conditional operand consumption; [BRANCH_LOGIC.md](BRANCH_LOGIC.md) gives the scalar comparison and condition tuple producers.
VRU1543 sends VAU output to Reduce/Distribute, route_mask0 and group_size8 contract256 physical records; VRD10005 connects FP32 Add and cluster output. ELF3af05cb..5d1 lowers `log2(contraction_size)` into the group field, so raw8 gives256. The prefix matrix's record coordinate and the four64-record DMA groups supply the ascending contraction coordinate.
The exact group-offset equation is `O_0=+0.0; O_j=(((g_0 ⊕ g_1) ⊕ g_2) ... ⊕ g_(j−1))`, j=1..255. The physical fold also visits the remaining zero operands s=j..255. For finite nonnegative sampler mass those zero additions preserve the normal prefix sum. Each of the eight packet lanes carries this same selected group offset.
Here `⊕` is the original FP32 global-add step: flush a subnormal operand/result to signed zero, add with FP32 rounding, and canonicalize NaN. GAT calculator6c0cd32..47 copies the first group;6c0cddf..ce21 starts index1 and advances in ascending group order;6c0cf25 performs `addss`;6c0ce67 immediately stores every partial result. Operand/result exponent/mantissa checks and flush are6c0cea5..cecb,6c0cee5..cf11 and6c0cf29..cf47. RO528840 contains four `0x80000000` sign masks;RO5d7858 contains canonical NaN `0x7fc00000`. Operand FTZ precedes each Add; result FTZ and NaN replacement precede the partial store. This gives the numerical order of the exclusive prefix independently of the local group's preceding reduction order.

## Strict terminal selection

Main261d8 FloatMax has Reduce`0x0000000320440105`, two initial valuesff800000,depth0/limit800,fetch8B×800 and Commit8/8. It reduces the corrected prefix stream.
Main26700 has FMA`0x0088000000020023`, reader4/writer5 FpFma10,read/write23/02 and compaction8821. Its fetch limits[1,2] and strides[32,256] join paired32B noise/max cells: noiseargv48→E800→helper1de4/E300, and the preceding Main261d8 maximum occupies E400. [SAMPLER_POLICY.md](SAMPLER_POLICY.md) connects this paired-cell FMA/RF selection to the threshold scalar in SRAME300.
PE0xcd7c..cd98/helper934 publishes E300/8B to Main0SFR1348. Profile420's inherited Main22c28 computes `d_i=round_FP32(prefix_i−u)`.
Main26c28 has Logic`0x0011000010020231`,scalar204800,LogicAnd reader0/op26. Its BranchGreater3 tests `d_i>0`; the false branch writes sentinel204800 and the true branch retains the original label from1319. [SAMPLER_POLICY.md](SAMPLER_POLICY.md) records this predicate producer and selector polarity.
Main27150 has Reduce`0x00000000c8220125`,both initial values7fffffff,rows1/depth2/limit200,fetch100×32B and IntMin. It returns the smallest retained natural vocabulary label. Exact prefix equality advances to a later eligible label. Full policy eligibility supplies the upstream retained mass and comparison stream.
Profiles420→422→424 connect1104→1035→772.428 moves the result to1389;436 moves it to1496. `io_block_map[1496]=[10,0,4]`, and device1497/Public1508 use that result block. PE0xd038 reads output argv+112 for the final result copy.

## Direct reproduction

Run from the repository root. The commands read original bytes through the existing decoder and disassemble a memory-backed PE.

```sh
python3 - <<'PY'
import io,os,runpy,struct,subprocess,zipfile
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
with zipfile.ZipFile(p) as z: raw=z.read('edfs/random_sample_sampler4.edf')
e=r['decode'](io.BytesIO(raw[8:]))['Edf']; n=e['nodes'][0]['Npu']; b=n['task_binaries_map']
info=b['binary_info']['chip0_cluster0'][0]; pe=raw[8+b['binaries'].offset:8+b['binaries'].offset+info['actual_binary_size']]
w=n['task_data']['weight_block']['block']['buffer']; wb=raw[8+w.offset:8+w.offset+w.size]
for chip,cluster,s in [(0,0,0),(0,0,1),(0,0,255),(0,1,0),(3,1,255)]:
    q=chip*0x920000+cluster*0x490000+s*0x4900
    print('record',chip,cluster,s,'seed',struct.unpack_from('<I',wb,q),struct.unpack_from('<I',wb,q+0xc7c))
    print('labels',struct.unpack_from('<8I',wb,q+0x3ae0),struct.unpack_from('<8I',wb,q+0x4740))
for s in [0,1,127,255]:
    m=struct.unpack_from('<2048I',wb,s*0x4900+0xc80)
    print('triangle',s,'zeros',m.count(0),'ones',m.count(0x3f800000),'first/last',m[:8],m[-8:])
for a in [0x25788,0x25cb0,0x261d8,0x26700,0x26c28,0x27150]:
    print(hex(a),'fetch',struct.unpack_from('<8H',pe,a+0x20),'commit',struct.unpack_from('<8H',pe,a+0x110))
    print('RF',pe[a+0x448:a+0x458].hex(),'branchwrite',hex(struct.unpack_from('<Q',pe,a+0x248)[0]),'clipadd',hex(struct.unpack_from('<Q',pe,a+0x400)[0]))
for x in info['backtraces']['inner']:
    if x['profile_uid'] in [284,336,378,380,382,386,404,406,408,420,422,424]: print(x)
fd=os.memfd_create('sampler-primary'); os.write(fd,pe)
for a,z in [(0x6334,0x6418),(0x7b74,0x7ba8),(0xb684,0xb6b0),(0xc8a0,0xc984),(0xca98,0xcb7c),(0xcd60,0xce50)]:
    print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64',f'--start-address={a}',f'--stop-address={z}',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
PY
objdump -d --start-address=0x82e8e30 --stop-address=0x82e8f82 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82edf09 --stop-address=0x82ee15f /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82ea660 --stop-address=0x82ea7c5 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x6c0cd32 --stop-address=0x6c0cf78 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
