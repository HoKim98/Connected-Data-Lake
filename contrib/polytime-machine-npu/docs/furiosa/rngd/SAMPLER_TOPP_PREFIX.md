# GPT top-p integer tied-mass prefix

2026-09-29. The supplied sampler4 EDF executes an integer tied-mass prefix through a branch seed, common RF carry, triangular group offset and final RF addition. This document connects its scalar vocabulary coordinates to the actual transpose geometry, Main image and PE LOAD order.

## Primary objects

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`, member `edfs/random_sample_sampler4.edf`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
Decoder: `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py`.
Chip0/cluster0 PE begins at EDF byte60 and has162200B. Its weight arena begins at EDF byte1678896 and has38273024B. SPM addresses below refer to this PE.
Constant record base is `q=c*0x920000+k*0x490000+s*0x4900`, c=0..3,k=0..1,s=0..255. [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) records this placement and natural label `800*s+t`, t=0..799. [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) records the public sample/chip Copy geometry.

## Actual Main context and tensor path

| Profile | Tensor connection | Actual image or operation |
|---:|---|---|
|258|1409→1192|StoVRF branch seed, row0/count100|
|274|key stream−cutoff→558|Main134a0 integer subtract, SRAM EB00/6700→6800|
|278|558→669|Main139c8 Branch101/Logic[1,0], exact tie flag at EB00|
|282|1135/669→925|Main14aa0 integer mass×tie flag, SRAM D600/4800→5b00|
|286|922→452|Transpose carrying the tie layout|
|288|1189→1195|Main14578 integer group reduction, fetch18000→F800|
|290|1189→1476|ParallelCopy preserves the tie stream|
|292/294|558→990;1135/990/1326→1126|Branch301 strict stronger flag; Main14aa0 mass×flag|
|296|1126→792|Main1 14fc8 packed IntAdd and G256, strict stronger mass to E500|
|298|1194→1304|StoVRF F800→numeric RFc80, row100/count1|
|304|869/488/1320/1475→489|Main0 154f0 public Q30 threshold minus strict stronger mass, E300 budget|
|306|1413/1304→1198|Main1 15a18 Int8 triangle×RF group count, G256 Add|
|308/310|1431/1349→1351;1349/1351→1350|Shift-base fetch and aligned repartition|
|312|1189/1192/1193/1476→1190|Main0 165c8 integer local prefix, common RFf80|
|314|1200→1305|StoVRF E500→numeric RFc80, row100/count1|
|316|1190/1305/1190→1201|Main1 1f558 adds the preceding-group offset|
|320|1058/925/1325/1058→1060|Main1fbe0 subtracts the current tied mass from the inclusive prefix|

The phase274/278 arithmetic gives `tie_i = 1 if key_i==cutoff, else 0`. Main134a0 has FXP mode `0xf0000104`; Main139c8 has Branch101 IntegerEqual0 and Logic `0x0000001011000a31` with scalars[1,0]. Phase278 commits the integer0/1 stream to EB00.
Phase282 Main14aa0 fetches paired mass and tie planes using limits[1,25,2,4] and signed strides[32,32,−36352,800]. PE7a74 supplies runtime baseD600; the second plane is D600−8e00=4800. Mode+308=0088000000020022, common reader4/writer5 FxpMul8 and ops23/02 give ordinary integer product `W_i=q_i*tie_i`; Commit5b00 stores100×32B=800 I32 words. Helper3678 publishes the fetch base at37a4 and Commit base at37e4. The public probability path supplies fixed-point mass q_i through its FP32→I32 conversion; [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) records that boundary.
The scalar equation uses `W[s,t]`, s=0..255,t=0..799. The forward transpose places this scalar at word0 of physical32B row t. Padding words retain their physical coordinate separately from this valid scalar.

### Packed scalar→row→packed scalar

Phase286 uses partialMain14418 with TPE bytes `10 01 10 03 00`: fetch_in_cols16, fetch_in_rows1, fetch_out_rows16, data_type3, fetch_in_width_shift0. Its fetch limits[1,100]/strides[32,32] read100×32B=800 I32 values. Commit limits[800]/stride32 write800 scalar rows. Transposition of each input[1,16] rectangle into[16,1] places the valid scalar in output column0; each physical row has32B pitch. PE7b94/7ba0 supplies5b00→18000 through helper3294, followed by the transpose EXEC82.
The later inverse partial1fa80 has TPE bytes `08 02 01 03 00`, fetch_size8/limits[1,800]/strides[8,32], and Commit400×8B/stride8. It selects output row0 from paired input rows: the first valid I32 of each32B row becomes one of two words in an8B output cell. Hence the scalar address maps are `packed[4*t]→row[32*t+0]→packed[4*t]`. The paired transpose extents800 words→800 rows→800 words close natural token order.
Formatter82f2a40..2b2e names these five TPE bytes; RO9ea169/176/183/191/19a gives their field names. The physical padding words occupy the remaining columns; the inverse transpose selects column0. This closes the scalar output through the valid column rather than through a sum of padding columns.

### Main0/Main1 LOAD sequence

PEaf30/af60 loads fullMain1eed0 into Main0 for its preceding operation. PEaf74..afcc loads partial1f3f8 into Main1; the partial image has352B and a Float32→Bfloat16 conversion.
The subsequent helper73a8 prepares fullMain165c8. PE8358 uses SPM15c10 and838c adds9b8;8394 targets `ff1000`;83d0 stores the descriptor at caller stack+24. Its helper934 call at83e8 loads that descriptor through helper934's b68..b7c path.
Thus phase312 uses fullMain0 165c8. PEb064 computes `ff1108+358=ff1460`;b078 publishes `0x0f800f80` to its common reader4/writer5 RF bases. PEb054/b06c publishes Branch word`0x0c80000000000003`;b070 sets profile312 andb07c calls2fc8 for its WAIT/EXEC2000002b.
For phase306, PE8008 establishes14b10;809c addsf08→15a18,8188 targets `ff1800`,81a8 LOADs Main1. Helper1b54 publishes the reader0 basec80 and executes2001002b at1ca0. The fullMain15f40 descriptor constructed at8210/8224 supplies the following Main0 operation.
For phase316, PEb084/b08c/b09c constructs `1f000+510+48=1f558` and targets `ff1800`. b0e4 supplies RFc80; b158 gives profile316; b16c calls674 to LOAD/EXEC Main1.

## Integer local carry and its initialization

| Main165c8 field | Direct value | Arithmetic or RF role |
|---|---|---|
|+2d0|10005|FXP Add←cluster I/O; cluster I/O←Add|
|+2d8|00d1000000020002|Integer Add with conditional RF right operand|
|+2e0|0|Scalar right operand for the first packet|
|+248|f103000000000000|RF write NotEqual3, ID1/mask15|
|+44c/+44d|6/6|Common reader4 and writer5 FxpAdd|
|+454/+455|23/02|OperandRead/access2 and OperandWrite|
|indexers4/5|limits[32,25,1...],strides[32,0,0...]|Same cyclic32-row address sequence|
|fetch/commit|limits[800,1...],stride32B,width32/32|800 packets with eight32-bit words each|

The seed at constant record+0 is u32[800]: first word0, next798 words33333333, final word11111111. Each word supplies eight packed4-bit branch IDs. Phase258 PE75e4..7618 emits StoVRF operands `[0x0000000c80008000,0x0000000400000800,0x00640000]`: SRAM8000, branch RF row0/count100. The row span is3200B=c80. The numeric RF begins separately atf80.
The mode's right-operand tuple is Equal/ID1/mask13; write tuple is NotEqual/ID1/mask15. Their direct outcomes close the carry schedule:

| Packet t | Seed ID d | Read RF when `(d&13)==1` | Write RF when `(d&15)!=1` |
|---:|---:|---:|---:|
|0|0|false; add scalar0|true; initialize the carry|
|1..798|3|true|true|
|799|1|true|false; publish the final result|

Let `H(n)=f80+32*(n mod32)` be the address at accepted numeric RF position n. The shared indexers enumerate32 addresses, each across25 outer repetitions. At packet0 the writer stores W[s,0] in the valid word at H(0). At packet t≥1 the reader has consumed t−1 preceding accepted RF operands, so it reads H(t−1); the writer's next accepted position is H(t). Each row wrap preserves this one-row lead of the writer over the reader.
Consequently the valid-column recurrence is `P[s,0]=W[s,0]` and `P[s,t]=P[s,t−1]⊞W[s,t]`, t=1..799. The final packet commits P and closes both accepted RF sequences at799 entries. The32 RF positions provide cyclic storage for this serial carry. Here `⊞` is ordinary32-bit addition, preserving the original integer arithmetic for the fixed-point mass.
The scalar software iterator687b4cc..4d1 returns `base+4*index`; the numeric kernel stores one u32 at686cfc4..cfc6 and executes one Add at686d176. The primitive operates on a scalar; the conditional RF cursor and transpose geometry supply the prefix.
ReadIndexerOperation formatter82e91d0..92b9 names op, proceed, update and access fields; op23 uses OperandRead and access2, with proceed bit0. Writer formatter82e92e0..935e selects OperandWrite. [VECTOR_FIELDS.md](VECTOR_FIELDS.md) records these field addresses. RegisterFileWriteMode82e8e30..8f82 and branch condition82ea660/82ea9d0 close the read/write predicates.

## Integer exclusive group offset

Main14578 fetches800×32B and commits one32B cell. Its Reduce word is `0x0000000320000105`, IntAdd/depth0/temporal800, accumulation init0, acc limits[2,800,1,1...] and strides[1,0,0...]. The valid column preserves its temporal position across the two4-word halves, giving `C[s]=fold_⊞(W[s,0],...,W[s,799])` in its first output word. Padding columns keep their own accumulation positions; the scalar extraction uses word0.
Phase298 PE8030..8060 emits the F800 source with StoVRF row100/count1. RFc80 holds this32B group-total cell for phase306.
Constant record+2c80 contains256×8 bytes of Int8 triangular selector: `M[s,j,l]=0 if j≤s, else 1`. Record0 begins with8 zero bytes then2040 one bytes; record1 begins with16 zeros; record127 begins with1024 zeros; record255 has2048 zeros.
Main15a18 fetches256×8B, expands Int8→Int32 through fetch descriptor00040080, and commits256×32B. The actual fetch address isac80=`8000+2c80`; commit address12d00 follows its dynamic patches. Reader0 is FxpMul8/op26, RFc80, limits[256,1...]/strides0. FXP route30500 connects the stream/RF integer product; mode+308 is00f0000000010002. VRU1543/group8 and VRD10005 fold256 physical records with integer Add.
For the valid column the selected value is `V[s,j]=I[s<j]*C[s]`. Therefore `O[j]=fold_⊞(C[0],...,C[j−1])`, O[0]=0. The original global fold traverses s in ascending order. [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) gives the contraction exponent producer3af05cb..5d1 and GAT traversal6c0cddf..ce21.
The software integer arithmetic kernel's branch table8e01b8 has index9→686d176 `add esi,edx` and index15→686d17d `imul esi,edx`, followed by the4B store686cfc4..cfc6. These are ordinary low32-bit Add/Mul. Multiplication by the0/1 tie/triangle masks preserves the original mass bits; every sum follows the original32-bit arithmetic.

## Final prefix and mask join

Phase314 PEb0a4..b0cc emits E500 with row100/count1, publishing O[j,l] to RFc80. Main1f558 reader0 uses FxpAdd6/op26, limits[800,1...]/strides0. Its FXP route10005 and Add mode00f0000000010002 add the same RF offset to every local-prefix packet.
The completed integer tied-mass prefix is `Y[j,t]=O[j]⊞P[j,t]=fold_⊞(W[s,u] for s<j, then W[j,u] for u≤t)`. Natural label `800*j+t` gives the corresponding vocabulary coordinate. The paired TPE stages retain this scalar ordering, and the supplied Copy metadata retains the request coordinate.
Phase320 Main1fbe0 fetches limits[1,25,2,4] with signed strides[32,32,−3328,800]. Runtime base6800 reads the packed inclusive prefix; its second plane6800−d00=5b00 reads the current tied mass. FXP route10005, mode+2d8=0088000000020024, and common reader4/writer5 FxpAdd6 with ops23/02 give `Z_i=Y_i−W_i=fold_⊞(W_k for k<i)`. Commit100×32B retains800 packed I32 values. This closes the exclusive weighted tie prefix consumed by the following budget comparison.
Phase292 Branch301 gives `a_i=I[key_i>cutoff]`. Phase294 reuses Main14aa0: PE7f18 supplies14b10−70, helper1614 writes D600 to Main0fetch1018 and6800 to Commit1108, giving `q_i*a_i` from paired D600/4800. Phase296 supplies14b10+4b8=14fc8 to Main1; helper2c64 writes fetch6800/CommitE500. Its100×32B fetch, IntAddc8000125/temporal200/depth2 and VRU1543/group8 produce `H=Σ_i q_i*a_i` through the256 physical groups.
The budget image is Main154f0=`14000+b10+9e0` at PE8014. Helper3294 LOADs it into Main0 and patches fetchEA00/CommitE300; signed fetch stride−1280 joins EA00 publicQ30 andEA00−500=E500 H. FXP mode0088000000020024 computes `B=Q30(top_p)−H`. PE8154/815c supplies EXEC2000002b/profile304 through helper39b4. The subsequent helper1b54 first EXEC uses profile306/Main1 15a18. These LOAD coordinates retain the arithmetic owners of budget, stronger mass and triangular tie offset.
The following budget/cutoff comparison owns the eligibility decision. [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) records the scalar/branch chain. This prefix accumulates the fixed-point mass of exact cutoff ties in natural token order.
The later Main20b58 selector has Logic0011000010020231/scalar1 and Branch101 log=(input990==0). Its reg0 tuple selects scalar1 for log0, while the RF tuple selects1303 for log1: `547=(990!=0 ? 1 :1303)`. Main21080's Branch101 and scalars[0,1] normalize this to `661=I[990!=0 or1303!=0]`. Main1 11ce0 then retains flag661!=0 and writes−inf for flag661==0. Those final images retain their independently established LOAD contexts.

## Direct reproduction

Run from the repository root. This command reads the original member and disassembles its PE from memory.

```sh
python3 - <<'PY'
import io,os,runpy,struct,subprocess,zipfile
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
with zipfile.ZipFile(p) as z: raw=z.read('edfs/random_sample_sampler4.edf')
e=r['decode'](io.BytesIO(raw[8:]))['Edf'];n=e['nodes'][0]['Npu'];b=n['task_binaries_map'];i=b['binary_info']['chip0_cluster0'][0]
pe=raw[8+b['binaries'].offset:8+b['binaries'].offset+i['actual_binary_size']]
w=n['task_data']['weight_block']['block']['buffer'];wb=raw[8+w.offset:8+w.offset+w.size]
for s in [0,1,127,255]:
    q=s*0x4900;m=wb[q+0x2c80:q+0x3480]
    print('record',s,'seed',struct.unpack_from('<I',wb,q),struct.unpack_from('<I',wb,q+0xc7c),'triangle0/1',m.count(0),m.count(1))
for a in [0x134a0,0x139c8,0x14aa0,0x14418,0x14578,0x14fc8,0x154f0,0x15a18,0x165c8,0x1f558,0x1fa80,0x1fbe0]:
    print(hex(a),'fetch/commit',struct.unpack_from('<8H',pe,a+0x20),struct.unpack_from('<8H',pe,a+0x110))
    print('TPE',pe[a+0xf8:a+0x100].hex(),'modes',[(hex(q),hex(struct.unpack_from('<Q',pe,a+q)[0])) for q in [0x248,0x258,0x2d0,0x2d8,0x308,0x3b0]])
    for k in [0,4,5]: print('RF',k,struct.unpack_from('<8H',pe,a+0x468+32*k),struct.unpack_from('<8h',pe,a+0x478+32*k))
for x in i['backtraces']['inner']:
    if x['profile_uid'] in [258,274,278,282,286,288,290,292,294,296,298,304,306,308,310,312,314,316,318,320]: print(x)
fd=os.memfd_create('sampler-topp-primary');os.write(fd,pe)
for a,z in [(0x75e4,0x761c),(0x7c18,0x7d00),(0x7ed0,0x7fbc),(0x8008,0x8270),(0x8358,0x83f0),(0xb050,0xb180)]:
    print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64',f'--start-address={a}',f'--stop-address={z}',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
PY
objdump -d --start-address=0x686cfc4 --stop-address=0x686d185 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82e91d0 --stop-address=0x82e935e /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82f2a40 --stop-address=0x82f2b2e /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
