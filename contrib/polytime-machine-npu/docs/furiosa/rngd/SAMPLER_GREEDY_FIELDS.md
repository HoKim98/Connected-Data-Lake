# Native sampler temperature and token selection fields

2026-09-28. This document links the supplied RC0 GPT sampler's public temperature port, PE commands, Branch/Logic fields, dynamic SFR operands, and final token store. Coordinates come from primary EDF/ELF bytes. Arithmetic interpretation names its remaining joins explicitly.

## 1. Primary files and coordinate domains

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`.
Member: `edfs/random_sample_sampler4.edf`; its directory supplies Apache License 2.0 in `LICENSE`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
The EDF CBOR starts at file8; its PE byte string starts at payload52/file60. Chip0/cluster0 uses162200 actual bytes and162304 padded bytes.
SPM/PC addresses below are offsets within that PE. ELF addresses are virtual; text file offsets subtract0x1000, and read-only table offsets equal their listed addresses.
The public sampler has ten inputs and two outputs. [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) gives all eleven buckets, four-chip placement and Copy pitches.
Private argv reserves weight+0, reserved+8 and two stacks+16/+24, then public input i at32+8i. Temperature is input6/argv+80; result is output0/argv+112.
The public dtypes are Float32 temperature[N] and RawInt32 result[N]. For sampler4, each chip receives one4B temperature and returns one4B token.

## 2. Temperature port to comparison stream

Entry PC0 branches to0xa054; the main routine preserves argv in x20 and calls0x4db4, which preserves it in x19.
PC0x5ccc reads `[x19+80]`;0x5ce8 adds the chip DRAM component to that public pointer.
PC0x5ce0/0x5cf8 construct SRAM destination0x1000fd00;0x5d04 calls the DMA emitter0x4634.
EDF profile58 records public alias1250→internal1067, AsyncLoadStore index31. `io_block_map[1250]=[6,0,4]` closes the public temperature owner.

| PE PC | Direct operation | Data owner |
|---|---|---|
| 0xa640..0xa694 | Full Main0 image1d3f0→SFRff1000 | Previous vector configuration |
| 0xaa4c..0xaa68 | Descriptor00ff10002c013340 | Main0 prefix13340,44×8=352B |
| 0xaa70/0xaa74 | x2=FD00; call4bd4 | Temperature fetch base |
| 0x4c50 | Prefix LOAD | Replaces Main0 offsets0..15f |
| 0x4c68..0x4c8c | SETSFR1018←FD00 | Main0 fetch pointer |
| 0xaad4/0xaae0 | Stack argumentsFB00/FB00; call4 | Main0 commit and Main1 fetch/commit |
| 0x80..0x9c | SETSFR1108←FB00 | Temperature destination |
| 0x15c | EXEC20000023 | Fetch+Commit copy intoFB00 |
| 0x2fc..0x308 | EXEC2001002b | Main1 Branch/Logic execution |

The first EXEC has subunit bits0x23: fetch and commit execute; bit3 controls the VRU. Thus the inherited Logic/RF fields lie outside this first copy's selected units.
Prefix13340 has FP32 fetch mode0x80, cast0, conversion0 and Commit32/32B. Its output supplies the temperature stream atFB00.
Full image1d3f0 carries Logic0011000000020031 and reader0 module1/read26 after the copied prefix; the later EXEC mask governs those fields.
ELF EXEC bitmap formatter82f1920 supplies the named subunit fields; [EXEC_FIELDS.md](EXEC_FIELDS.md) records that packed domain.

## 3. Branch0x311 and the stored condition

The caller0xaa90 sets Branch mode0x311. Helper4 patches Main1+0x230/SFRff1a30 before its EXEC.
Main1 image1e160 stores FP32 scalar `0x2edbe6ff` at+0x238 and again at Logic scalar+0x260. This is FP32 approximately1e−10.
The runtime patches fetch/commit toFB00; EDF profile158 has inputs882/882 and output883, LIR102.

| BranchUnitMode bits | Width | Value in311 | Primary interpretation |
|---|---:|---:|---|
| 0..2 | 3 | 1 | ConditionEnable |
| 4 | 1 | 1 | Float |
| 8..10 | 3 | 3 | Greater comparator0 |
| 12..14,16..18,20..22 | 3 each | 0 | Nop comparators1..3 |
| 24..31 | 8 | 0 | group_size |

Formatter82e91b0→GOTa8f4888→82ea660 extracts these fields. Mode names come from82ea9d0, RO9e9550/9e9578; comparator names come from82ea580, RO9e94e8/9e9520.
The comparator's software domain uses typed Greater2. GOTa8eef98→7e049d0 takes a12B descriptor: comparator+0, scalar type+4, scalar bits+8.
At7e04bf7..7e04bfe, XMM1 holds the input and XMM0 the scalar; `UCOMISS xmm1,xmm0; SETA` computes input>scalar.
Caller6c5a921..927 reads the tagged stream;6c5a980 computes the boolean;6c5a98c..995 passes AL to GOTa8eef90→82e3020.
The setter82e303f..304e clears the old logbit and ORs boolean<<comparison_index. Comparison0 therefore writes log0 directly.
Combined with the closed temperature predecessor, temperature0 produces log0=0; temperature>FP32(1e−10) produces log0=1. Ordered NaN comparison also produces0.
[BRANCH_LOGIC.md](BRANCH_LOGIC.md) gives the software comparator and log getter/setter addresses.

Main1e160 Logic route+250=0x100006, mode+258=0x10000231, scalar+260=0x2edbe6ff; its FP route+338=0x600000 and RF modules+448 are0.
The mode has op1, arg3, reg0 comparison Equal2, execution_id0 and mask1. Its condition selects log0==0.
Hardware comparison formatter8308200 reads length table5df800 and relative pointer table9eb304: raw0=False,1=True,2=Equal,3=NotEqual.
The sampled tuple is `(log0 & 1)==(execution_id0 & 1)` with execution_id0=0. This packed domain keeps raw2=Equal.
The software condition-vector consumer78f1600 uses its separate domain0=ignore,1=true,2=false;78f16fc..1715 reads each bit through82e2ff0.
Its result78f171d combines the descriptor's polarity and mismatch. RF admission sites687b4c2/687da2c/687db1c use that boolean before supplying operands.
Lowering3ae8b75 reads ConditionByLog polarity;3ae8b7a XOR3 maps polarity1 to hardware comparison2=Equal.
ID getter78f0e90/78f115c..116b sets bits for vector items1; mask getter78f1180/78f144c..145b sets bits for each item!=0.
Vector[2(False)] with polarity1 therefore generates comparison2/ID0/mask1.3ae8b95..ba0 stores that tuple;3aed465..48d maps it to83049d0 and packed writer8304bdd..c00.
The argument producer8306f80 maps arity2 source pairs[0,1]→hardware0,[0,0]→1,[1,0]→2,[1,1]→3;8304f65..76 writes bits4..7.
Software BinaryArgMode7e047e0/RO9d692c uses its separate tag domain. Hardware arg3 supplies the scalar to both AND inputs.
VEPASS evaluator686cfc8 obtains accepted cell pointers through687daa0/687b410.687b4c2 calls the condition calculator; false returns to687b480 through687b4ca for the next cell.
Accepted cells return their pointer at687b4d1. The AND686d08d stores through686cfc6 solely for those accepted cells, so rejected cells retain their input stream word.
This closes `divisor = if temperature > FP32(0x2edbe6ff) { temperature } else { FP32(0x2edbe6ff) }`.
Ordered comparison retains+infinity and chooses the scalar for NaN,−infinity, signed zero, negative values and finite values through the threshold.

## 4. Opcode5 LoadSfr and the normalization join

The packed TUC word0x0a000000 has opcode5 (`word>>25`). Operand registers occupy bits24..19,18..13,12..7,6..1; bit0 is its option.
Primary emitter3c38aa0 constructs two operand cells, then3c38da1 passes0x0a000000 to command emitter3c112a0.
Its formatter pointers GOTa8e7458/60 resolve to82ee390/82ee470, whose read-only names are LoadSfrArg0/LoadSfrArg1.

| Operand | Bits | Field name | Formatter read |
|---|---|---|---|
| Arg0 | 0..23 | fetch_base | bytes0..2 |
| Arg0 | 24..47 | fetch_limit | bytes3..5 |
| Arg0 | 48..63 | sfr_address | bytes6..7 |
| Arg1 | 0..7 | topology | byte0 |
| Arg1 | 8..15 | slice_log_size | byte1 |
| Arg1 | 16..23,24..31 | dim0_log_size,dim1_log_size | bytes2/3 |
| Arg1 | 32..39 | data_offset | byte4 |
| Arg1 | 40..55 | size | bytes5..6 |
| Arg1 | 56..63 | words_per_packet | byte7 |

| PE producer | Arg0 | Arg1 | Selected transfer |
|---|---|---|---|
| 0xaa9c..0xaacc;helper4 | 106000002000c840 | 0400200000000800 | C840/32B→Main0SFR1060 |
| 0xaf14..0xaf28;helper18d8 | 136800000800fb00 | 0100040000000800 | FB00/8B→Main0SFR1368 |
| 0xcd7c..0xcd98;helper934 | 134800000800e300 | Geometry supplied by934 | E300/8B→Main0SFR1348 |

All operand words use full64-bit hexadecimal integers. Arg0's upper16 bits carry the SFR destination.
At0xaf30, x3 points to full Main1eed0; helper18d8 loads it into Main0 and sets fetch/commit toC900.
PC0x1ad8 sets opcode5;0x1afc reads the FB00 operand from its caller;0x1b18 stores it,0x1b30 emits the command and0x1b38 emits WAIT23000000.
PC0xaf80 then emits EXEC2000002b. Main1eed0 FPU+360=0xf0000101, FP route+338=0x200060 and scalar+368 receives FB00.
This closes the temperature clamp output→FPU divisor→FP32 score division join. Cast0/Commit0 preserve32/32B packets.
Main1eed0 also carries Logic10000231/scalar−inf and a ConditionByLog branch patch. Its eligibility selection joins the mask/penalty phases of the full policy.

## 5. Maximum, eligible index and public result

The final source images are261d8 FloatMax,26700 MulF,26c28 Equal-selector and27150 IntMin.
Main261d8 Reduce=0x0000000320440105, initial−inf in both rows; accumulation_limit800, rows1/depth0, Commit8/8, VRUgroup8.
Main26700 FMA=0x0088000000020023; reader4/writer5 use FpFma module10 and operation23/02.
PC0xcd98's LoadSfr destination1348 is Main0FMA scalar+348; sourceE300 carries the preceding maximum operand.
Main26c28 Logic=0x0011000010020231 and scalar204800; reader0 uses LogicAnd module1 and read26.
It combines equality/eligibility conditions with an out-of-range index sentinel. PE0xcd60..0xcd78 loads this image into Main1.
Main27150 Reduce=0x00000000c8220125 with both initial values0x7fffffff; rows1/depth2, accumulation_limit200 and IntMin for both rows.
PE0xcde4..0xcdfc constructs its Main0 descriptor;0xce48 calls354 to execute the eligibility stage and schedule IntMin intoF100.
The maximum/equality/minimum sequence selects the earliest eligible index once the upstream policy supplies eligibility.
Profile424 carries output772;428 copies into1389;436 copies into1496. `io_block_map[1496]=[10,0,4]` closes output0.
PC0xcf20 schedules the SRAMF100 copy to stack190000.0xd038 reads public result argv+112;0xd068 schedules its final output copy.
Public result RawInt32[N] concatenates N/4 tokens from each of four chips. Full-policy temperature-zero eligibility joins the preceding mask, penalty and tied-prefix phases.

## 6. Portable source and serving boundary

Current ordinary entry [model.rs](../../../../../examples/ai-inference/gpt-oss-120b/serving/src/model.rs) `gpt_random_sample` has17 words: twelve public ports, two source workspaces, N, vocabulary and EOS.
It now forms EPS with `f32::from_bits(0x2edbe6ff)`, selects the divisor using ordered `temperature>EPS`, and divides every score by that divisor.
The change stays inside the entry body and preserves the public ABI and marked root dispatch. Its probabilities remain FP32; its cumulative noise draw retains the existing positive-temperature condition.
The original PE supplies an explicit1e−10 Branch/Logic stage, FP32 score division and BF16 probability storage21b50 before later policy stages.
The source divisor now follows the closed predicate/scalar/bypass join. BF16 probability storage, tied-prefix eligibility and the complete draw policy retain their separate source arithmetic boundaries.
The five-word `gpt_greedy_sample` and its strict BF16 leaf provide the independent typed native maximum emitter described in [PE_OBJECT_NATIVE_GREEDY.md](PE_OBJECT_NATIVE_GREEDY.md).
Current372-stage licensed object compilation preserves the supplied sampler PE arithmetic and public17-word source binding.
[NATIVE_SAMPLER_CONTRACT.md](NATIVE_SAMPLER_CONTRACT.md) records the SDK host callback and role resolver; [SDK_SAMPLER_DISTRIBUTION.md](SDK_SAMPLER_DISTRIBUTION.md) records the official release's compiler-first sampling integration scope.
The source build uses a separate target directory and preserves its output as `/mnt/build/polytime-goal2-gpt/gpt-source-sampler-clamp.poly`:
The actual build completed with exit0 in50.43s; the preserved source image contains8332062B.

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal2-gpt/poly-target-sampler-clamp \
 CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=llvm' \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --locked \
 -p gpt-oss-120b-serving --target polyasm64-unknown-unknown --profile nostd
cp /mnt/build/polytime-goal2-gpt/poly-target-sampler-clamp/polyasm64-unknown-unknown/nostd/gpt_oss_120b_serving.poly \
 /mnt/build/polytime-goal2-gpt/gpt-source-sampler-clamp.poly
```

Fresh own compiler outputs use that8332062B source image and the687-tensor checkpoint catalog. Direct ZIP/manifest reads give:

| Output under `/mnt/build/polytime-goal2-gpt/` | Bytes | EDF/ZIP count | Layout / loader |
|---|---:|---:|---|
| `compiled-gpt-sampler-clamp-legacy.fxb` | 947118143 | 297/298 | `layout-pe-object-legacy.json` / `loader-legacy.json` |
| `compiled-gpt-sampler-clamp.fxb` | 2844331279 | 372/373 | `layout-pe-object.json` / `loader-canonical.json` |

Both compilations completed with exit0. The full manifest contains13first,13mid,13last,161full-attention,161sliding-attention and11random-sample entries; the legacy manifest contains7first,7mid,7last and138of each attention role. Source metadata retains six marked callables; legacy selects four model roots and full selects those roots plus the licensed sampler. Compiler metadata stores0.1.0 and revision `polytime-source-pe-object-link`.

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
 --polyasm /mnt/build/polytime-goal2-gpt/gpt-source-sampler-clamp.poly \
 --model /mnt/build/models/furiosa-ai/gpt-oss-120b \
 --layout /mnt/build/polytime-goal2-gpt/layout-pe-object.json \
 --loader-identity /mnt/build/polytime-goal2-gpt/loader-canonical.json \
 --output /mnt/build/polytime-goal2-gpt/compiled-gpt-sampler-clamp.fxb
```

## 7. Direct reproduction

The existing decoder and standard-library memfd keep the primary member as the reader's input.

```sh
python3 - <<'PY'
import io,os,runpy,struct,subprocess,zipfile
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
with zipfile.ZipFile(p) as z: raw=z.read('edfs/random_sample_sampler4.edf')
n=r['decode'](io.BytesIO(raw[8:]))['Edf']['nodes'][0]['Npu']
b=n['task_binaries_map']; x=b['binaries']; a=b['binary_info']['chip0_cluster0'][0]
pe=raw[8+x.offset:8+x.offset+a['actual_binary_size']]
print(n['task_data']['io_block_map'][1250],n['task_data']['io_block_map'][1496])
for base in (0x13340,0x1d3f0,0x1e160,0x1eed0,0x261d8,0x26c28,0x27150):
    print(hex(base),[(hex(o),hex(struct.unpack_from('<Q',pe,base+o)[0])) for o in (0x230,0x238,0x250,0x258,0x260,0x338,0x360,0x3b0,0x448)])
fd=os.memfd_create('sampler-primary'); os.write(fd,pe)
for first,last in ((0x5ccc,0x5d0c),(0xaa50,0xaaf0),(0xaf14,0xaf88),(0x1ad8,0x1b48),(0xcd78,0xce50),(0xd030,0xd070)):
    print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64',f'--start-address={first}',f'--stop-address={last}',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
PY
objdump -d --start-address=0x3c38bc9 --stop-address=0x3c38dab /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82ee390 --stop-address=0x82ee5d2 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so | rg 'a8e7458|a8e7460|a8eef98|a8eef90'
```
