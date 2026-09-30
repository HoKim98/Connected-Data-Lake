# GPT sampler threshold operands and equality

2026-09-28. This document connects public scalar owners, original sampler4 PE fields and conditional replacement rules.
The supplied372-entry body preserves the complete physical sampler arithmetic.
The equations below distinguish closed local operations from the remaining global prefix/cache joins.
[SAMPLER_POLICY.md](SAMPLER_POLICY.md) gives probability storage, prefix carry and terminal noise selection.

## 1. Primary files and public words

Original FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`.
Original ZIP member: `edfs/random_sample_sampler4.edf`; model `LICENSE` supplies Apache2 terms.
Original PE: `/mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin`.
Original ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
EDF CBOR begins at8; chip0/cluster0 PE begins at file60 and contains162200 actual bytes.
Main/SPM field b+f occupies EDF bytes60+b+f. ELF text file offsets subtract0x1000 from virtual addresses.
The private argv reserves four words; public input i occupies32+8i.

| Public input | dtype / per-chip scalar | argv byte | DMA destination / PE |
|---|---|---:|---|
|7 top_k|RawInt32 /4B|88|FE00,5d10/5d24/5d48, phase62|
|8 top_p|Float32 /4B|96|EA00,8ab4/8afc/8b14/8b18, phase206|
|9 min_p|Float32 /4B|104|E600,765c/7690, phase262|

Phase IDs come from `Edf.nodes[0].Npu.task_binaries_map.binary_info.chip0_cluster0[0].backtraces.inner`.
Each record includes profile_uid, input_tensors, output_tensors and the original LIR path/index.

## 2. Branch and Logic comparison domains

The Branch formatter82ea580 reads lengths at9e94e8 and relative name pointers at9e9520.
Its raw comparator2 names `Less` at5d459c, length4; comparator3 names `Greater` at9e91bc, length7.
The Logic comparator has its own enum: raw2 names `Equal`.
Keeping these two domains separate determines the threshold equality rule.

| Runtime Branch word | comparison | value domain |
|---|---|---|
|201|input<scalar|signed integer|
|211|input<scalar|FP32|
|301|input>scalar|signed integer|
|311|input>scalar|FP32|

The comparison descriptor calculator is7e049d0, reached through GOTa8eef98.
Its software Less1 path7e04a5f/7e04c21 extracts scalar RHS atdescriptor+4/+8.
7e04c9f moves that scalar into xmm1;7e04bfb compares scalar against input with UCOMISS/SETA.
Equality yields false. The signed integer Less path7e04b5e uses CMP/SETL.
Software Greater2 uses7e04a3c→7e04bf7..bfe and compares input against scalar.
The condition-log caller6c5a980..995 stores the comparison result through82e3020.
The conditional stream iterator687b4b8..4d1 selects accepted cells; AND686d08d→store686cfc6 updates only those cells.

## 3. Closed min-p scalar and equality chain

The public min_p DMA is phase262:1232→863. PE76bc/76c0/76c8 calls helper4874 with E600 input/E700 output.
This copies the public scalar into E700 before the later maximum and multiplication.
The first softmax stores BF16 probabilities atMain21b50; prefix22078 expands them to FP32.
Thus the compared p_i values retain the physical BF16 probability round.

| Phase | tensor IDs | Main / exact operation |
|---:|---|---|
|352|1153→913|221d8, FloatMax, Reducec8440125, initial−inf|
|354|1483→1484|Sub ParallelCopy, helperE68's final opcode14000000|
|356|595/596/1321/595→597|22700, MulF0088000000020023|
|358|1153/1046/1485→1047|22c28, FP32 SubFf0000102|
|360|1047→1306|215a8, runtimeBranch211, scalar0|
|362|1114/1306/1488→725|11ce0, Logic11000231, scalarff800000|

PEbca4..bcb4 patches Main1fetch1818 withE700. Main22700+108 has commitbase offset0, preserving the E700 scalar destination.
PEbcdc/bcf8 patches common RFreader4/writer5 basec80/c80; Main22700 modules10/10 and indexers23/02 use OperandRead/OperandWrite.
Main22700+1c0=8821 selects Conditional mode1/Equal comparator2/executionID8/mask8.
PEbd34 saves Main22c28; bd88..bdb0 loads E7008B into Main0FMA scalar1348 and executes phase358.
Let theta denote that E700 FP32 threshold word. The directly closed local equations are:

```text
d_i = round_FP32(expand_BF16(p_i) - theta)
log0 = (d_i < 0)
score_out_i = -infinity when log0=1; score_in_i when log0=0
```

For ordered finite probabilities, p_i==theta produces zero and retains its score; p_i<theta receives−inf.
Main11ce0 Logic11000231 uses Equal2/ID1/mask1 and scalar/scalar argument mode3.
This writes−inf exactly for comparison-true cells.

The paired operands directly connect theta=round_FP32(min_p*max_i(expand_BF16(p_i))).
Main22700 fetchlimits[1,2] and signed strides[32,−768] read runtimeE700 thenE400.
E700 owns public min_p;E400 receives FloatMax221d8's commit. Raw bytes22730 are2000000000fdffff.
Its G8 Conditional/common RFOperandRead atc80 joins the two streamed cells before the MulF result returns toE700.
The paired noise path FloatMax261d8→MulF26700 fetches runtimeE300 thenE400 with strides[32,+256].
That pair owns public noise and the final prefix maximum; [SAMPLER_POLICY.md](SAMPLER_POLICY.md) closes its selection use.
221d8 and261d8 use VRUsource0000080000001543 and RFoperations0; the two-cell consumer supplies the capture coordinate.
HelperE68 emits phase354 with encoded operands3fc0fb780000ef00 and000408080000d600 after the maximum EXEC.
Those exact words preserve the remaining copy/cache coordinate for the next producer read.

## 4. Closed nonpositive top-k policy

PEab2c/helper1de4 copies public top_k fromFE00 toFC00 using a352B Main prefix, phase160.
PEac34 builds fullMain1e688 from1e000+410+278;ac58 supplies runtimeBranch301 andac5c calls helper2874, phase166.
Main1e688+258=10000231 uses Equal2/ID0/mask1 and scalar/scalar argument mode3.
Its scalar+260=00032000 is the padded vocabulary extent204800.
The IntegerGreater comparison uses scalar0. Accepted comparison-false cells receive204800; comparison-true cells preserve k.

```text
k_effective = k when k > 0; padded_vocabulary_extent when k <= 0
```

The dimension204800 comes from this supplied sampler's field; a general lowering takes its padded vocabulary extent from the target shape.
## 5. Positive top-k score keys and cutoff equality

Phase178 Typecast802→1245 stores the BF16 score. Phase180 consumes1245 alone under Main16af0:
LogicAndf0000101 with scalarFFFF0000 preserves the expanded score's upper16 bits.
Phase182 consumes805 twice and produces key806 under Main17018, runtimeBranch201/sign<0.
Main17018's Logicroute360250 connects Rshift16→conditionalOr8000→conditionalXorFFFF→IO.
Or10000201 accepts sign-log0;Xor11000201 accepts sign-log1. Their constants are8000/FFFF.

```text
u_i = raw_BF16_bits(score_i)
key_i = (u_i XOR FFFF) when signbit=1; (u_i OR 8000) when signbit=0
```

The key occupies0..65535 and depends on the BF16 score alone. Equal score bits produce equal keys.
PE8668/8664 loads Main16af0/Main17018;86a0/86d8 places the key stream inDD00.
The sixteen-pass loop8784..8a1c carries lower/upper candidate keys and rank counts.
Phase192 subtracts the candidate from the key,194 applies IntegerLess0,198 reduces selected1 values and200 updates the scalar boundary.
The final boundary occupies6500. Its exact rank invariant is the remaining loop-owner interpretation.
PE8cf0 loads saved Main134a0 through helper3434: fetchDD00, commitEB00.
PE8d40..64 sends6500's8B scalar toMain0+2e0;8da4 executes Main0/2000002b, phase218.
Main134a0 FXProute10005 and modef0000104 apply signed saturating subtraction.
Primitive formatter7e08940 reads raw12's name froma7fad80→9d6bea, length9: `-_fxp_sat`.
Lowering3aea4b4/table782f4c[3]→3aec392 supplies operation4→3ac7010/family9→83081c0, preserving4.
The16bit key difference lies within the signed32 range, so the ordinary integer subtraction expresses this local operation.
Main19430 uses runtimeBranch201;PE8e54/8e5c executes phase220 with scalar0.
The following Main11ce0/phase222 uses Logic11000231 and−inf on the original BF16 scoresF900→D600.

```text
d_i = key_i - boundary_key
score_out_i = -infinity when d_i < 0; score_in_i when d_i >= 0
```

Every key equal to the selected boundary survives. The physical rule preserves all cutoff ties, including more than k survivors.
The current portable source selects exactly k positions; its future top-k lowering applies a value threshold and preserves tied values.

## 6. Top-p Q30 mass and tied-prefix coordinates

Public top_p arrives inEA00 atphase206. Main18f08+3f1=03 and softmaxMain1a428+3f1=03 share the numeric converter.
Formatter82e9110 reads bit0 as enable and bits1..7 as integer_width: raw3 enables width1.
Calculator82e20d0 converts FP32 to FP64, multiplies by2^(31−width), rounds, clamps to the signed32 range and truncates the rounded integer.
For width1 the scale is2^30. The public threshold and each softmax probability use this same Q30 conversion.
GOTa8eef88 reaches82e20d0; GOTa8df970 reaches the power function7bac070; GOTa8dd5a8 reaches rounding7bab6a0.
The latter adds copysign(0.49999999999999994,z), then clears fractional bits. RO51df40 has bits3fdfffffffffffff; RO528200 supplies the sign mask.
Finite FP32 values scaled by2^30 round to nearest integer with half ties away from zero. NaN sign maps to signed32 max/min at82e2156.

| Phase | Main / source connection | Direct arithmetic or owner |
|---:|---|---|
|236|17540|Rshift1 of key-search step|
|240|17f90;E400→E300 stride−256|paired FxpSub, candidate key|
|242/244|134a0;5900→6800|key/candidate subtraction, IntegerLess0|
|246/248|1ae78/14fc8|integer probability×selection mask, integer mass sum|
|250|1b3a0;E300→EA00 stride1792|paired FxpSub between selected Q30 mass and public Q30 threshold|
|252/254|1b8c8/189e0|comparison-false selects candidate; comparison-true preserves prior boundary|
|274/278|134a0/139c8|key−cutoff in6800; Equal0 yields the0/1 tie stream669 inEB00|
|312|165c8|integer local tie prefix1189→1190|
|314/316|StoVRF/1f558|E500→RFc80; integer preceding-group offset added to1190|

PEloop939c..9758 repeats sixteen passes. Weight record+3ac0 supplies32768; phase214 copies that initial step into6600.
Main1b8c8 scalar+260 receives candidateE500 through96e0; Main189e0 scalar+260 receives prior boundaryE400 through9714.
The paired-cell operand admission/order closes the signed mass/candidate equations beyond these direct owners.
The tie stream uses Main139c8 Logic1011000a31/scalars[1,0] and runtimeBranch101; PE78dc..79ac gives its full LOAD and EB00 Commit.
Main1eed0 belongs tophase256. Helper73a8's final helper934 loads full165c8 into Main0 after that earlier EXEC.
Main165c8 has FxpAdd00d1000000020002 and common RFreader4/writer5 modules6/6,indexers23/02.
PEb078 patches their numeric RF basesf80/f80. Main1 prefix1f3f8, loaded atafc4, separately carries Float32ToBfloat16 fetch000a0080.
Phase258 seed1409→1192 uses StoVRF rowbase0/count100; phase312 reads ConditionByLog RFbase0/limitc80.
Main1f558 FxpAdd00f0000000010002 broadcasts numeric RFc80 to the800-cell integer prefix.
[SAMPLER_TOPP_MASK.md](SAMPLER_TOPP_MASK.md) closes the final union of strictly stronger keys and accepted cutoff ties, then flag0→−inf on scoresF900→7500.
The remaining scalar budget and tie-rank permutation determine how many boundary-score tokens enter that union.

## 7. Portable next arithmetic and direct commands

Ordinary Rust `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_random_sample` carries FP32 probabilities and a descending selection sort.
Its min-p local comparison already retains equality; physical probability BF16 storage precedes that comparison in the supplied body.
Positive-k equality and min-p maximum ownership have direct operand paths in sections3–5; section6 gives the Q30 top-p scalar and prefix boundaries.
The terminal noise selector has a closed strict boundary: IntMin returns the first eligible index with prefix_i>scaled_noise.
Exact prefix_i==scaled_noise advances to the following eligible index; [SAMPLER_POLICY.md](SAMPLER_POLICY.md) records its raw Branch311/Logic fields.
The source changes proceed after the remaining policy joins, preserving the currently linked licensed body and its public ABI.

```sh
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0xbb7c --stop-address=0xbea8 /mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0xab08 --stop-address=0xac60 /mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0xaf14 --stop-address=0xb170 /mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x85fc --stop-address=0x8e60 /mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin
xxd -s 0x22730 -l16 /mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin
objdump -d --start-address=0x82ea580 --stop-address=0x82ea5d0 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7e04c21 --stop-address=0x7e04cca /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82e20d0 --stop-address=0x82e2163 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x7bab6a0 --stop-address=0x7bab706 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```

The existing reader `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py` supplies the framed CBOR decode used for phase IDs.
