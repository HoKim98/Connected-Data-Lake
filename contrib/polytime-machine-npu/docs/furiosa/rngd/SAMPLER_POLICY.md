# GPT sampler probability and selection boundaries

2026-09-29. Original sampler4 EDF/PE and b7 ELF connect probability storage and token selection. Observations and interpretations carry separate labels.

## 1. Primary coordinates

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`.
ZIP member: `edfs/random_sample_sampler4.edf`; extracted original: `/mnt/build/polytime-goal2-gpt/target-contracts/random_sample_sampler4.edf`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
The EDF CBOR begins at8. Its PE byte string begins at payload52/file60; chip0/cluster0 uses162200 actual bytes and162304 padded bytes.
Thus a Main field at SPM b+f occupies EDF bytes60+b+f through60+b+f+width−1.
The extracted primary PE is `/mnt/build/polytime-goal2-gpt/original-sampler4-ch0-pe-primary.bin`.
ELF addresses below are virtual: text file offsets subtract0x1000; read-only table offsets equal their listed addresses.
The Apache2 text is the model directory's `LICENSE`; [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) gives all public ports, shapes and Copy pitches.

The original CBOR path for phase IDs is `Edf.nodes[0].Npu.task_binaries_map.binary_info.chip0_cluster0[0].backtraces.inner`.
Phase rows record `profile_uid`, bound tensor IDs, `notes`, `op_name` and the LIR index; PE addresses locate Main images and runtime operands.

## 2. BF16 probability storage and expansion

| Phase | Inputs → output | Main | Direct fields and boundary |
|---:|---|---|---|
|342|1114→1308|preceding max|FP32 maximum for the first later softmax|
|344|1114/1308→1309|preceding ExpSum|FP32 subtract/Exp/sum|
|346|1114/1308/1309→782|21b50|VRUcast16, Commit0, input/output16/16B: BF16 probability store|
|350|782→1153|22078 prefix|fetch0x00080080, Commit32/32B: BF16 expansion to FP32|
|352|1153→913|221d8|FloatMax, Reducec8440125, init−inf, Commit8/8B|
|356|595/596/1321/595→597|22700|FMA0088000000020023, RFread/write FpFma, MulF|
|358|1153/1046/1485→1047|22c28|FMAf0000102: expanded BF16 probability−runtime threshold|
|360|1047→1306|215a8|Branch211 Less(input,0), comparison log→RF|
|362|1114/1306/1488→725|11ce0|Logic11000231: conditional BF16−inf replacement|
|366|802/1289/1491→413|23150|Runtime Branch311 and −inf scalarff800000|
|368|413→1310|23678|FP32 FloatMax|
|370|413/1310→1311|23ba0|FP32 subtract/Exp/FloatAdd|
|372|413/1310/1311/413→838|240c8|FP32 softmax, Commit32/32B|
|374|838→468|245f0|FPUf0000108: FP32 natural Log|

Main21b50+338=200136 routes FMA←I/O, Exp←FMA, FPU←Exp, I/O←FPU.
Its FMA340=f0000000010002 subtracts an RF operand; Exp378=f0000101 and FPU360=f0000000010001 perform Exp and division.
RF reader0/1 modules0a/0b and operations25/25 supply the peak and denominator operands.
Main+1c2=0016 selects mode6 Bfloat16 and count1. Commit+100=0 passes the already-cast stream to16/16B storage.
The cast formatter8313a65..9f extracts mode bits0..2/count bits4..7;8313af0 reads the mode names from9ec3c0/9ec400.
Mode6 names Bfloat16 at RO5d9418. Commit's separate F32ToBf16 raw1 domain uses parser7b07617..35.
PEba4c/ba88 supplies21b50;ba8c/bad4 supplies22078;bbbc/bbe4 supplies221d8.
The Typecast prefix has352B and replaces Main offsets0..15f; its EXEC20010023 activates fetch and commit for the expansion.

The original ordinary BF16 converter is ELF82e2ca0..82e2d38.
For finite normal x, it forms upper=x>>16 and adds1 exactly when low16≥0x8000 with a nonzero lower tail or odd upper bit.
This is round-to-nearest with ties to even;82e2ce8..82e2d00 contains the increment predicate.
FP32 subnormals become signed BF16 zero at82e2cad..ccc. NaNs become7fc0 at82e2d34.
A finite value whose rounding reaches BF16 infinity saturates to7f7f/ff7f; an existing FP32 infinity stays infinity at82e2d02..33.
The probability path therefore carries a physical BF16 round before the later maximum and eligibility arithmetic.

## 3. Threshold, public scalar and log-probability joins

The private argv table reserves four words; public input i sits at32+8i.
Noise is input2/argv48, top_p input8/argv96 and min_p input9/argv104; each is Float32[N].
Sampler4 owns one4B scalar per chip, with the public sample axis partitioned across four chips.

| PE PC | Direct source/destination | Original phase |
|---|---|---|
|765c/7690|argv104→physical1000E600|262:1232→863, min_p DMA|
|7734/776c|argv48→physical1000E800|268:1236→932, noise DMA|
|8ab4/8b18|argv96→physical1000EA00|206:top_p scalar DMA|
|bca4..bcb4|E700→Main1fetch1818|Min-p operand in the MulF phase356|
|bd88..bdb0|E7008B→Main0FMA scalar1348|Dynamic threshold used by phase358|
|c8cc..c96c|argv120 joins four DMA descriptors|Public log_probs storage and readback boundary|
|d038|argv112|Public token result destination|

The public noise alias1236 maps directly to `io_block_map[1236]=[2,0,4]`.
Main22700's signed fetch strides[32,−768] pair runtime E700(min_p) with E400(Main221d8 maximum).
Its raw stride bytes at+30 are `2000000000fdffff`; the second axis advances by−768B.
The paired MulF supports threshold=round_FP32(min_p×max(expanded_BF16_probability)); the conditional cache join below records its final producer boundary.
Branch raw2 names Less at ELF82ea580→RO9e94e8/9e9520→RO5d459c; the Logic raw2 comparator separately names Equal.
PEbd34 saves Main22c28, bd88..bdb0 loads E7008B into FMA+348 and executes phase358; bea4 patches Branch211 for phase360.
The following11ce0 Logic11000231 selects logbit0=1 and writes−inf. Thus p<threshold receives−inf and p==threshold retains its score.
The portable min-p path rounds probabilities to BF16, expands them and derives this maximum-relative threshold.

Positive top_k retains every key at or above its cutoff: Main16af0/17018 builds the ordered BF16 score key;134a0 subtracts the cutoff and19430 Branch201 selects signed Less0 for−inf replacement. Equal keys survive together.
Main18f08 and1a428 both have FxpFpConvert+3f1=3: enable bit0=1, integer_width bits1..5=1. ELF82e20d0 scales finite FP32 x in F64 by2^30, rounds nearest/half-away via7bab6a0 and saturates toI32.
This gives Q30 for public top_p and probability mass. [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) gives the cutoff loop, converter and tied-prefix operands.
Phase338 Main215a8 Branch101 compares integer flag661==0. Its common log RFc80/400 feeds phase340 Main11ce0 through ConditionByLog01900c8000000003; Logic11000231 replaces flag0 scores with−inf and retains nonzero flags before phase342.
The compaction formatter8313f90/83140f0 names mode0Nop/1Conditional/2Static; bits4..5 comparator,8..11ID and12..15mask. Raw8821 is Conditional/Equal/ID8/mask8;12 is Static/True/ID0/mask0.
Public log_probs follows the final filtered FP32 Log: PEc248 loads245f0(fetch12000/Commitc900);c334 loads the352B25040 prefix(fetchc900/CommitE400), then c3d8 EXEC20010023 repartitions it.
Phase390 E400→DRAM0 and402 DRAM0→argv120 join block11/1494/1495; Copy1495→1509 returns Float32[4,201088]. [SAMPLER_LOGPROBS.md](SAMPLER_LOGPROBS.md) gives exact pitches and aliases.

## 4. Group prefix and final token selection

| Phase | Inputs → output | Main / direct operation |
|---:|---|---|
|378|1165→1171|24b18: FloatAdd, Reduce320330105, temporal limit800/depth0|
|382|1170→1301|RF store of a per-group operand|
|384|1165→1493|Probability stream copied for the following prefix phase|
|386|1411/1301/1492→1174|251a0: conditional LogicAnd10000011020231|
|404|1165/1168/1169/1493→1166|25788: `sample_token_group_prefix`|
|406|1176→1302|RF store of the prefix offset operand|
|408|1166/1302/1166→1177|25cb0: ClipAdd with RF operand|
|414|969→970|261d8: FloatMax, limit800/depth0|
|416|648/649/1322/648→650|26700: MulF with RF filterG8|
|420|1102/1103/1102→1104|22c28: FP32 prefix−scaled noise|
|422|1104/1319/1104→1035|26c28: conditionally replaces an index with204800|
|424|1035→772|27150: IntMin|

Main25788 ClipAdd400=00d1000000020003 uses reader4/writer5 module16, operations23/02 and RFf80 indexers[32,25]×strides[32,0];32 temporal positions each receive25 updates over80032B cells.
Main25cb0 ClipAdd400=00f0000000010003 adds the stored group offset through reader0 module16/op26;PEcae0/cb08 andcb74/helper2454 connect phase408.
[SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) closes branch bitmap RF1380, numeric carry RFf80, offsetRFc80, natural labels800*s+i and the8192B triangular FP32 selector.
For physical record s, selector cell j is0 for j≤s and1.0 for j>s. Main251a0 selects group mass g_s or0, then contracts256 records in ascending order.
The exclusive offset is O_0=+0.0 and O_j=FP32 fold(g_0,…,g_(j−1)). Each step flushes subnormal operands/results and canonicalizes NaN;6c0cf25 Addss→6c0ce67 store fixes the rounding order.

Main261d8 Reduce3b0=0000000320440105 and two init wordsff800000 select FloatMax; widths8/8B carry the reduced scalar.
Main26700 FMA340=0088000000020023, compaction1c0=8821 and reader4/writer5 FpFma select cache filterG8.
PEcd98 packs LoadSfrArg0=134800000800e300: E3008B supplies phase416's scaled-noise result to Main0FMA scalar+348.
Helper934 at988..990 first emits the caller's EXEC20010033/Wait, then9d4 loads the saved22c28 Main0 image.
Its b00..b44 emits opcode5 E300→FMA+348, Wait and EXEC2000002b; b68..b7c then loads26c28 Main1.
Main26c28 Logic258=0011000010020231 has scalar260=00032000, the padded vocabulary sentinel204800.
Its branch uses the runtime311 Greater mode; helper354 patches branch/fetch/commit, executes the prior Main1, and loads27150 next.
The terminal IntMin image has Reducec8220125, two initial7fffffff words, limit200/depth2 and RawInt32 result storage.
PEcf20 copies F100→private stack190000; profile428 copies770→1389 and436 produces1496.
`io_block_map[1496]=[10,0,4]` shares device1497; output Copy1497→1508 returns one4B token per chip.
The minimum over conditionally retained indices establishes first-index tie resolution once the eligible set is fixed.
The exact predicate and equality boundary are closed below; the count-to-cache assignment retains one direct producer edge.

### Noise eligibility and terminal equality

At PEcdA8, helper934 receives the Main22c28 descriptor saved atbd34; cdB8 supplies fetchE400 and cdA4 supplies commitE400.
PEcd98 supplies dynamic scalar descriptor134800000800e300; helper934 loads this scalar before its phase420 EXEC.
The resulting stream is d_i=round_FP32(prefix_i−u), where u is the E300 FP32 scalar from phase416.
Helper934 then loads26c28 Main1; PEce38 sets Branch311 and helper354 executes it at4dc with caller2001002b.
Branch311 sets logbit0 exactly when d_i>0. The Greater calculator7e049d0→7e04bfb compares stream against scalar using UCOMISS/SETA.
26c28's Logic0011000010020231 selects hardware Equal2, execution_id0 and mask1 for its scalar/scalar mode3.
Comparison-false cells receive scalar204800; comparison-true cells retain their original index words.
The conditional iterator687b4b8..4d1 and AND/store686d08d→686cfc6 close the selective replacement rule.
27150 IntMin therefore returns min{i | prefix_i>u}; exact prefix_i==u advances to a later eligible index.
The current portable draw applies this strict boundary to the grouped CDF.
Phase414 Main261d8 computes a FloatMax over the prefix stream;416 Main26700 pairs this maximum with public noise through its direct fetch.
Its within-Main cache write and arithmetic conditions supply the paired operand boundary below.

### Public noise producer and maximum cache edge

Observed: PE7734 loads public argv48;776c submits profile268 DMA to physical1000E800, with alias1236=[2,0,4].
PEb488 reloads the352B Main13340 prefix descriptor; b4b4 supplies commitE300 andb4c0 supplies fetchE800 tohelper1de4.
Helper1de4 loads that Main1 prefix, patches fetch/commit at1eac/1ef0 and emits caller20010023 at1ff4.
Its opcode5 descriptor186000002000c7e0 supplies32B from SRAMc7e0 toSFR1860 before that data-pass EXEC.
PEcc18/cc20 suppliesE300 as both fetch andcommit tohelper1614;1740/177c writes those bases forMain26700.
Thus argv48→E800→E300→26700 fetch closes public FP32 noise ownership.
Main26700 fetch limits[1,2], strides[32,+256] read E300(noise) then E400(Main261d8 maximum); the preceding maximum's Commit+108 is0 and PEcbc4 patches E400.
PEcc08..14 supplies Branch01000002: op2 ConditionWithCount/group_size1. Formatter82ea9d0 uses RO9e9550/9e9578;82ea660 names byte3 group_size.
Main26700+248=`8002000000000000` selects cache write Equal2/ID0/mask8; FMA340=`0088000000020023` and Compaction1c0=8821 select Equal2/ID8/mask8.
The software filter condition78f1692..16b4 reads logbit3, maps0/1 through7e0b2e0 and compares node+8; lowerer3ae8ba8..be8 emits ID0/8 with mask8.
Observed: reader4/writer5 use FpFma, OperandRead23/OperandWrite02, basec80, limits[2,1...] and stride16B.
Interpretation: group0 captures noise; group1 multiplies maximum×noise and survives compaction. The commutative product is u=round_FP32(noise×max(prefix)).
ELF82e3020..303c ordinal3 stores predicate0→bit3=0, predicate1→f8|low3;82e2ff0 retrieves that bit. Iterator6c5a986..995 evaluates12B declarations through7e049d0→82e3020.
Counter6c5a9d0..aa17 partitions memoized byte groups; aac0..aae5 stores the empty tuple[1,1,0,1]. This cache counter and the initial predicate generator are separate fields.
AugBranch parser7e09d8e..9e20 stores WithCount tag1/group_size; GenBranch getter7e08b60 returns group_size at+18. Attach functions78e7380/7780 copy AugBranch+10/+18.
Open direct edge: GenBranch::WithCount(group1) initial predicate→first/second cell logbit3. Fetch/cache coordinates bound it to E300 and E400.
Min-p uses the same cache with stride−768B and the commutative product round_FP32(min_p×max(p_BF16)); [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) records equality retention.

## 5. Portable arithmetic commitments

Current `gpt_random_sample` uses BF16-rounded scores, ordered16-bit keys, Q30 mass and cutoff ties. [SAMPLER_GREEDY_FIELDS.md](SAMPLER_GREEDY_FIELDS.md) closes the ordered temperature divisor.
Top-p sets H=sum(q_i for key_i>c), B=sat_I32(P−H), Z_i=exclusive wrapping-I32 tie prefix; it retains key_i>c or (key_i==c and Z_i<B).
After top-p softmax, BF16 probabilities supply min-p. A final softmax supplies public FP32 Log and grouped800-cell CDF; min{i|CDF_i>noise×max(CDF)} selects the token.
[SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md), [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) and [SAMPLER_TOPP_MASK.md](SAMPLER_TOPP_MASK.md) carry the numerical joins. The initial Count logbit3 edge remains the precise field above.
The licensed372-entry body retains the original operations and public copies; ordinary Rust source exposes the same public17-word contract.

## 6. Direct reproduction

```sh
unzip -p /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb edfs/random_sample_sampler4.edf | dd bs=1 skip=60 count=162200 status=none of=/tmp/sampler4-pe.bin
xxd -s $((0x21b50+0x1c0)) -l8 /tmp/sampler4-pe.bin
xxd -s $((0x25788+0x3f8)) -l112 /tmp/sampler4-pe.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0xcd5c --stop-address=0xcf24 /tmp/sampler4-pe.bin
sampler_elf=/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d --start-address=0x82e2ca0 --stop-address=0x82e2d39 "$sampler_elf"
objdump -d --start-address=0x8313a40 --stop-address=0x8313b18 "$sampler_elf"
```

The existing `examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py` reader decodes the original frame and section1 phase path.
