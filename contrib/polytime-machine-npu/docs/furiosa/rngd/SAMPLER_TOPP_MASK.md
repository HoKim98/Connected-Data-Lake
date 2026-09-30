# GPT top-p final eligibility and score mask

2026-09-29. This document connects the original integer eligibility stream to the final score mask through the emitted Main images and condition-log RF. [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) owns the cutoff arithmetic; [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) owns the final probability CDF.

## Primary coordinates

FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`; member `edfs/random_sample_sampler4.edf`.
ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
The EDF has an8B frame. PE chip0/cluster0 starts at payload52/file60 and occupies162200B. Addresses below are relative to this PE.
Main0 SFR base is`ff001000`; Main1 base is`ff001800`. Full images contain1320B. A helper's first EXEC often consumes the previously loaded image, then loads its successor.

## Eligibility flag and final mask

| Profile | Original IDs | Physical operation |
|---:|---|---|
|320|1058/925/1325/1058→1060|Main1fbe0 paired fixed-point subtraction|
|322|1060/736/1060→737|Main20108 subtracts the scalar inE300|
|324|737/737→423|IntegerGreater0 with grouped condition log|
|326|423/669/1323/423→854|Conditional Compaction under Main20630|
|330|854→1303|StoVRF for eligibility arithmetic|
|332|990/1303/1479→547|Conditional integer Logic under Main20b58|
|334|547/660→661|Eligibility stream in SRAMD600|
|336|1419→1319|Natural-index StoVRF; load Main215a8 for the next phase|
|338|661→1314|IntegerEqual0; write comparison log to RFc80|
|340|940/1314/1482→1114|Conditional−inf on scoresF900→7500|
|342|1114→1308|FP32 maximum under Main19958|

Profile274 Main134a0 subtracts the cutoff key in6700 from the score-key streamEB00, storing558 in6800. Profile278 Main139c8 uses Branch101 and scalars[1,0] to produce the equality/tie mask669.
PE7ed0 sets Main1 Branch301, comparing the same558 difference with0. PE7e90 sets Commit4800; PE7f3c/helper1614 emits profile292 under the inherited Main139c8. Its[1,0] selection produces`990_i = I[key_i > cutoff_key]`.
The score key comes from the BF16 score bits as recorded in SAMPLER_THRESHOLDS. The strict greater flag retains all scores above the weighted top-p boundary.

PEb114 builds`1f510+6d0=1fbe0`; helper674 loads this full Main1 image after the profile316 prefix EXEC. PEb1b8 sets fetch6800 and b1e8/1f8 sets ConditionWithCount2/group_size1900=6400.
Main1fbe0 fetchlimits[1,25,2,4] and strides[32,32,−3328,800] pair the prefix in6800 with the current weighted tie mass in5b00. FxpAdd+2d8=`0088000000020024` selects the signed saturating subtraction path; Compaction+1c0=`8821` retains the second grouped operand.
PEb32c/helper934 first emits Main1 EXEC for profile320, then loads Main20108 into Main0. PEb2d4/2e8 supplies opcode5 operand`12e000000800e300`, loading its8B boundary scalar into Main0FxpAdd+2e0.
Helper934 emits E300 scalar LoadSfr atb30, then EXEC2000002b atb3c under Main20108 mode`f0000124` for profile322. Its final LOAD atb78 restores fullMain1139c8, source`13000+a10−48`, for profile324.
PEb3f4/helperb94 patches Branch301/IntegerGreater0 and first emits Main1 EXEC atcd8 for profile324. FullMain020630 loads atd08; explicit EXEC2000002b atb44c emits profile326.
Main20630 has paired-stream strides[32,32,33536,800], fetchlimits[1,25,2,4] and Compaction8821. Its FxpMul+308=`0088000000020022`, FXProute+2d0=`30500`, common+44c modules8/8 and ops23/02 match Main14aa0. Thus profile326 multiplies the0/1 comparison stream423 in6800 by tie mask669 inEB00.
Main139c8 Logic+258=`1011000a31`, scalars[1,0], chooses1 for Branch301 true and0 for false. The VectorUnitOp producer8306fc4..8307087 maps source selectors[0,1] to rawarg0 and[1,0] to rawarg2, extracted from bits4..7. Main20108`f0000124` uses rawarg2, so profile322 computes `budgetE300−Z_i`. Branch301 selects positive values: `1303_i=I[Z_i<budget]×tie_i`, with exclusive tied mass `Z_i=Σ_{k<i}q_k×tie_k`. Phase294 Main14aa0 multiplies each Q30 probability by `I[key_i>cutoff_key]`; phase296 Main14fc8 reduces these masses intoE500. Phase304 Main154f0 pairs publicQ30 inEA00 withE500 at stride−1280 and subtracts toE300: `budget=Q30(top_p)−Σ_{key_i>cutoff_key}q_i`. SAMPLER_THRESHOLDS records its full LOAD/EXEC chain.

PEb4d0 builds`20610+548=20b58`; helper3294 loads this full image into Main0 at33a4 after the profile330 StoVRF. Fetch becomes4800 at33d0; Commit becomesD600 at3410.
Main20b58 has Logic+258=`0011000010020231`, scalar1 and RFreader0=LogicAnd1/OperandRead26. The common RF stores profile330's1303 mask.
PEb53c/helper3e38 sets Branch101, so log0=`(990_i==0)`. The scalar condition is Equal/ID0/mask1; the RF condition is Equal/ID1/mask1. The selector produces`547_i = (990_i!=0 ? 1 : 1303_i)`.
PEb568/helper2244 first emits EXEC2000002b at2324 for profile332, then loads full Main21080 into Main1 at2364. Its fetch and Commit receiveD600 at2398/23d8.
Main21080 has Logic+258=`0000001011000a31`, scalar words[0,1,0,0] and Branch101. Reg0 Equal/ID1/mask1 selects0 for547==0; reg1 Equal/ID0/mask1 selects1 for547!=0.
PEb698 emits EXEC2001002b for profile334, giving`661_i = I[key_i>cutoff_key OR (key_i==cutoff_key AND Z_i<budget)]`. This integer eligibility stream resides inD600 and feeds the following comparison.

The score-mask image address follows an independent preserved register: PEa2f8 setsX25=11000; b6e8 adds810; b700 adds4d0, giving11ce0.
PEb720 forms the full Main1 descriptor`ff001800a5011ce0`. Helper2684 loads it at27dc after profile338's EXEC.
Its fetch becomesF900 through callerX7 and helper2810/2814; Commit becomes7500 through caller stack+8 and helper2854/2858.
Main11ce0 Logic+258=`11000231`, scalar+260=`ff800000`. The condition is Equal2/execution_id1/mask1; argument mode3 selects the scalar twice. Accepted cells receive−infinity through the scalar/scalar AND.
PEb788/helper3e38 writes Main1 Branch=`01900c8000000003`: ConditionByLog3, RFreadbasec80, readlimit190=400.
PEb838/helper2004 first emits EXEC2001002b at2094 for profile340. This EXEC consumes the already loaded Main11ce0 and its RF-backed condition log.

```text
final_top_p_score_i = -infinity when eligibility_i == 0
final_top_p_score_i = incoming_score_i when eligibility_i != 0
```

After that EXEC, helper2004 loads full Main19958 into Main0 at21dc and sets its fetch to7500. Main19958 carries FP32 FloatMax with−infinity initialization for profile342. This successor image explains the reduction fields visible in the same helper.
The descriptor`ff00018008021ad0` loaded at2178 targets common SFRff000180. Its64B source at21ad0 carries+10=`10064`, supplying TRF sub write geometry.

## Packed Compaction SFR

VRU formatter82f6ef0 binds Main+1c0 to vtablea8118a0; its+24 entry8313a20 follows GOTa8f4918 to8313f90.
The latter formatter names and extracts these16 bits directly:

| Bits | Field | Extraction |
|---|---|---|
|0..1|compaction_mode|8313fb5..fb7|
|4..5|compaction_cmp_op|831401a..401e|
|8..11|compaction_execution_id|831404a..4050|
|12..15|compaction_execution_id_mask|831407d|

## Condition-log write SFR

RegisterFileWriteMode formatter82e8e30 extracts Main+248. Its mode formatter82e9520 names raw0=Nop, raw1=WriteLog fromRO9e8ecf/5de3a8.

| Bits | Field | Main215a8 value |
|---|---|---|
|0|mode|1=WriteLog|
|16..31|writebase|c80|
|32..47|writelimit|190=400|
|48..49|cmp_op|0=False|
|56..59|execution_id|0|
|60..63|execution_id_mask|0|

The writebase and writelimit belong to the comparison-log RF. The subsequent Branch reads the same c80/190 range; the sampler's separate numeric prefix RF usesf80 as documented in SAMPLER_PREFIX.

## Direct reproduction

Run from the repository root; the existing decoder reads the original EDF bytes.

```sh
python3 - <<'PY'
import io,os,runpy,struct,subprocess,zipfile
r=runpy.run_path('examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py')
p='/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb'
with zipfile.ZipFile(p) as z: raw=z.read('edfs/random_sample_sampler4.edf')
n=r['decode'](io.BytesIO(raw[8:]))['Edf']['nodes'][0]['Npu']; b=n['task_binaries_map']; q=8+b['binaries'].offset
pe=raw[q:q+b['binary_info']['chip0_cluster0'][0]['actual_binary_size']]
for a in [0x21080,0x215a8,0x11ce0,0x19958]:
    print(hex(a),[(hex(o),hex(struct.unpack_from('<Q',pe,a+o)[0])) for o in [0x1c0,0x230,0x248,0x258,0x260,0x3b0,0x3b8]])
fd=os.memfd_create('sampler-primary');os.write(fd,pe)
for a,end in [(0xb528,0xb750),(0x2684,0x286c),(0xb768,0xb83c),(0x207c,0x223c)]:
    print(subprocess.run(['aarch64-linux-gnu-objdump','-D','-b','binary','-m','aarch64',f'--start-address={a}',f'--stop-address={end}',f'/proc/self/fd/{fd}'],pass_fds=(fd,),capture_output=True,text=True).stdout)
os.close(fd)
PY
objdump -d -Mintel --start-address=0x8313f90 --stop-address=0x83140b7 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x82e8e30 --stop-address=0x82e8f82 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
