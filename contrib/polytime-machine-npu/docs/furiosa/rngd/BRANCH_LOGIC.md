# Branch scalar comparison and condition log

2026-09-28. Primary ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
Text coordinates below are virtual addresses; text file offsets subtract0x1000. Read-only tables use the listed file offsets.

## Scalar direction and stored result

`GOT0xa8eef98→0x7e049d0` takes a12B comparison descriptor in RDI and a tagged input in RSI.
Input bits occupy RSI.high32; lowbit1 selects FP32. Descriptor+0 is comparison tag, +4 scalar dtype, +8 scalar bits.
RO0x9d6958 tag2 selects0x7e04a3c. At0x7e04a52..5a scalar bits enter XMM0;0x7e04bf7 loads input bits into XMM1.
`0x7e04bfb UCOMISS xmm1,xmm0` followed by `0x7e04bfe SETA` computes input>scalar.
Integer input follows0x7e04b35..3b: `CMP ecx,eax; SETG`, with input ECX and scalar EAX.
Tag0 equality selects0x7e049f6; floating equality0x7e04a0c..31 compares the same two operands.

The stream iterator0x6c5a921..927 returns the tagged input into R14.
0x6c5a980..986 calls the comparator for each12B descriptor;0x6c5a98c..995 passes its boolean AL to the condition-log setter.
`GOT0xa8eef90→0x82e3020` takes log address RDI, comparison index RSI and boolean DL.
Indices0..2 follow0x82e303f..304e: clear oldbit, shift bool by index, OR into the log byte.
Thus comparison0 writes its boolean directly to logbit0. Getter0x82e2ff0..2fff reads `BT [log],index; SETB`.
The alternate packet caller0x6872789..279d uses the same comparator and setter.

## Sampler and argument-mode join

Original sampler4 EDF byte60+0x1e160+0x238 contains `ff e6 db 2e` scalar0x2edbe6ff(about1e−10); the PE patches Branch to0x311.
Packed formatter0x82ea660 extracts opbits0..2, dtypebit4 and comparison0bits8..10.
Branch comparison formatter0x82ea580 uses RO0x9e94e8/0x9e9520; raw311 selects ConditionEnable1/Float1/Greater3.
Combining Greater with the calculator gives logbit0=0 for input0 and1 for input>the scalar; the PE predecessor joins that input to its scalar owner.
The sampler's Logic word0x10000231 carries arg3, Equal2, execution_id0 and mask1; its packed condition describes `(log & 1)==(0 & 1)`.
Hardware formatter0x8308200 uses RO0x5df800/0x9eb304: raw0=False,1=True,2=Equal,3=NotEqual.
`0x8306f80` arity2 maps source-index pairs[0,1]→hardware0,[0,0]→1,[1,0]→2,[1,1]→3.
The final[1,1] branch0x830702c..703b selects3;0x8304f65..76 writes it into modebits4..7.
Source calculator0x7e047e0 independently maps its four tags through RO0x9d692c to[0,0],[0,1],[1,0],[1,1].
The raw enum domains retain these separate maps. The conditional calculator and mutation consumer below close their software meanings.
`SAMPLER_EDF_ABI.md` owns the temperature argument→SRAM→SFR path and final token policy.

## Condition-vector calculator and selective mutation

`GOT0xa8eece0→0x78f1600` calculates a condition from node RDI and log byte SIL.
A positive boxed node selects the condition-vector branch0x78f16bd. Node+8 points to condition bytes, +16 gives their count, +24 gives the return polarity.
RO0x9b4f88 dispatches the five node variants. Condition-vector item0 ignores the corresponding logbit; item1 requires true; item2 requires false.
0x78f16f2..170b reads each logbit through `GOT0xa8f17a8→0x82e2ff0` and compares it with its item.
0x78f1717 sets mismatch1;0x78f171b sets mismatch0;0x78f171d XORs mismatch with the node polarity.
Polarity1 therefore accepts all matching bits. This item2=False domain and hardware comparator2=Equal retain distinct encodings.

VEPASS conditional iterator0x687b410 loads the log at0x687b4b8 and calls0x78f1600 at0x687b4c2.
False at0x687b4c8..ca returns to0x687b480, which advances the source iterators to the next cell.
True at0x687b4cc..d1 returns the current cell pointer `base + index*4` and the scalar in EDX.
The scalar-immediate producer0x6872ffd..3025 allocates4B and stores the typed scalar bits;0x687324f..333b attaches the condition and stream iterators.
The associated conditional vtable0xa780a18 selects0x687daa0 at+24 and0x687d990 at+48;0xa7809e0 selects0x687b410 at+24.
These variants each advance past a condition-false cell and expose accepted cell pointers.

The integer/Logic evaluator0x686cfc8..cfd1 requests one accepted pointer from the iterator.
Operand selection0x686cff2..d089 chooses stream/scalar words using the two source indices.
Actual AND0x686d08d applies `edx &= esi`;0x686cfc4..c6 stores the result at the returned4B cell.
Thus condition-false cells retain their existing stream words, while accepted cells receive the operation result.
For Mode11's scalar/scalar pair, accepted cells receive `epsilon_bits & epsilon_bits = epsilon_bits`.
The current sampler maps comparison-false/log0==0 to the accepted clamp cells; its effective value is `temperature > epsilon ? temperature : epsilon` for finite inputs.

## Source condition → hardware tuple

The lowerer0x3ae8b00 decodes the same tagged ConditionByLog node. RO0x782e90 entry1 selects0x3ae8b75.
0x3ae8b75 loads node+24 polarity and0x3ae8b7a XORs it with3: polarity1→hardware2=Equal; polarity0→3=NotEqual.
`GOT0xa8e6a70→0x78f0e90` forms execution_id from condition bytes: scalar tail0x78f115c..116b adds bit i exactly when item[i]==1.
`GOT0xa8e6a78→0x78f1180` forms mask:0x78f144c..145b adds bit i exactly when item[i]!=0.
0x3ae8b95..ba0 returns success0/comparator/ID/mask as4B. Thus item[2(False)]/polarity1 gives success0/Equal2/ID0/mask1.
The resulting comparison is `(log & mask)==execution_id`, which selects logbit0false for this sampler.
0x3aed465..48d moves the lowered comparator/ID/mask to a map keyed by the operand destination.
0x3b72e41..47 shifts that3B tuple left8 and adds its destination key to produce the setter's4B record.
RO0x9eab20 entry0 points to0x8304bbd, the binary unit's reg0 destination.
0x8304bdd..c00 writes tuple comparator to byte1low2, ID to byte3low4, and mask to byte3high4 of the packed binary-unit mode.
This path joins source item2=False to hardware comparator2=Equal while preserving their individual enum meanings.

## Sampler PE input ownership and active units

Primary FXB member: `edfs/random_sample_sampler4.edf`; PE starts at EDF byte60 and occupies162200B.
PE0x5ccc reads public argument+80;0x5ce0..5cf8 selects temperature DMA destination0x1000fd00.
PE0xaa50..aa70 forms `0x00ff10002c013340`:44×8B prefix352B, covering Main0+0..0x15f; helper0x4bd4 loads it and patches fetch to0xfd00.
Caller0xaaa0/aaa8 forms `0x20000023`;0xaab0 passes it in X6; helper4 preserves X6 in X23 at0x34 and emits it at0x15c.
Main mask0x23 enables fetch0x3 and commit0x20. Its vector maskbit0x8 stays clear, so the inherited Logic/RF tail remains stored while the copy uses fetch/commit.
Helper4 patches Main0 commit to0xfb00 at0x80..9c. This EXEC copies raw temperature0xfd00→0xfb00.
Helper4 then loads Main1 image0x1e160, patches fetch/commit0xfb00 and Branch0x311, and emits `0x2001002b` at0x2fc..308.
Main1's vector bit is active, so this later operation compares the copied temperature and applies the conditional AND clamp.
Main1+0x258 is LogicAnd0x10000231 and +0x260 is scalar0x2edbe6ff. Mode11 selects the same scalar for both operands.
Packed LoadSfr descriptor0x136800000800fb00 subsequently reads8B at0xfb00 into Main0+0x368, the FPU scalar operand.
The clamp and division scalar paths describe numerical preparation; `SAMPLER_GREEDY_FIELDS.md` separately records sampled-draw policy.

```sh
objdump -d -Mintel --start-address=0x7e049d0 --stop-address=0x7e04c02 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x6c5a921 --stop-address=0x6c5a9a8 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x82e2ff0 --stop-address=0x82e3051 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x78f1600 --stop-address=0x78f1720 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x687b410 --stop-address=0x687b510 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x686cfc4 --stop-address=0x686d09b /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x3ae8b75 --stop-address=0x3ae8ba8 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x78f1144 --stop-address=0x78f1175 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -Mintel --start-address=0x78f1436 --stop-address=0x78f1465 /mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
```
