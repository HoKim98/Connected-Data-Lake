# BF16 first-index argmax packet and SFR

Source producers: `contrib/polytime-fxb-compiler/src/{device_argmax,native_argmax,device_reduce}.rs`.
`device_argmax::configuration` builds two MainSfrImage values and three DMA descriptors.
Offsets below address the Main SFR image bytes. [Vector fields](VECTOR_FIELDS.md) supplies the register groups.
The mixed Qwen28/GPT304 FXBs contain these own native bodies; HTTP dispatch follows the SDK role/bucket contract.

## Packet geometry and ordering

`device_reduce` defines4 elements per packet and64 packets:256 candidates per batch.
Input workspace is1024B; output workspace is32B; total workspace is1056B.
Position0 holds the preceding winner; each batch adds at most255 fresh values.
Each32bit candidate contains BF16 bits in bits31:16 and a descending16bit position tag.
The retained winner carries tag0xffff; fresh positions carry0xfffe,0xfffd,... .
The native pack loop pads the workspace with0xffff0000 words and fills all output words with0.
Branch and Logic map the original bits to a signed integer key; IntMax retains the value and tag together.
Equal numeric values retain the largest tag, which represents the earliest source position.
Positive and negative zero map to the same numeric rank with their original position tags.
Later NaNs carry the low ordering rank; a retained first-value NaN dominates subsequent comparisons.
This matches the portable leaf's first-value seed and strict `score > maximum` update.

## First Main SFR image

| Image offset | Posted value | Purpose in the producer |
| --- | --- | --- |
| 0x110 u16 | 64 | Commit packet extent; retain four keys per packet in SRAM |
| 0x3b0 u32 | 0 | Defer the final reduction to the second image |
| 0x230 u32 | 1+(5<<8)+(5<<12)+(5<<16)+(4<<20) | Enabled integer Branch comparisons |
| 0x238 u32 | 0x7fffffff | First unsigned ordering boundary |
| 0x23c u32 | 0x7f80ffff | Positive exponent boundary with tag half |
| 0x240 u32 | 0xff80ffff | Negative exponent boundary with tag half |
| 0x244 u32 | 0x80010000 | Negative zero boundary |
| 0x250 u32 | 0x00300106 | Stream→AND→XOR→Logic output |

Branch identifiers used by this configuration: positive finite8, negative finite3,
negative zero11, positive NaN10 and negative NaN7.
At0x258, conditional AND selects tags10/7 with care mask15:
immediates0x0000ffff,0x0000ffff,0xffffffff preserve only each NaN's position half.
At0x288, conditional XOR selects tags8/3 with care mask15:
immediates0,0x7fff0000,0x80000000 establish signed finite ordering and zero handling.

## Conditional immediate encoding

`conditional_immediates(image,offset,[a,b],care,[x,y,z])` constructs this64bit mode:
`1 | (2<<8) | (2<<10) | (1<<12) | (a<<24) | (care<<28) | (b<<32) | (care<<36) | (15<<44)`.
The low and high32bit halves occupy offset and offset+4 in little-endian order.
The three32bit immediate values occupy offset+8,+12,+16.
Each set bit in care selects the corresponding Branch identifier bit; immediate2 covers the remaining identifiers.
Slot priority preserves the earlier matching immediate.

## Second Main SFR image

| Image offset | Posted value | Purpose in the producer |
| --- | --- | --- |
| 0x018 u32 | 0x1000 | SRAM read projection |
| 0x030 i32 | 32 | Read stride |
| 0x108 u32 | 0x2000 | Output SRAM projection |
| 0x230 u32 | 1+(1<<8) | Identify the retained NaN key |
| 0x238 u32 | 0x8000ffff | First-position NaN ordering key |
| 0x250 u32 | 0x00300600 | XOR output selection |
| 0x3b0 u32 | 0x125+(1<<16)+(1<<20)+(64<<24) | Integer maximum; accumulation_limit64 in bits24:39 |
| 0x3b8 u32 | 0x80000000 | Reduction initial scalar |
| 0x3bc u32 | 0x80000000 | Reduction secondary initial scalar |

At0x288, conditional XOR selects tag1 with care1 and immediates
0xffff0000,0xffff0000,0. It gives the retained first-value NaN the dominant signed key.
The input/output DMA SRAM bases for the final projection are both0x10002000.

## Native invocation and result

`native_argmax::emit_callable` receives input offset, element count and returned-index integer slots.
It adds the input offset to the PE's linear-memory base and allocates a144B native frame.
Each iteration packs the retained candidate and fresh BF16 values, then publishes the DMA and two SFR images.
`append_batch` emits12 TUC operations: output clear DMA, input DMA, first registers/execute/wait,
second registers/execute/wait, and result DMA, with DMA waits between their dependencies.
The completion helper appends one interrupt operation, posting13 commands per batch.
The queue constructor argument11 names its tail register.
The main and reduction executions use opcode0x2b and the existing TUC completion path.
The returned16bit tag yields position `0xffff - tag`; position0 retains the preceding global index.
A fresh position yields `batch_start + position - 1`; the selected original BF16 bits seed the next batch.
The final index enters the guest integer slot and the portable wrapper writes its i32 result tensor.
Qwen vocabulary151936 needs596 batches/7748 commands; GPT vocabulary201088 needs789 batches/10257 commands.
The compiler source and SFR construction define the current geometry; [worker boundaries](PE_WORKER_WAIT.md) describe host driver completion.

## Field and fixed-address bounds

The b7 MainCommitUnit formatter at0x82f2890..0x82f29ee uses structure+0x10 for limits.
Its call at0x82f297c reaches0x82f9540, which formats eight u16 values.
The commit structure begins at main+0x100, placing its first extent at main+0x110.
The reduction formatter at0x82e9f27 reads a u16 from structure+3 and attaches `accumulation_limit`.
Thus accumulation_limit spans bits24:39 of the64bit reduction mode and has maximum65535.
The separate TRF writer uses sub+0x80 row_count with12 bits and maximum4095.
Argmax opcode0x2b uses Main fetch/vector/commit and its independent Commit extent.

Commit width bytes0x10c/0x10d contain32/32 and stride0x120 contains32.
For N packets, the current address split uses input16N bytes from SRAM0,
transformed32N bytes from SRAM0x1000, and32 result bytes from SRAM0x2000.
At N64 the intervals are[0,0x400),[0x1000,0x1800),[0x2000,0x2020).
Keeping these intervals disjoint imposes input16N<=0x1000 and transformed32N<=0x1000.
The corresponding extent bounds are256 and128 packets.
The16bit position tag imposes4N<=65536, or N<=16384.
The native add_imm64 for output workspace uses a12bit immediate:16N<=4095, or N<=255.
The smallest static bound with the current addresses is128 packets/512 candidates.
The current producer selects64 packets. The bounds above describe its fields and allocation formulas.
Mixed native HTTP execution count remains0 at this document's compile-result boundary.

Read the b7 native ELF with `objdump -d --start-address=0x82f2890 --stop-address=0x82f2a30` for Commit,
`--start-address=0x82f0a90 --stop-address=0x82f0b90` for its u16 limits,
and `--start-address=0x82e9f27 --stop-address=0x82e9f55` for accumulation_limit.
