# PE task cache attributes and timing

Primary image: `/mnt/build/polytime-own-runtime/primary-peos-image.bin`.
Read AArch64 instructions with
`aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x338a0 --stop-address=0x338ac /mnt/build/polytime-own-runtime/primary-peos-image.bin`.
Helper0x338a0 supplies page stride4096 and attributes0x407 to mapper0x316d0.
Helper0x35778 supplies the same stride and attributes0x403.
Initial SPM mappings call0x338a0 at0x314bc and0x314d4.
MAIR_EL1 at0x31644..3165c is0xff44; SCTLR_EL1 at0x316ac..316b0 is0x1005.
Page attribute0x407 selects MAIR entry1, normal write-back memory.
Attribute0x403 selects entry0, normal memory with caching disabled.

`runtime/pe_bootstrap.rs` maps `[0,0xe8000)` and `[0xeb000,0x100000)` with0x407.
Primary0x31508..31524 maps `[0xe8000,0xeb000)` with0x403;
0x3152c..31548 maps `[0xeb000,0x100000)` with0x407.
The latter includes logical counters0xfc800/+8 and callbacks0xfff80..0xffff8.
Authored runtime pages at0x200000 and above retain0x403 for state and DMA descriptors.
The task stack descends from0xe8000 into the cached task range.
Before each program DMA, `program_invalidate` executes `DC IVAC` every64B
through the incoming program extent, enclosed by DSB instructions.
The original loader performs the same64B invalidation loop at0x151cc..151d8
and follows it with DSB at0x151e0 before calling its DMA writer.
The authored loader invalidates its instruction cache after DMA completion.
Compiled PE objects retain their own data-clean instructions: GPT first tw4
has `DC CVAC` at0x39c,0xb4c,0xdac and subsequent descriptor submissions.

RUN replies contain the normal16-byte result followed by two u64 counters:
byte16=program-copy ticks, byte24=task-execution ticks.
The counters use CNTPCT_EL0;25ticks equal1microsecond.
STATE+0xc0/+0xc8 hold the latest two values before CQ publication.
`POLYTIME_RESIDENT_TIMING=1` enables host aggregates every512 calls.
Host aggregates separate input preparation, task submission, output downloads,
mutable downloads and total invocation time. PE aggregates separate copy and task.
Each task entry reports `(calls,copy_ticks,run_ticks)` by resident task ID.
Host totals include H2D/D2H bytes and allocated HBM bytes.
Before cached task pages,512 PE calls measured4048microseconds of copying
and160872microseconds of task execution in the same Qwen VM.
The contemporaneous npu3 clock attributes reported2000000000Hz for all8 PEs.
