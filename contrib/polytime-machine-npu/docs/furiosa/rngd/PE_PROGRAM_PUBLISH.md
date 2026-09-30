# Publishing resident PE program bytes

`pe_bootstrap.rs` maps the program windows at0x100000..0x200000 and
0x300000..0x380000 with page attributes0x407. MAIR_EL1=0xff44 supplies
normal write-back memory at attribute index1. SCTLR_EL1=0x1005 enables
data and instruction caches alongside address translation.

`copy_program` sends complete256-byte regions through local DMA. Scalar
stores supply the final0..255 bytes. Those stores enter the PE data cache
when the destination is a program window. The instruction fetch path and
tensor engines consume the published SPM image.

A fresh image follows this sequence:
1. Invalidate its data-cache lines before DMA (`DC IVAC`, then `DSB`).
2. Copy its full image, including the scalar tail.
3. Clean each64-byte image line to coherence (`DC CVAC`, opcode0xd50b7a28
   for X8), then `DSB SY`.
4. Invalidate the instruction cache (`IC IALLU`), then `ISB`.
5. Enter the compiled task and retain its resident program address.

Cached task invocations jump directly to `program_ready`. The publication
work belongs to each image's initial load. The existing256-byte DMA and
alignment-aware scalar loops also serve HBM copies.

Inspect the emitted instruction encoding with AArch64 assembler input
`dc cvac, x8` followed by `aarch64-linux-gnu-objdump -d` on its object.
Read `program_invalidate`, `program_clean`, `program_publish`, and the page
table construction in `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs`.
Initial-response measurements accompany [GPT_COLD_STORAGE.md](GPT_COLD_STORAGE.md).
