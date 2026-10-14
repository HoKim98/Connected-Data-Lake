# Command composition of the supplied tasks

The supplied EDF tasks run their PE program to the end on an AArch64 emulator (unicorn), which records every TUC command the program publishes, its operand cells and, at each LOADSFR, the SFR image bytes the command reads from SPM. The same recording runs the stage texts `rows::Compiled::lower` writes, so the two command streams stand side by side, operation by operation.

## Emulator environment

| Place                            | Value                                                                                                   |
| -------------------------------- | ------------------------------------------------------------------------------------------------------- |
| X0                               | the slot table: slot i at HBM `0x10000000·(i+1)` (the program ORs `0xc0` into the high bits)            |
| `0xfff80..0xfffd8`               | `ret` stubs; the program returns to a sentinel link address at its end                                  |
| `0x0c000100+4s`, `0x0c000200+8r` | command and operand cells; a store to the tail `0x0c000028` publishes the commands up to it             |
| `0x0c000020` read                | the tail: every command retired                                                                         |
| INTERRUPT (opcode 18)            | one completion: the hook at `[0xffff8]` runs with X0 = 0 at the yield call `0xfffc0`, or between blocks |
| completion between blocks        | every register (X0..X30, SP, NZCV, Q0..Q31) saved before the hook and restored after it                 |
| `0xfc800..0xfc810`, queued waits | read as `u64::MAX`: every dependency sequence stands complete                                           |
| unmapped pages                   | open as zeros                                                                                           |
| slot 0 of a segmented stage text | the stage's constants block at `0xc010000000` and at its alias `+0x1000000000`, one memory              |
| direct `DMA_W` descriptor        | copied when published: the fragment bytes at every loop point, addresses below `0x1000000` in PE memory |

A segmented stage text keeps its commands as replay records in its constants block: the entry relocates the records' addresses while the block's ready word holds 0, then writes 1 there, and streams each record's operands and command words into the cells, and its SFR images reach SPM by the first descriptor's copy of the block's tail.

| Task (chip 0 cluster 0)                                      | Commands | EXEC |
| ------------------------------------------------------------ | -------: | ---: |
| Qwen first T128 `7482236ed330efa3c9df12377cc7f3a5`           |      286 |   39 |
| Qwen mid T128 `b0377e65585f5c0f9658b0978b5ddf50`             |      573 |   77 |
| Qwen last T128 `3aa4aab44071be8cb22388260eee3ea3`            |      747 |  104 |
| Qwen attention b1 a1024 `d881ed2c7a76f4ec72ec0074ddfc2c9c`   |      462 |   56 |
| Qwen attention b128 a1024 `3476f596a0b1cfa91c102191cb3356d4` |      312 |   35 |
| GPT-OSS-120B RC5 `first_tokenwise_tw4`                       |      552 |   47 |
| GPT-OSS-120B RC5 `mid_tokenwise_moe_tw4`                     |     2206 |  195 |
| GPT-OSS-120B RC5 `last_tokenwise_moe_with_lm_head_tw4`       |     3914 |  354 |
| GPT-OSS-120B RC5 `sliding_window_attention_b1_a128_kv127`    |      298 |   26 |

## Operations

Each row names the supplied Mains of one operation by their unit fields and the stage lowering's Mains for the same operation. Sizes, bases and strides follow each side's tiling.

| Operation         | Supplied task                                                                                                                                                                                                                                                 | Stage lowering                                                                                                                                                                     |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Q·Kᵀ · scale      | EXEC `0x2f`, route 11: VRU `0x0104`, VRD Mul `0x45000`, mode `0xf0000102`, scalar `1/8`; Commit BF16                                                                                                                                                          | stationary walk, route 11 with the same VRU and VRD fields (`stationary::scaled_template`); FP32 Commit ahead of the mask run                                                      |
| mask              | EXEC `0x2b`: Logic AND `0x11000231` selects the score or `0xff7f0000` by the Bool mask, BF16 cast                                                                                                                                                             | the additive FP32 visibility run by the alternating Clip Add                                                                                                                       |
| softmax           | EXEC `0x20b` maximum (reduce `0x…440125`, seed −∞), EXEC `0x20b` exponential sum (FP route `0x300106`), EXEC `0x2b` division (FP route `0x200136`, BF16 cast)                                                                                                 | the same three Mains (`schedule::softmax`)                                                                                                                                         |
| P·V               | EXEC `0x27` route 9 (prefill); route 11, VRU `0x0143`, 16-slice group (decode)                                                                                                                                                                                | stationary walk, route 9                                                                                                                                                           |
| projection + bias | EXEC `0x2f`, route 11: activations in the TRF, weights streamed by fetch, VRU `0x3145` 16-slice group, VRD Add `0x10005`, Clip Add `0xf0000000010003` from the register file; Commit BF16                                                                     | stationary walk (weights in the TRF), route 11: VRU `0x3145` over groups of one slice, Clip Add from the register file the bias fills (`stationary::biased_template`); Commit BF16 |
| gate · SiLU       | EXEC `0x2f`, route 11: VRU `0x3145` 4-slice group, FPU sigmoid `0xf0000106`, Mul0 `0xf0000000010021` by the SplitLayer ring; Commit BF16                                                                                                                      | stationary walk, route 11: VRU `0x3145` over groups of one slice, the same arithmetic-unit fields (`dpe::activated_program`)                                                       |
| SiLU × up         | EXEC `0x2b`: alternating runs, FMA `0x88000000020023` (reader4 and writer5 FpFma), compaction `0x8821`, BF16 cast `0x16`                                                                                                                                      | the same Main (`native_stream` pair Main)                                                                                                                                          |
| down + residual   | EXEC `0x2f`, route 11: VRU `0x0143` 64-slice group, VRD Add `0x10005` with the residual in the register file                                                                                                                                                  | K-group walk, route 11, VRU `0x0143` 8-slice group                                                                                                                                 |
| RMSNorm           | EXEC `0x2b` mean (Mul0 square, reduce, Div by W, Clip Add ε/G, VRU `0x1543`), EXEC `0x20b` √ and `1/x` into the register file, EXEC `0x2b` Mul0 γ, Mul1 inverse, BF16                                                                                         | the statistic Main (Mul0 square, reduce, Div by W, Clip Add ε/G, VRU `0x1543`) into the register file, the inverse Main, the product Main Mul0 γ, Mul1 inverse                     |
| MXFP4 dequant     | Main1 exponent (EXEC `0x2001002b`, SETSFR `0x201`), Main0 shift, Main1 route-8 regrouping (EXEC `0x20010023`), VRF rows 160 and 64, Main1 dequantization (BF16 cast `0x26`, 32-byte Commit, SETSFR `0x2111`), opcode 12 TRF load, route-13 Main (EXEC `0x37`) | Main1 exponent, Main0 shift, VRF rows from 0, Main1 dequantization (BF16 cast `0x26`, 32-byte Commit), grouped GEMV                                                                |

The supplied projections hold eight tokens a slice in the TRF (MAC rows 8, one RF row 32 bytes of each token's K) and stream the weights from slice SRAM, the K axis split over a group of G slices whose partial packets the VRU group accumulator adds; their weights sit in HBM pre-tiled, one contiguous run a slice (UP: 34048 bytes, 76 channels × K 224).
