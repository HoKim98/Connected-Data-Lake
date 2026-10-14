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

## Compositions of any shape

The SDK ships the TCL kernels of its artifacts (`furiosa/kernels` of `furiosa-llm` 2026.3.0: `einsum_dpe`, `rms_norm`, softmax, attention; the Llama, GPT-OSS and Qwen3 tokenwise kernels). `tcl.kernel(bindings=…, config=…)` binds a kernel's axes to sizes, `furiosa.tcl.Kernel.from_edsl` writes its TC text, and `furiosa-tcc --target-npu renegade-4pe` compiles the text into an EDF. Its last step hands the generated PE program (C holding the Main and Sub images, the DMA descriptors and the TUC command calls) to `aarch64-linux-gnu-gcc` on standard input; a stand-in compiler earlier on `PATH` keeps it. The commands of the source read in order: `register_op_N(word, operands…)` publishes one TUC command (opcode `word >> 25`: 1 IMM2SFR, 2 SETSFR, 4 LOADSFR, 12 TRF load, 16 EXEC, 17 WAIT, 26 the task's end), `copy_dma_descriptor` fills a descriptor from a 96-byte image that starts at its source limits, `run_dma_static` publishes DMA_W.

BF16 `Y[T,F] = X[T,D]·W[F,D]ᵀ` through `einsum_dpe` on four PEs, with the Llama tokenwise compiler configuration (`llama.config.get_compiler_config`):

| T, D, F        | EXEC words in order (Main context: word)                                                                     | TRF fill                     | DPE Main                                                                                                                                                                                             |
| -------------- | ------------------------------------------------------------------------------------------------------------ | ---------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1, 896, 4864   | M0 `0x23`, M1 `0x23`, M0 `0x23`, M1 `0x2f`, M0 `0x2f`, M1 `0x2f`, M0 `0x2f`, M1 `0x2f`, M0 `0x23`, M1 `0x23` | opcode 12 ×5                 | route 11, VRU `0x0143` group 2 (`+0x165 = 1`), feed `[2,0,8,1,0,0,0,3]`, iteration `[14]`, acc `0x1001000e`, depth 5, read log 5                                                                     |
| 1, 4864, 896   | M0 `0x23`, M1 `0x23`, M0 `0x23`, M1 `0x2f`, M0 `0x2f`, M1 `0x23`                                             | opcode 12 ×2                 | route 11, VRU `0x0143` group 4, feed `[2,0,8,1,0,0,0,3]`, iteration `[38]`, acc `0x10010026`, depth 5, read log 5                                                                                    |
| 1, 896, 896    | M0 `0x33`, M1 `0x33`, Sub `0x141`, M0 `0x3f`, M1 `0x23`                                                      | Sub                          | route 15 (tensor `[8,4,1,2]`), VRU `0x0143` group 8, feed `[2,0,8,1,1,1,0,3]`, iteration `[4,4]`, acc `0x10004`, depth 5, read log 5                                                                 |
| 1, 896, 128    | M0 `0x33`, M1 `0x23`, M0 `0x23`, M1 `0x33`, Sub `0x141`, M0 `0x2f`, M1 `0x23`                                | Sub                          | route 11, VRU `0x0143` group 2, feed `[2,0,8,1,1,1,0,3]`, iteration `[2,8,2]`, acc `0x10010010`, depth 5, read log 5                                                                                 |
| 8, 896, 4864   | M0 `0x23`, M1 `0x23`, M0 `0x3f`, M1 `0x23`, M0 `0x23`                                                        | opcode 12                    | route 15 (tensor `[8,4,8,2]`), VRU `0x0001`, feed `[2,0,8,1,0,0,0,3]`, iteration `[7,8,10]`, acc `0x10020038`, depth 4, read log 4                                                                   |
| 32, 896, 4864  | M0 `0x23`, Sub `0x141` ×2, M1 `0x27`, M0 `0x27`, M1 `0x23`, M0 `0x23`                                        | Sub                          | route 9                                                                                                                                                                                              |
| 128, 896, 4864 | M0 `0x23`, Sub `0x141` ×2, M1 `0x23`, M0 `0x3f`, M1 `0x3f`, M0 `0x23`                                        | Sub (eight tokens a MAC row) | route 15 (tensor `[8,4,8,2]`), VRU `0x0143` group 4, feed `[2,0,8,1,2,2,0,3]`, iteration `[4,2,7,4,20]`, acc `0x1004001c`, depth 3, read log 3: the fields of the supplied Qwen MLP UP Main `0xef00` |
| 128, 896, 128  | M0 `0x23`, Sub `0x141`, M1 `0x23`, M0 `0x23`, M1 `0x2f`, M0 `0x23`                                           | Sub                          | route 11, VRU `0x0143` group 16, feed `[2,0,8,1,1,1,0,3]`, iteration `[8,7,4]`, acc `0x10040007`, depth 3, read log 3                                                                                |
| 128, 4864, 896 | M0 `0x23`, M1 `0x33`, M0 `0x33`, Sub `0x141`, M1 `0x23`, M0 `0x2f`, M1 `0x23`, M0 `0x23`, M1 `0x23`          | Sub                          | route 11, VRU `0x0143` group 64, feed `[2,0,8,1,1,1,0,3]`, iteration `[4,10,4,56]`, acc `0x4000a`, depth 3, read log 3                                                                               |

Every program turns its Main contexts in strict alternation (Main0, Main1, Main0, …), each next image loading while the EXEC before it runs, the form `rows::alternate` gives the stage texts. The DPE pass splits K over a slice group whose partial packets the VRU group accumulator adds at every shape, the group size and the iteration following T, D and F. Route-8 (`0x23`) and tensor-unit (`0x33`) relayouts carry the operands in and the products out. One T=1 projection weight row of 896 BF16 takes its slice pair half a row each (read log 5, 32 products a root, 14 steps of 32 columns), and the TRF loads by opcode 12 operands (SRAM base and row count, network geometry, write geometry) in place of a Sub image and EXEC `0x141`. At T=128 a slice holds 20 rows of W (35 840 bytes), regrouped into four K quarters by route 8, and the TRF eight tokens a MAC row.

```sh
SDK=/mnt/build/venvs/furiosa-llm-2026.3.0
"$SDK/bin/python3" - <<'PY' > k.tc
from __future__ import annotations
import furiosa.tcl as tcl
from furiosa.tcl import Kernel
from furiosa.kernels.llama.common.dense_mlp_w16a16 import einsum_dpe
from furiosa.kernels.llama.config import get_compiler_config
@tcl.kernel
def proj(x: bf16[T, D], w: bf16[F, D]) -> bf16[T, F]:
    out: bf16[T, F] = einsum_dpe(x, w, [T, F])
    return out
bindings = {'T': 1, 'D': 896, 'F': 4864}
print(Kernel.from_edsl(tcl.kernel(bindings=bindings, config=get_compiler_config(bindings), strict=True)(proj._func)).dsl)
PY
mkdir -p bin && printf '#!/bin/sh\ncat > pe.c\nfor a; do case $a in -I*) cp -r "${a#-I}" include;; esac; done\nexit 1\n' > bin/aarch64-linux-gnu-gcc && chmod +x bin/aarch64-linux-gnu-gcc
TMPDIR=$PWD PATH=$PWD/bin:$PATH "$SDK/bin/furiosa-tcc" --target-npu renegade-4pe --output "$PWD/k.edf" "$PWD/k.tc"
```
