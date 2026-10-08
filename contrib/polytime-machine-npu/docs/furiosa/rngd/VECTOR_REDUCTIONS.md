# Row reductions on the vector units

`contrib/polytime-machine-npu/src/compiler/lower/rngd/reduce.rs` compiles `Softmax`, `Normalize`, `Reduce`, `TopK`, `Scan` and `Rotate` rows into static unit schedules (`reduce::plan` → `reduce::Plan`, placed into a stage by `reduce::PROGRAMS` through `rows::programs`). A schedule holds Main and Sub images and the SRAM page table as text blocks, 256-byte tensor DMA descriptors whose HBM ends resolve at entry (`rows::Address`), constants in linear memory, and the TUC commands in order: IMM2SFR and LOADSFR of the page table, LOADSFR of the Main image (and the Sub piece holding the register-file row base and count at Sub `+0x90/+0x92`), SETSFR of a branch word, EXEC, WAIT on EXEC ID 0, DMA_W with one descriptor per fused PE slot and its tag, WAIT on every tag of a phase. The PE core resolves the addresses, publishes the batches and waits; every value comes from the vector units.

Rules read the row kind, ranks, extents, strides, encodings and attributes alone.

## Layout

| Part | Rule |
|---|---|
| rows | X's outer axes past extent one, merged where every operand continues densely; the innermost axis is the row, unit stride |
| slices | slice group `g` of `G = 2^n` slices holds rows `[g·r, g·r + r)`; slice `m` of the group holds columns `[m·W/G, (m+1)·W/G)` of each, row after row; `G` is the least power of two whose regions fit 448 KiB of SRAM (`W/G` a multiple of 8, `G ≤ 64`) |
| blocks | when the rows of one pass leave SRAM, the schedule repeats over row blocks of fewer rows a slice (the same Mains, the DMA ends moved) |
| flits | 8 FP32 lanes: 8 consecutive columns of one row; BF16 widens at fetch (`+0x0c = 0x0008_0080`), Bool8 at fetch (`0x0004_0080`, 8-byte flits) |
| statistics | a route-2 Main folds each row's 4-lane units (reduce `0x25`, accumulators `[W/(4G), r]` strides `[0, 1]`), the VRU folds the group (`+0x160 = 0x1543`, `+0x165 = n`, VRD Add `+0x1e8` / Max `+0x200` / Min `+0x218`), compaction `0x0112` keeps each row's value: eight rows a register-file row |
| reads | broadcast (`0x25`, indexer `[2, W/(8G), r]` strides `[0, 0, 4]`): one FP32 per row for every access of the row; contiguous (`0x26`, `[2, f]` strides `[16, 32]`): eight rows' values as one flit, or a gain's flits along each row (`[2, W/(8G), r]` strides `[16, 32, 0]`) |
| two runs | the alternating-run Main: 16-flit chunks of two runs enter in turn (`+0x230 = 0x1000_0002` by SETSFR after the image), the first chunk writes the unit's register file, the second reads it; Clip Add, Max, Min, FMA MulF or Logic OR |

## Schedules

| Row | Mains |
|---|---|
| `Softmax` | maximum (Mul0 × scale), total of `exp(x − max)` (FMA SubF broadcast, Exp), `exp(x − max) / total` (FPU DivF broadcast) committed BF16 (cast `0x16`) or FP32. A float mask adds by the alternating run to the scaled scores; a Bool8 mask converts (`Int8` fetch, FXP add `−1`, FXP product `0x00800001`: 0 kept, `0xff7fffff` masked) and adds the same way. A sink adds `exp(sink − max)` to each row's total: each row's value lands alone in a zeroed flit, a FloatAdd fold over the flit and the statistics Main pack eight rows a flit, then FMA SubF contiguous, Exp, FMA AddF contiguous. The soft-cap computes `2cap·(σ(2x·scale/cap) − ½)` (Mul0, FPU sigmoid mode 6, FMA AddF, Mul1) before the three Mains. |
| `Normalize` | RMS: square total ÷ W (Mul0 square, Div `0xf0000101`); `1/√(mean + ε)` from an ε run (FMA AddF contiguous, FPU √, Div `0xf0000121` with 1.0) into the register file; a gain and a shift every row shares into register-file rows (one segment a slice; the offset gain + 1 by FMA AddF), then `x · inverse · γ + β` in one Main (Mul0 broadcast, Mul1 and FMA contiguous); gains past the register file by the alternating run. Layer: mean, centred run (FMA SubF broadcast), square total ÷ W, inverse, products. Group: each group of columns a statistic. A residual adds by the alternating run, rounds to its encoding, returns to HBM and feeds the statistics. |
| `Reduce` | Sum, Mean (Div ÷ W), Max, Min, sum of squares (Mul0 square) into the register file, then a zero run plus the statistics (FMA AddF contiguous) into Y; Any and All of Bool8: IntMax and IntMin of the widened bytes, Logic OR of the register-file integers into a zero run, the low byte of each into Y |
| `Reduce` ArgMax, ArgMin | the extreme; `d = max − x` (Mul0 × −1, FMA AddF broadcast) or `x − min`, +0 at the extreme; Branch Greater (`+0x230 = 0x311`, compare scalar 0.0) with Logic AND (`0x1100_0231`) writes the sentinel W where `d > 0`; the alternating run ORs the column labels in (a constant table, each slice its segment); IntMin (`0x0022_0125`) gives the first column; I64 takes a zero row then the low words |
| `TopK` | k rounds over V = X (−X for the smallest): the maximum, its first column as above (integer labels for the index output; FP32 labels `S + j` with `S` the least power of two past W and the sentinel `2S − 1`, one exponent for all, so a label ORed into the sentinel stays the sentinel, for the removal), the value and the index into column r of the outputs, and the removal of that cell: `e = key − least` (FMA SubF broadcast, +0 at the cell alone), then Branch Greater `e > 0` with Logic AND writing `0x7f7fffff` ahead of the FMA's `+ 0xff7fffff`: 0 everywhere, `0xff7fffff` at the cell, added by the alternating run |
| `Scan` | log-step prefixes along the row (suffixes for the reverse scan). Rows with `P + W ≤ 512` (`P` the largest shift, at least 8) sit in slots of a power of two of elements, each slot inside one 2 KiB block, behind `P` identity elements (ahead of them for the reverse scan); BF16 rows widen into the slots; pass `s` copies every row from `s` elements back (ahead) into a run whose slots keep the identity (SRAM to SRAM, the read shifted, the write aligned) and the alternating run combines the two runs (Clip Add, FMA MulF, Clip Max, Clip Min). Longer rows move into lanes: column `j` is flit `j`, row `r` of a slice (up to four) lane `2r`, by one-word DMA fragments, and pass `s` combines the run with itself `32·s` bytes over. The last pass commits Y's encoding |
| `Rotate` | split-half pairs: the rows, the rows with halves swapped, `[cos ∣ cos]` and `[sin ∣ sin]` by DMA; the left halves of the sine run negated in place (Mul0 × −1); `x·[cos∣cos]` and `swap(x)·[−sin∣sin]` and their sum by the alternating run; columns past the rotary width copy HBM to HBM |

## Device rules the schedules keep

| Rule | Consequence |
|---|---|
| a route-2 Main that writes its flits into register-file rows takes the concat layer (`+0x3f3 = 1`); with `+0x3f3 = 0` each row holds lanes 0..3 alone | gain, shift and label loads set it; the reduce Mains (compaction `0x0112`) keep `+0x3f3 = 0` as the shipped images do |
| the alternating-run Main's reader 4 and writer 5 address register-file rows from their bases `+0x460/+0x462` | the schedules give them rows 240..255, past every statistic, so a pair between a statistic and its reader keeps the statistic |
| Clip Add, Max and Min take the FP32 operation code 3 (`0x0002_0023` under the pair's ID 8 condition); VRD Add and Max take 2 for FP32, VRD Min takes 1 for integers | the unit names the operation, the code the data type |
| reduce row operations: IntAdd 0, IntMax 1, IntMin 2, FloatAdd 3, FloatMax 4, FloatMin 5; FPU modes: DivF 1, Sqrt 2, Sigmoid 6, NaturalLog 8 | as the shipped RMS, softmax and sampler images set them |
| VRU group fold: `+0x160 = 0x1543`, `+0x164 = 0`, `+0x165 = log2 G`, VRD selector `+0x1c8` (Add `0x0001_0005`, Max `0x0002_0050`, Min `0x0003_0500`) | every slice of the group takes the folded value; rows of 151936 columns fold over 8 slices |
| slice SRAM takes DMA writes as whole 8-byte words: the bytes of a word outside the fragment turn to zero (`lab-hbm0-sram4-64`: words 0 and 17 zero around a 64-byte fragment at offset 4; `lab-hbm0-sram0-36x4`: words 8 and 26 zero at the 36-byte fragment seams; `lab-apart-4-60`: a 4-byte write at word 0 zeroes word 1) | fragments start at 8-byte boundaries of their run (one fragment where an 8-byte multiple up to 8 KiB divides the run, else 8 KiB fragments and the tail as its own transfer); a per-row value lands alone in a zeroed flit; a shifted copy reads from the shifted place and writes to the aligned one |
| a read that starts 4 bytes past an 8-byte word drops one word: from HBM the word ahead of every 256-byte boundary it crosses (`lab-x-hbm-mis`: words 62, 127, 190 .. read 0), from SRAM the word ahead of an 8 KiB boundary (`lab-x-src`) and words inside 4 KiB scan slots (`scan-sum-f32-4x1024` on 4 KiB slots, label r19); single-word reads and reads that start on an 8-byte word arrive whole (`lab-x-hbm`, `lab-x-hbm-2`, `lab-x-s2a`, `lab-x-s2b`, `lab-x-dst`, `lab-x-ctl`); a 2-byte fragment from an address 2 past a word lands 2 past the destination word | operand rows start on 8-byte words (`W` a multiple of 8); a shifted scan copy stays inside one 2 KiB slot; per-row values move one word a fragment; a BF16 sink lands in lane 0 or 1 of its flit and the fold over the flit counts it either way |
| HBM reads from 8-byte words and SRAM writes cross 8 KiB boundaries whole, across slices too (`lab-x-hbm`, `lab-x-hbm-2`, `lab-x-s2a`, `lab-x-s2b`, `lab-x-dst`) | regions and rows take any 256-byte placement |
| SRAM → HBM fragments of 1, 2, 4 and 8 bytes write exactly their bytes at any HBM offset | per-row results leave as `r` values a slice; Bool8 results leave as the low byte of a 32-bit word |
| the units run in the order Branch, Logic, FXP, FP cluster, Divider, Clip, VRU cast; the Branch unit compares the fetched stream | `d` and `e` commit before the Mains that compare them; a Logic write feeds the FP units after it |

## Measurements

`benchmarks/rngd-vector-reductions-*`: one card (npu:0:0-3), the schedule run from a task on the lead PE, against `kernel::execute` (the reference every lane shares).

Label r20: 72 forms and 15 DMA labs in one session on one card; every form status 0 with its 64-byte guard intact, each form from a task on the lead PE (the schedule's commands) and through the stage engine (`rows::compile`, one step). Lowest cosine 0.99999997 (BF16 RMSNorm rows, 1 BF16 ulp on 2 to 24 elements); FP32 sums differ from the reference's sequential FP32 sum in summation order. Scans past 512 slot elements run on the lane layout, one DMA word a column in and out.

| Form | Mains | Call µs (schedule task) | Call µs (stage engine) | Agreement |
|---|---|---|---|---|
| `scan-sum-f32-4x1088` | 22 | 603.4 | 600.8 | 424/4352 bit-equal, rel 4.4e-04 |
| `scan-sum-bf16-f32-8x256` | 9 | 15.2 | 12.1 | 2048/2048 bit-equal |
| `scan-prod-f32-2x64` | 6 | 10.3 | 7.6 | 30/128 bit-equal, rel 5.3e-07 |
| `scan-max-f32-4x256` | 8 | 14.5 | 11.2 | 1024/1024 bit-equal |
| `scan-min-bf16-4x128` | 8 | 12.1 | 9.2 | 512/512 bit-equal |
| `scan-sum-reverse-f32-4x256` | 8 | 14.4 | 11.3 | 232/1024 bit-equal, rel 3.6e-06 |
| `scan-sum-f32-1024x64` | 6 | 30.1 | 26.0 | 29747/65536 bit-equal, rel 2.5e-03 |
| `scan-max-bf16-512x128` | 8 | 31.0 | 26.7 | 65536/65536 bit-equal |
| `scan-sum-f32-1x1088` | 22 | 215.6 | 212.4 | 48/1088 bit-equal, rel 4.0e-04 |
| `scan-max-f32-4x1088` | 22 | 603.4 | 601.1 | 4352/4352 bit-equal |
| `scan-sum-f32-4x1024` | 10 | 558.4 | 556.7 | 425/4096 bit-equal, rel 1.3e-03 |
| `scan-sum-f32-4x1152` | 22 | 638.8 | 636.2 | 410/4608 bit-equal, rel 4.0e-04 |
| `topk-f32-1x9496-k4` | 57 | 175.3 | 172.3 | 4/4 bit-equal; slot 2: 4/4 bit-equal |
| `topk-f32-1x8320-k4` | 57 | 161.9 | 153.2 | 4/4 bit-equal; slot 2: 4/4 bit-equal |
| `topk-f32-1x16384-k4` | 47 | 151.8 | 147.8 | 4/4 bit-equal; slot 2: 4/4 bit-equal |
| `topk-f32-1x65536-k4` | 47 | 158.0 | 154.0 | 4/4 bit-equal; slot 2: 4/4 bit-equal |
| `topk-f32-16x2048-k4` | 47 | 97.0 | 95.1 | 64/64 bit-equal; slot 2: 64/64 bit-equal |
| `topk-f32-1x151936-k8` | 121 | 396.2 | 400.2 | 8/8 bit-equal; slot 2: 8/8 bit-equal |
| `sm-f32-14x1088` | 3 | 5.7 | 5.2 | 172/15232 bit-equal, rel 2.1e-06 |
| `sm-f32-scaled-bool-14x1088` | 6 | 10.2 | 10.4 | 3791/15232 bit-equal, rel 1.1e-06 |
| `sm-bf16-scaled-28x128` | 3 | 4.3 | 4.8 | 3584/3584 bit-equal |
| `sm-f32-float-mask-8x256` | 4 | 6.1 | 6.4 | 496/2048 bit-equal, rel 6.8e-07 |
| `sm-bf16-f32-1x4096` | 3 | 7.8 | 8.3 | 0/4096 bit-equal, rel 1.5e-06 |
| `sm-bf16-prefill-14x128x128` | 3 | 8.0 | 8.1 | 229372/229376 bit-equal, rel 7.1e-03 |
| `red-sum-f32-14x896` | 2 | 8.6 | 8.8 | 3/14 bit-equal, rel 2.2e-05 |
| `red-mean-f32-1x896` | 2 | 4.4 | 4.7 | 0/1 bit-equal, rel 2.4e-07 |
| `red-max-f32-14x1088` | 2 | 8.6 | 9.0 | 14/14 bit-equal |
| `red-min-bf16-16x256` | 2 | 8.7 | 9.0 | 16/16 bit-equal |
| `red-sumsq-bf16-f32-64x896` | 2 | 25.0 | 25.2 | 0/64 bit-equal, rel 3.1e-06 |
| `red-mean-f32-512x896` | 2 | 28.2 | 28.2 | 32/512 bit-equal, rel 2.3e-04 |
| `rms-bf16-1x896` | 4 | 7.3 | 7.7 | 894/896 bit-equal, rel 6.6e-03 |
| `rms-f32-14x64` | 4 | 6.6 | 7.3 | 527/896 bit-equal, rel 3.0e-07 |
| `rms-bf16-128x896` | 4 | 12.6 | 12.8 | 114664/114688 bit-equal, rel 7.8e-03 |
| `rms-bf16-1x4096` | 5 | 13.1 | 13.3 | 4089/4096 bit-equal, rel 6.5e-03 |
| `rms-plain-f32-4x896` | 3 | 5.7 | 6.1 | 896/3584 bit-equal, rel 7.1e-07 |
| `rms-offset-bf16-8x256` | 4 | 6.7 | 7.1 | 2048/2048 bit-equal |
| `layer-f32-8x768` | 7 | 11.5 | 11.8 | 1881/6144 bit-equal, rel 3.2e-04 |
| `layer-bf16-plain-4x512` | 5 | 6.7 | 7.2 | 2048/2048 bit-equal |
| `group-f32-2x512-g4` | 7 | 9.9 | 10.3 | 521/1024 bit-equal, rel 5.8e-04 |
| `rope-bf16-14x64` | 4 | 10.5 | 9.6 | 896/896 bit-equal |
| `rope-f32-7x2x128` | 4 | 9.9 | 8.8 | 1792/1792 bit-equal |
| `rope-bf16-prefill-32x8x128` | 4 | 15.1 | 13.2 | 32768/32768 bit-equal |
| `sm-sink-f32-14x1088` | 7 | 11.2 | 11.4 | 430/15232 bit-equal, rel 1.1e-06 |
| `sm-sink-bf16-2x7x64` | 7 | 9.2 | 9.6 | 896/896 bit-equal |
| `rms-residual-bf16-4x896` | 5 | 10.1 | 10.0 | 3584/3584 bit-equal; slot 3: 3584/3584 bit-equal |
| `red-any-bool-14x1088` | 2 | 8.4 | 8.5 | 14/14 bit-equal |
| `red-all-bool-32x128` | 2 | 13.6 | 13.8 | 32/32 bit-equal |
| `red-any-bool-32x128` | 2 | 13.5 | 13.8 | 32/32 bit-equal |
| `red-argmax-f32-i32-14x128` | 6 | 11.4 | 11.7 | 14/14 bit-equal |
| `red-argmax-bf16-i64-4x1088` | 6 | 12.0 | 12.0 | 4/4 bit-equal |
| `red-argmax-bf16-i64-64x256` | 6 | 29.2 | 29.6 | 64/64 bit-equal |
| `topk-f32-largest-8x128-k4` | 47 | 57.0 | 54.2 | 32/32 bit-equal; slot 2: 32/32 bit-equal |
| `topk-bf16-smallest-4x64-k8` | 99 | 88.3 | 81.1 | 32/32 bit-equal; slot 2: 32/32 bit-equal |
| `topk-moe-f32-14x128-k4` | 47 | 64.8 | 61.4 | 56/56 bit-equal; slot 2: 56/56 bit-equal |
| `red-argmax-bf16-i64-1x151936` | 8 | 55.6 | 55.0 | 1/1 bit-equal |
| `red-max-f32-1x128256` | 2 | 27.8 | 28.1 | 1/1 bit-equal |
| `sm-f32-2x65536` | 3 | 42.6 | 43.1 | 0/131072 bit-equal, rel 6.0e-05 |
| `rms-bf16-1x16384` | 6 | 32.6 | 32.8 | 16384/16384 bit-equal |
| `sm-bf16-prefill-14x1024x1024` | 3 | 258.2 | 258.4 | 14678941/14680064 bit-equal, rel 7.8e-03 |
| `sm-cap-f32-8x256` | 4 | 5.1 | 5.6 | 13/2048 bit-equal, rel 7.1e-06 |
| `sm-cap-scale-bool-bf16-14x1088` | 6 | 10.1 | 10.8 | 15230/15232 bit-equal, rel 4.9e-03 |
| `rope-partial-bf16-4x8x128-r64` | 4 | 12.2 | 11.2 | 4096/4096 bit-equal |
| `sm-log-f32-14x1088` | 5 | 8.0 | 8.5 | 4714/15232 bit-equal, rel 4.7e-07 |
| `red-logsumexp-f32-14x896` | 4 | 10.0 | 10.4 | 6/14 bit-equal, rel 8.0e-08 |
| `sm-prefill-mask-14x256x256` | 6 | 33.4 | 33.3 | 917470/917504 bit-equal, rel 7.8e-03 |
| `red-min-bf16-1x151936` | 2 | 52.3 | 52.5 | 1/1 bit-equal |
| `red-sum-f32-1x128256` | 2 | 27.8 | 28.0 | 0/1 bit-equal, rel 3.9e-04 |
| `red-argmin-f32-i32-2x128256` | 7 | 55.8 | 55.8 | 2/2 bit-equal |
| `sm-sink-bf16-64x8x64` | 7 | 24.3 | 23.7 | 32766/32768 bit-equal, rel 7.5e-03 |
| `sm-sink-f32-512x64` | 7 | 18.4 | 18.6 | 8160/32768 bit-equal, rel 6.3e-07 |
| `red-argmin-f32-i64-1x896` | 6 | 9.7 | 9.9 | 1/1 bit-equal |
| `sm-f32-1x151936` | 3 | 50.2 | 50.6 | 0/151936 bit-equal, rel 1.4e-04 |

Labs (`lab-*`, slice 0 SRAM read back after the named transfers, X a run of u32 `i`): `lab-hbm0-sram4-64`, `lab-hbm4-sram0-64`, `lab-hbm0-sram0-36x4`, `lab-sram0-sram4-64`, `lab-sram4-sram0-64`, `lab-apart-4-60`, `lab-x-hbm`, `lab-x-hbm-2`, `lab-x-s2a`, `lab-x-s2b`, `lab-x-dst`, `lab-x-ctl`, `lab-x-src`, `lab-x-hbm-mis`, `lab-x-rt`.

```sh
rg -n 'fn softmax|fn normalize|fn reduce|fn position|fn logical|fn top_k|fn scan|fn rotate|fn pair|fn group|PROGRAMS' contrib/polytime-machine-npu/src/compiler/lower/rngd/reduce.rs
```
