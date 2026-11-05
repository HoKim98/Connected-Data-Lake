# GPT sampler public ABI and PE arithmetic

The licensed GPT sampler is `edfs/random_sample_samplerN.edf` in `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`. Its manifest gives `role=random_sample`, sampler buckets `N=4,8,16,32,64,128,256,512,1024,2048,4096`, TP32/PP1 and 372 EDF members. The model directory's `LICENSE` supplies Apache-2.0 terms. `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_random_sample` expresses its public operation as ordinary Rust through 17 source words; `serving/src/lib.rs::invoke` marks that callable at stage four.

## Public tensor and argument table

| Ordinal | Input or output  | Dtype and logical dimensions |
| ------: | ---------------- | ---------------------------- |
| 0       | logits           | Bfloat16 `[4096,201088]`     |
| 1       | logit_indices    | RawInt32 `[N]`               |
| 2       | noise            | Float32 `[N]`                |
| 3       | penalty          | Bfloat16 `[N,201088]`        |
| 4       | structured_mask  | Bool `[N,201088]`            |
| 5       | apply_min_length | RawInt32 `[N]`               |
| 6       | temperature      | Float32 `[N]`                |
| 7       | top_k            | RawInt32 `[N]`               |
| 8       | top_p            | Float32 `[N]`                |
| 9       | min_p            | Float32 `[N]`                |
| 10      | result           | RawInt32 `[N]`               |
| 11      | log_probs        | Float32 `[N,201088]`         |

The private argv table places weight at byte `+0`, reserved at `+8`, two DRAM stacks at `+16/+24`, input i at `+32+8i` and output o at `+112+8o`. Sampler4 chip0/cluster0 PE entry `0xa054→0x4db4` retains argv in X20/X19. PE PC `0x5088,0x51c8,0x539c,0x5764,0x5c48,0x5ccc,0x5d10` loads index, mask, penalty, logits, minimum-length, temperature and top-k pointers respectively. PC `0xc8cc` loads log_probs at `argv+120`; PC `0xd038` loads token result at `argv+112`.

Source words 0..9 name the inputs, 10/11 name the outputs, 12/13 name FP32 score and integer-key workspaces, and 14/15/16 give N, vocabulary width and EOS ID. The source layout reserves `4V` bytes for FP32 scores plus integer-key storage; the PE object's own allocation remains in `Npu.task_data`.

## Four-chip Copy and allocation geometry

`task_binaries_map.binary_shape=[4,2,1,162304]` for sampler4. Chip0/cluster0 contains 162200 actual PE bytes; its PE byte stream starts at EDF file offset 60, comprising an eight-byte frame and 52-byte CBOR Blob header. Each SPM address in this document is an offset inside that stream. The public vocabulary splits into four chip pieces padded to 51200 entries. Chip0..2 receive 102400 B of a logits row, chip3 receives 94976 B, and all four pieces have 102400 B local pitch. The host logits row pitch is 402176 B. Index input1 broadcasts to the four chips; N samples partition by chip.

Sampler4's per-chip I/O allocation sizes are `[419430400,16,4,409600,204800,4,4,4,4,4,4,819200]` B in public ordinal order. Constant allocation is 9568256 B per chip, with DRAM stacks 2052096 and 409600 B. The public output Copy strips padded vocabulary entries: each chip contributes `201088×4=804352` B of FP32 log probabilities. Device result and log-probability IDs 1497/1495 map to public IDs 1508/1509; the result uses block10 and log probabilities block11.

## Score, probability and dtype boundaries

The object expands BF16 logits and BF16 penalty, applies the Bool mask and minimum-length rule, and divides scores by the effective temperature. Public temperature input6 resides at argv+80; the PE uses FP32 scalar `0x2edbe6ff` as its positive floor. The comparison's typed Greater predicate and Logic selector preserve a temperature above that floor and select the floor for the other branch. [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) gives its branch bit fields. BF16 score encoding feeds the ordered-key top-k selection.

| Profile             | PE Main                                   | Physical arithmetic and storage                                                                              |
| ------------------: | ----------------------------------------: | ------------------------------------------------------------------------------------------------------------ |
| 342/344/346         | `0x21b50`                                 | FP32 maximum, score-minus-maximum, Exp and normalization; VRU cast `0x16`, Commit0, 16/16 B BF16 probability |
| 350                 | `0x22078`                                 | BF16 probability expansion into FP32 32/32 B cells                                                           |
| 352                 | `0x221d8`                                 | FloatMax with `Reduce=0xc8440125`, seed `−inf`                                                               |
| 356/358/360/362     | `0x22700/0x22c28/0x215a8/0x11ce0`         | min-p maximum product, strict less comparison and conditional `−inf`                                         |
| 368/370/372         | `0x23678/0x23ba0/0x240c8`                 | filtered-score FloatMax, ExpSum and FP32 softmax                                                             |
| 374                 | `0x245f0`                                 | FPU `0xf0000108` natural Log, FP32 commit                                                                    |
| 414/416/420/422/424 | `0x261d8/0x26700/0x22c28/0x26c28/0x27150` | CDF maximum, noise product, prefix comparison, sentinel replacement and minimum-index IntMin                 |

Main `+0x338/+0x340/+0x360/+0x378/+0x3b0` hold FP route, FMA, FPU, Exp and Reduce. Main `+0x1c2` selects VRU Bfloat16 cast mode six with count one. The PE's FP32→BF16 converter matches native routine `0x82e2ca0..0x82e2d38`: finite normals round to nearest with ties to even, FP32 subnormals become signed zero, NaNs become `0x7fc0`, finite overflow saturates at `0x7f7f/0xff7f`, and input infinities remain infinities. `0x21b50` commits the cast stream as BF16; `0x22078` expands that stored value for the min-p maximum.

The natural-log image `0x245f0` has route `0x200060`, FPU mode `0xf0000108`, cast0 and FP32 32/32 B fetch/commit. Its source unary operation is Log: native parser `0x7e07cdd..cf2` maps RO `0x9d6e93="Log"` to unary9, lowerer `0x3aebb0b` maps unary9 to typed FPU7, family table `0x83081e2` maps typed7 to hardware8, and calculator `0x7e04e18` calls `logf`. The filtered-score probability supplies the final FP32 `ln(probability)`.

The CDF reduction `0x261d8` uses FloatMax, two `−inf` seeds, temporal limit800 and VRU group8. `0x26700` pairs public noise with that maximum; `0x22c28` forms `prefix_i−noise×max(prefix)`. Branch Greater311 retains natural index i for a positive difference. Logic image `0x26c28` substitutes sentinel 204800 for the other cells; `0x27150` performs IntMin with `Reduce=0xc8220125` and two `0x7fffffff` seeds. The result is the smallest index whose prefix exceeds the scaled noise. [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) gives the grouped prefix and public log-probability Copy; [SAMPLER_THRESHOLDS.md](SAMPLER_THRESHOLDS.md) gives cutoff and equality arithmetic.

The PE profile tensor sequence gives the public data path explicitly:

| Profile             | Tensor path                                    | Main image / operation                                        |
| ------------------: | ---------------------------------------------- | ------------------------------------------------------------- |
| 346                 | 1114/1308/1309→782                             | `0x21b50`, FP32 score softmax and BF16 probability store      |
| 350                 | 782→1153                                       | `0x22078`, BF16 expansion with 32/32B commit                  |
| 352/356             | 1153→913; 595/596/1321→597                     | `0x221d8` probability max; `0x22700` min-p MulF               |
| 358/360/362         | 1153/1046/1485→1047→1306→725                   | threshold subtraction, Less branch and `−inf` score selection |
| 368/370/372/374     | 413→1310→1311→838→468                          | filtered FP32 max, ExpSum, divide and natural Log             |
| 378/404/408         | 1165→1171; 1165/1168/1169→1166; 1166/1302→1177 | 800-cell group sum, local prefix and group-offset Add         |
| 414/416/420/422/424 | 969→970→650→1104→1035→772                      | CDF max, noise scale, strict comparison, sentinel and IntMin  |

Public min-p input9 maps argv+104→`E600`→`E700`. Public noise input2 maps argv+48→`E800`→`E300`; top-p input8 maps argv+96→`EA00`. Main `0x22700` fetches paired `E700` and `E400` with signed strides `[32,−768]`: E400 holds the maximum of BF16-stored probabilities expanded to FP32. Main `0x26700` fetches paired `E300` and `E400` with strides `[32,+256]`: E400 holds the FP32 CDF maximum. These two pairings connect public threshold/noise scalars to the same producer-consumer layout.

Main `0x26c28` uses Logic `0x0011000010020231`, scalar `204800` and Branch Greater311; Main `0x27150` uses IntMin mode `0x00000000c8220125`. PE `0xcf20` copies SRAM `F100` to private stack `190000`; `0xd038` reads public result argv+112 and `0xd068` schedules the public Copy. Output Copy IDs `1497→1508` return one RawInt32 token per chip. Main `0x245f0` writes FP32 natural logs through `C900`; a 352-byte prefix at SPM `0x25040` copies `C900→E400`. Profile390 writes E400 to private DRAM and profile402 maps the four chip pieces through IDs `1495→1509` into public Float32 `[4,201088]`. Each chip contributes `201088×4` public bytes.

## Source coordinates

```sh
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb --entry edfs/random_sample_sampler4.edf --depth 8
```

The supplied EDF stores PE bytes in `Edf.nodes[0].Npu.task_binaries_map.binaries`; `binary_info.chip0_cluster0[0].backtraces.inner` relates phase IDs to tensor IDs and source operations. The PE byte address of an SPM field is `60+SPM+field`.
