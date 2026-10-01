# GPT sampler temperature, top-k, top-p and min-p arithmetic

The licensed `random_sample` EDF consumes public temperature, top-k, top-p and min-p scalars in Float32/RawInt32 form. Its PE branch descriptors and integer key paths specify cutoff equality and the final score mask. The ordinary source policy is `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_random_sample`; [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md) gives the ten-input/two-output port order and BF16 probability storage.

## Comparator and scalar domains

The EDF sampler4 member begins its chip0/cluster0 PE stream at file byte60. Public top-k is argv+88→SRAM FE00, top-p is argv+96→EA00 and min-p is argv+104→E600. Public temperature is argv+80. A PE Main image at SPM b stores Branch mode at `b+0x230`, Logic mode at `b+0x258`, FXP mode at `b+0x2d8` and FPU mode at `b+0x360`.

The native Branch formatter `0x82ea580` assigns raw comparator2 to Less and raw3 to Greater; the Logic formatter assigns its own raw2 to Equal. Branch words `0x201/0x211` compare integer/FP32 `input<scalar`, and `0x301/0x311` compare integer/FP32 `input>scalar`. Calculator `0x7e049d0` reads descriptor scalar RHS at `+4/+8`; its FP32 Greater path uses UCOMISS/SETA on input and scalar. Caller `0x6c5a980..995` stores the bool through `0x82e3020`. Conditional iterator `0x687b4b8..4d1` admits cells based on that log, and the logic arithmetic store `0x686d08d→0x686cfc6` updates admitted cells.

The temperature floor is FP32 raw `0x2edbe6ff`. The conditional source computes `divisor = temperature` for temperature greater than the floor and `divisor = floor` for the other branch. Score division consumes this selected divisor. Its binary mode uses Equal2/ID0/mask1 for the comparison-false admission. The raw temperature copy maps input argv+80 through FD00 and FB00; Main1 applies the comparison and scalar selection. The public `gpt_random_sample` source carries the same floor literal and division.

Sampler4 PE PC `0x5ccc` reads argv+80; `0x5ce0..5d04` copies the scalar into SRAM FD00. PC `0xaa4c..aa68` loads the 352-byte Main0 prefix at SPM `0x13340`; `0xaa70` selects FD00; Main0 EXEC `0x20000023` activates fetch/commit and writes FB00. Main1 `0x1e160` carries scalar `0x2edbe6ff` at `+0x238/+0x260`, Branch311 at `+0x230`, Logic `0x10000231` at `+0x258`, and Equal2/ID0/mask1. Main1 EXEC `0x2001002b` computes comparison log0 and the selected divisor. Main `0x1eed0` receives FB00 through opcode5 `LoadSfr` at SFR `+0x368`; its FPU word `+0x360=0xf0000101` performs FP32 score division. The source `temperature > floor` predicate directly matches the native Greater calculator's `UCOMISS input,scalar; SETA` at `0x7e04bf7..bfe`.

`LoadSfr` uses opcode5 (`word>>25`). Its Arg0 packs fetch base bits0..23, fetch limit bits24..47 and SFR destination bits48..63. Arg1 packs topology, slice/dimension log sizes, offset, size and words/packet in consecutive bytes. PE `0xaa9c` uses Arg0 `0x106000002000c840` to move 32B at C840 into Main0 SFR1060; PC `0xaf14` uses `0x136800000800fb00` for FB00→FPU scalar1368. Native formatters `0x82ee390/0x82ee470` name these two operands.

## BF16 score key and top-k

The score stream rounds to BF16. Main `0x16af0` preserves its upper sixteen bits; Main `0x17018` maps the sign to a sortable 16-bit key:

```text
u_i   = BF16_bits(score_i)
key_i = (u_i XOR 0xffff) for a negative score
key_i = (u_i OR  0x8000) for a nonnegative score
```

Source `sampler_score_key` uses this mapping. Equal BF16 encodings share a key. The top-k source accepts a positive k below V, chooses a 16-bit cutoff through candidate counts `count(key_i>=candidate)`, and retains every key at or above that cutoff. Equal cutoff keys remain in the accepted set. For nonpositive k, Main `0x1e688` uses Branch301 and scalar `204800` to supply the padded vocabulary extent as the effective rank bound. PE `0xab2c` copies input k from FE00 to FC00; `0xac34..ac5c` loads the comparison. The 16-pass key loop occupies PE `0x8784..8a1c`, with its cutoff in SRAM6500.

Main `0x134a0` applies signed saturating subtraction to `key_i−cutoff`; the 16-bit key difference lies within signed32 range. Main `0x19430` Branch201 computes the `<0` predicate, and Main `0x11ce0` writes BF16 `−inf` for a true predicate. Equality `key_i=cutoff` retains the input score. The primitive name at native RO `0x9d6bea` is `-_fxp_sat`; lowering `0x3aea4b4→0x3aec392→0x3ac7010` maps it to the Main FXP mode `0xf0000104`.

## Q30 probability and top-p boundary

The sampler softmax produces FP32 probabilities and a Q30 integer mass for each. Converter raw word3 at Main `+0x3f1` enables width1; calculator `0x82e20d0` scales an FP32 value by `2^30`, rounds finite halves away from zero and clamps to signed32 range. The same converter handles public top-p and probability masses. Let `q_i=Q30(probability_i)` and `P=Q30(top_p)`.

The PE's sixteen-pass mass/key path stores the candidate key in E500 and boundary key in E400; Main `0x17f90` fetches their paired scalar cells with signed stride `−256`. Main `0x134a0` subtracts key and candidate; Main `0x14fc8` sums selected Q30 masses. Main `0x1b3a0` pairs selected mass with public P from EA00. Main `0x1b8c8` writes the candidate on its comparison-false condition; Main `0x189e0` retains the E400 boundary on its comparison-true condition. The corresponding source computes cutoff c from the mass at or above each key and these post-cutoff quantities:

```text
strong_i = I[key_i > c]
tie_i    = I[key_i = c]
H        = wrapping_I32_sum(q_i × strong_i)
B        = saturating_I32(P − H)
W_i      = q_i × tie_i
Z_i      = wrapping_I32_sum(W_j for j < i)
keep_i   = strong_i OR (tie_i AND Z_i < B)
```

Profile292 Main `0x139c8` Branch301 produces the strict-stronger flag, profile294 Main `0x14aa0` multiplies that flag by q, profile296 Main `0x14fc8` reduces H into E500, and profile304 Main `0x154f0` fetches EA00 and E500 with signed stride `−1280` to form budget B in E300. Profile278 Main `0x139c8` Branch101 produces tie flag 669. Profile282 Main `0x14aa0` multiplies q by tie; [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md) connects its physical transpose, local carry and exclusive group offset to Z.

Profile320 Main `0x1fbe0` pairs inclusive tied mass Y_i with W_i and computes `Z_i=Y_i−W_i`. Profile322 Main `0x20108` uses FXP mode `0xf0000124` and scalar E300 to compute `B−Z_i`; profile324 Branch301 identifies positive values. Profile326 Main `0x20630` multiplies that flag by tie. Profile332 Main `0x20b58` combines strict-stronger flag990 and accepted-tie flag1303; profile334 Main `0x21080` yields `eligible_i=I[strong_i OR accepted_tie_i]`. Profile338 Branch101 writes this flag to RFc80; profile340 Main `0x11ce0` substitutes BF16 `−inf` for `eligible_i=0` and preserves the original score for `eligible_i=1`. The mask input is F900 and selected score output is7500. Its full Main1 LOAD descriptor is `ff001800a5011ce0`; helper `0x2684` places the image, and `0x2004` issues EXEC `0x2001002b`.

Main `0x20b58` Logic mode `0x0011000010020231` selects scalar1 when stronger flag990 is set and the tied-prefix flag1303 for other cells. Main `0x21080` maps the union to a 0/1 eligibility bit. Main `0x11ce0` uses Logic mode `0x11000231`, scalar `0xff800000`, Branch `0x01900c8000000003` and RF comparison-log base `c80`/limit `190`; its accepted cells receive BF16 `−inf`. Main `0x19958` consumes the selected score stream at7500 for FP32 max. VRU Compaction field `+0x1c0` packs mode bits0..1, comparator bits4..5, execution ID bits8..11 and mask bits12..15; raw `0x8821` selects Conditional/Equal/ID8/mask8. Main `+0x248` is the RF condition-log writer; mode1 names WriteLog, base `c80`, limit `190`, comparison False0. Native formatters `0x8313f90..83140f0` and `0x82e8e30..82e8f82` decode these fields.

Main `0x20630` and `0x14aa0` share integer Mul mode `0x0088000000020022`, common reader4/writer5 modules8/8, operations23/02 and paired-stream compaction `0x8821`. Main `0x20b58` uses Logic mode `0x0011000010020231`, scalar1 and RF reader0. Main `0x21080` uses complementary scalar constants zero and one. These fields connect the source Boolean expression to the PE's integer mask.

## Min-p and equality

The selected top-p score stream enters another softmax. Main `0x21b50` stores its normalized probabilities as BF16, and prefix `0x22078` expands those BF16 values to FP32. Main `0x221d8` reduces their maximum with `Reduce=0xc8440125` and `−inf` seed. Public min-p moves E600→E700. Main `0x22700` fetches E700 and E400 with signed strides `[32,−768]`, multiplies min-p by that expanded-BF16 maximum and stores threshold theta in E700. Raw bytes at Main `0x22730` are `2000000000fdffff`.

Main `0x22c28` computes `d_i=FP32(expand_BF16(p_i)−theta)`. Branch211 compares `d_i<0`; Main `0x11ce0` replaces scores with `−inf` on that true branch. Equality gives d=0 and retains the score. The retained scores feed the final FP32 softmax and public log-probability output described in [SAMPLER_PREFIX.md](SAMPLER_PREFIX.md).

## Source coordinates

```sh
python3 examples/furiosa-npu-driver-rngd/tools/inspect-qwen-edf.py /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb --entry edfs/random_sample_sampler4.edf --depth 8
```

The EDF `Npu.task_binaries_map.binary_info.chip0_cluster0[0].backtraces.inner` maps the profile numbers above to tensor IDs. `contrib/polytime-fxb-compiler/src/target_contract.rs::read_edf` maps the same public ports to device Copy fragments. `SAMPLER_EDF_ABI.md` records the PE Blob offset and argv table.
