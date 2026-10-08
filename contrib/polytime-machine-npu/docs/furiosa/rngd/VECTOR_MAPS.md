# Elementwise rows on the vector units

`contrib/polytime-machine-npu/src/compiler/lower/rngd/vector.rs` (`PROGRAMS`, chained by `rows::programs`) compiles every `MapUnary`, `MapBinary`, `Select`, `Gated` and cross-encoding `Convert` row into unit commands.

| Step    | Rule                                                                                                                                                                                                                                                                                                       |
| ------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| walk    | extent-one axes drop; axes sort by the output's strides; dense neighbours merge; an axis every operand walks backwards flips                                                                                                                                                                               |
| split   | equal blocks over the fused PEs' 64 slices each (at most 16384 elements), the cheapest by bytes, fragments and one pass whose runs the slice SRAM and the 31 tags hold (`splits`, eight tried)                                                                                                             |
| pieces  | a walk past one pass (more than 4 × 64 × 16384 elements) runs as equal pieces of the output's outermost axis, the fewest that plan, each piece one pass of the same Main images with descriptors shifted by the operands' strides (`pieces`): `Gated` over [1, 1024, 4864] BF16 is two pieces, 38 commands |
| loads   | DMA_W per operand and PE into slice SRAM; narrow 4-byte fragments load even and odd elements into words of their own, merged by an OR pass; a per-block constant, other narrow widths and sources off whole words gather into HBM scratch first                                                            |
| scalars | a constant in the unit's scalar word; a one-element port by DMA into that word of the Main block                                                                                                                                                                                                           |
| passes  | `native_stream::lane_main`: fetch, Logic, FXP, FP chain, Divider, Clip, cast, commit; a second operand by alternating 16-flit runs, where scalar units take the stream's chunks alone, or the ring of the stream's own flits                                                                               |

Chains: expm1 is `exp(x) - 1` past `|x| > 1/2`, else `2t/(1 - t)` of `t = tanh(x/2)`; remainder subtracts `q·b_hi` and `q·b_lo` of b split at 12 bits; floor, ceil and round-even keep x's sign bit; shifts take `b & 63` (left: zero past 31, right: 31 past 31); I64 add, subtract and compares run on 32-bit halves with the carry from bit 31; I64 to float sums `float(lo)` and `(hi + sign(lo))·2^32`; F64 to F32 rebuilds the bits from the halves; log1p takes Kahan's `x·log(u)/(u - 1)`; sine and cosine reduce the angle to `x - 2π·rne(x/2π)` with the remainder's exact products before the FPU (which takes `|x| ≤ 2π`), so rotary angles of positions past 6 take the same values as the reference's; atan2 reduces to `|t| <= tan(π/8)` with Cephes' polynomial. FP64 arithmetic stays with the row's call.

| Forms (4864 elements unless named)                           | us                     | Agreement                                                              |
| ------------------------------------------------------------ | ---------------------- | ---------------------------------------------------------------------- |
| one-Main maps, converts, compares                            | 2.5-4.8                | bit-equal or 1-3 ulp                                                   |
| floor, ceil, round, trunc, sign / remainder                  | 3.2-9.4 / 7.7-16.2     | bit-equal                                                              |
| expm1, log1p, softplus, mish / atan2                         | 4.2-12.6 / 23.4-30.4   | 2-4 ulp                                                                |
| GELU, ELU                                                    | 2.6-10.4               | 1e-3 / 1e-4 relative where the reference's 1+erf, 1+tanh, exp-1 cancel |
| exp 1M F32 / BF16 product 1M                                 | 25.3 / 24.0            | 1 ulp / bit-equal                                                      |
| Qwen decode-layer forms                                      | 2.0-36.5               | bit-equal or 2 ulp                                                     |
| per-row Bool8 Select 14x1088                                 | 28                     | bit-equal                                                              |
| F32 transposes 64x1088 / 14x64x1088 to BF16 / stride 2       | 49.7 / 650 / 4.3       | bit-equal                                                              |
| I64 compares 512 into Bool8 / I64 to F32 / I64 add, subtract | 16-19 / 16.1 / 353-398 | bit-equal                                                              |

Narrow fragments into HBM cost 50-300 ns each: per-row patterns and the I64 halves' outputs pay that.

```sh
python3 benchmarks/rngd-vector-maps-*/reproduce.py --label NAME   # every form on one card against kernel::execute
rg -n 'pub fn program|fn plan_shape|fn route|fn transfer|fn unary_chain' contrib/polytime-machine-npu/src/compiler/lower/rngd/vector.rs
```
