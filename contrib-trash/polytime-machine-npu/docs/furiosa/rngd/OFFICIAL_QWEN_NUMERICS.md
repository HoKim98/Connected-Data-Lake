# Official Qwen2.5-0.5B arithmetic per EDF

The supplied EDFs (`binary_bundle.zip`) round as below; this structure gives official BF16 values bit for bit. Official prefill and decode logits of a position differ. Layout: [FXB_FORMAT.md](FXB_FORMAT.md); DPE roots: [MAC_FP32.md](MAC_FP32.md).

| Use                     | Tokenwise EDFs                                              | Attention EDF                  |
| ----------------------- | ----------------------------------------------------------- | ------------------------------ |
| prefill (prompt ≤ 1024) | T1024: first `74faff9a…`, mid `405bae1f…`, last `f12a75c4…` | `d881ed2c…` (B1 A1024 K0)      |
| decode                  | T128: first `7482236e…`, mid `b0377e65…`, last `3aa4aab4…`  | `3476f596…` (B128 A1024 K1023) |

## Matrix products
`(L, R)`: K splits into groups of L columns (the last takes the rest); a group sums DPE roots of R products in FP32 in K order; partials fold in FP32 in group order.

| Product    | T128      | T1024                                     | Output                                |
| ---------- | --------- | ----------------------------------------- | ------------------------------------- |
| Q, K, V    | (56, 8)   | (56, 8)                                   | BF16(dot + bias)                      |
| O          | (112, 16) | (112, 16)                                 | o = BF16(dot); res = BF16(o + hidden) |
| gate, up   | (224, 8)  | (112, 8)                                  | gate FP32, up BF16                    |
| down, mid  | (80, 16)  | 1024-column chunks, each (32, 16)         | acc = BF16(acc + BF16(chunk))         |
| down, last | (80, 16)  | one product; (40, 8) fits 98.75 % of rows | BF16(dot)                             |
| LM head    | (224, 8)  | (224, 8)                                  | BF16                                  |

RoPE: `BF16(l*a + r*b)`, `BF16(l*c + r*d)` in FP32; `n = BF16(FP32(x*inv)*gamma)`; `silu = BF16(sigmoid(gate)*gate)`; `act = BF16(silu*up)`; `hidden = BF16(down + res)`. Sigmoid is the vector FPU op (a few FP32 ulps off correct rounding on rare inputs).

## RMS inverse per site
G contiguous partials of 896/G coordinates; a partial sums FP32 squares in order (`seq`) or 4-blocks folded `(x0+x3)+(x1+x2)` (`mirror4`); `q = p/896 + eps/G`; `u` folds q in order; `inv = 1/sqrt(u)` by FPU sqrt and divide. The T128 mid gamma Main applies gamma on Mul0, inv on Mul1 ([VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)). Sites, T128 / T1024: first input G16 seq / G16 mirror4; mid and last post-attention G32 seq / G4 seq; mid next-layer input G16 mirror4 / G16 mirror4; last final G64 seq / G4 seq.

## Attention (A1024; decode slot j holds cached position j, slot 1023 the query token)
| Step    | Prefill                                                           | Decode                                                      |
| ------- | ----------------------------------------------------------------- | ----------------------------------------------------------- |
| QK      | 4 DPE roots of 16 over D=64, FP32 in order                        | 2 DPE roots of 32                                           |
| score   | BF16(dot·0.125); mask → `0xff7f0000`                              | same                                                        |
| softmax | e = exp(s − max); 8 lanes (slot mod 8) tree fold; p = BF16(e/sum) | same rounding points                                        |
| PV      | slot groups of 512, DPE roots of 8, FP32 in order                 | 16 FP32 lanes (slot mod 16), exact products, lanes in order |

## Own arithmetic
`qwen2.5-0.5b/guest/src/model.rs` ports the official `Qwen2ForCausalLM` as written: every product is one `Gemm` row, RMSNorm and SiLU are `MapUnary`/`MapBinary`/`Reduce` rows, softmax is the `Softmax` row. The RNGD lowering picks a product's form by shape and placement (`lower/rngd/dpe.rs::form`) and `dpe.rs::order` names its tree. The official tree of a product is `G = 2^gat` slices of `ceil(K/G)` columns padded to the leaf `2^read_log·limit`, roots of `2^depth` ([TARGET_NUMERICS.md](TARGET_NUMERICS.md)); a form whose tree equals it gives the official bits. At an exact logit tie the official sampler takes the lower token id. `benchmarks/rngd-qwen-ids-*` holds the EDF launcher `EdfTask` (X0 `[weight, reserved, stacks, inputs, outputs]`).
