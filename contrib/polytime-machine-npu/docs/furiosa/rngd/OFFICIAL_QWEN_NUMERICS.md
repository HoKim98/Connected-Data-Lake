# Official Qwen2.5-0.5B arithmetic per EDF

This file records the arithmetic of the supplied Qwen EDFs (`binary_bundle.zip`) as measured on
RNGD through per-stage execution. Every structure below reproduces the official BF16 outputs
bit for bit on designed probe inputs (cancellation triples, sensitive RMS rows) and on real
prompt data. [FXB_FORMAT.md](FXB_FORMAT.md) gives the EDF layout and
[MAC_FP32.md](MAC_FP32.md) the DPE root rounding.

## Regimes

| Use | Tokenwise EDFs | Attention EDF |
|---|---|---|
| prefill (prompt ≤ 1024) | T1024: first `74faff9a…`, mid `405bae1f…`, last `f12a75c4…` | `d881ed2c…` (B1 A1024 K0) |
| decode | T128: first `7482236e…`, mid `b0377e65…`, last `3aa4aab4…` | `3476f596…` (B128 A1024 K1023) |

The prefill attention takes Q/K/V of 1024 rows, so the runtime pairs it with the T1024 tokenwise
EDFs. Decode batches 128 rows, so it pairs with the T128 tokenwise EDFs. The two regimes round at
different points, and official decode logits for a position differ from official prefill logits
for that position.

## Matrix products

Notation `(L, R)`: K splits into contiguous groups of L columns (the last group takes the rest);
each group sums DPE roots of R contiguous products ([MAC_FP32.md](MAC_FP32.md): exponent-aligned
integer sum, 14 guard bits, one FP32 rounding per root); roots accumulate in FP32 in K order; group
partials fold in FP32 in group order.

| Product | T128 (decode) | T1024 (prefill) | Output |
|---|---|---|---|
| Q, K, V | (56, 8) | (56, 8) | FP32 + bias → BF16 |
| O | (112, 16) | (112, 16) | BF16, then BF16(o + hidden) |
| gate, up | (224, 8) | (112, 8) | gate FP32, up BF16 |
| down, mid stage | (80, 16) | 1024-column chunks, each (32, 16) | see MLP |
| down, last stage | (80, 16) | one product; (40, 8) fits 98.75 % of rows | BF16 once |
| LM head | (224, 8) | (224, 8) | BF16 |

## Rounding points

```text
q,k,v  = BF16(dot + bias);  RoPE: BF16(l*a + r*b), BF16(l*c + r*d) in FP32
o      = BF16(dot);  res = BF16(o + hidden)
n      = BF16(FP32(x*inv)*gamma)                      (one rounding)
silu   = BF16(sigmoid(gate)*gate);  act = BF16(silu*up)
down   = T128 and the T1024 last stage: BF16(dot)
         T1024 mid stage: acc = BF16(chunk0); acc = BF16(acc + BF16(chunk_i)) per 1024-column chunk
hidden = BF16(down + res)
```

Sigmoid comes from the vector FPU; it matches the correctly rounded value on all but rare inputs
(a few FP32 ulps there), so an exact device copy uses the same FPU operation.

## RMS inverse per site

Each site uses G contiguous partials of 896/G coordinates; partial p sums FP32 squares in order
(`seq`) or sums 4-coordinate blocks folded `(x0+x3)+(x1+x2)` in block order (`mirror4`);
`q = p/896 + eps/G`; `u` folds q in order; `inv = 1/sqrt(u)` with FP32 sqrt then FP32 divide.

| Site | T128 | T1024 |
|---|---|---|
| first stage input norm | G16 seq | G16 mirror4 |
| mid post-attention norm | G32 seq | G4 seq |
| mid next-layer input norm | G16 mirror4 | G16 mirror4 |
| last post-attention norm | G32 seq | G4 seq |
| last final norm | G64 seq | G4 seq |

Designed sensitive rows leave one mismatch per 2000 rows at some sites; the residual cases sit at
sqrt or reciprocal rounding ties, which points to the FPU sqrt/divide rounding. The probe rows use
power-of-two gamma, which fixes the single rounding; the T128 mid gamma Main applies gamma on Mul0
and the inverse on Mul1 ([VECTOR_STREAM_FIELDS.md](VECTOR_STREAM_FIELDS.md)). The T1024 last-stage
rows come from `benchmarks/rngd-qwen-last-numerics-20261003T003617`: G4 seq reproduces 2048 of 2048
designed rows at both last-stage sites and 1024 of 1024 real final-norm rows; the next candidate
reaches 87.7 %.

## Attention

| Step | Prefill (A1024) | Decode (A1024) |
|---|---|---|
| QK | 4 DPE roots of 16 over D=64, FP32 in order | 2 DPE roots of 32 |
| score | BF16(dot * 0.125); mask → 0xff7f0000 | same |
| softmax | e = exp(s − max); sum over 1024 window slots in 8 lanes (slot mod 8) folded as a tree; p = BF16(e/sum) | same rounding points; sum order under measurement |
| PV | window slots in groups of 512, DPE roots of 8, FP32 in order | 16 FP32 lanes by window slot mod 16, exact products, lanes summed in order |

Decode window slots: cached position j sits in slot j; the current token sits in slot 1023.

## Own model arithmetic

`examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs` follows these rounding points: RMSNorm
partitions per site from this table (single-row stages take the T128 column, multi-row stages the
T1024 column) with one rounding `bf16((x·inverse)·gamma)`; BF16 O and down outputs with
`BF16(BF16 + BF16)` residual sums; multi-row mid-stage down products in 1024-column ranges with a
BF16 running sum (`DOWN_RANGE`), one down range in the final stage and in single-row steps
(`post_attention` argument `down_range`). Matrix accumulation and attention follow the own device bodies. The compiler lowers the ranged
RMSNorm through composite `NormRanges` (`native_core::emit_rms_norm_ranged`; multi-row buckets scale on the
slices, `native_stream::emit_rms_norm_ranged`), `add_bf16` through the
`AddBf16` stream and the ranges through `matmul_strided_bf16`.

`benchmarks/rngd-qwen-ids-20261002T135019` (fixed VM, six chat prompts of 39–89 tokens, 16 greedy
tokens): the official artifact, the own `--fxb model.fxb` and the gateway give equal token ids on 6
of 6 prompts each. Own prompt log probabilities against official: mean |Δ| 0.08–0.13 (0.14–0.21
with the previous serving.rs), top-20 gap agreement 0.27–0.40 (0.22–0.29). Teacher-forced stage
outputs on the 61-token prompt: own and official mid stages agree on 99.1 % of BF16 values in
prefill and 99.2 % in decode, attention on 100 %, the decode LM head on 99.99 %. Offline chat 16
tokens: own 0.21–0.29 s, official 0.16–0.17 s; gateway 0.19–0.36 s.

## Prefill last stage

`benchmarks/rngd-qwen-last-numerics-20261003T003617` launches the official T1024 EDFs one by one on
24 chat prompts of 35–89 tokens (prefill, then one decode step); the pipeline's first tokens equal
the served official tokens on 24 of 24 prompts. Its probes of `f12a75c4` give: post-attention norm
and final norm G4 seq, LM head (224, 8) on 49152 of 49152 logits (other (L, R) 99.98 %), and a down
projection rounded once to BF16: the mid stage's 1024-column chunks reproduce 67 % of the readout
values, one product 99.99 %, (40, 8) 158 of 160 rows. The earlier own last stage summed the down
projection in 1024-column chunks; on the official layer-23 inputs of ten prompts its CPU logits
equal official on 34–39 % of values, the one-range stage on 95–98 %.

`benchmarks/rngd-qwen-last-ids-20261003T014733` (fixed VM, eight prompts of 42–89 tokens): the own
last-stage EDF on the official layer-23 inputs equals official on 97.8–98.8 % of logits and on the
official top-2 logits of the last row for 8 of 8 prompts, the 78-token 'A' = 'Sure' = 18.125 tie
included. Own `--fxb` token ids equal official on 5 of 8 prompts; the three others split at an
official exact tie (78 tokens step 0, 85 tokens step 1, 58 tokens step 14). The CPU body
(`serving.rs` on the host) equals official on 5 of 8, splitting at the exact ties of the 78-token
prompt step 0, the 54-token prompt step 5 and the 66-token prompt step 6
(`benchmarks/bench-qwen-cpu-last-20261003T022044`). On the 78-token prompt the official state with
the CPU body from layer 22's mid stage on keeps the tie, and from layer 21's mid stage on gives
'Sure' 18.25 over 'A' 18.125: an exact tie holds with bit-equal earlier stages. Teacher-forced CPU
mid stages equal official hidden rows on 99.2–99.9 % of values; with the official (L, R) orders in
numpy the layer-5 stage is exact, and the sequential O product alone takes it to 98.9 %.
The 92-token prompt of `benchmarks/rngd-qwen-own-edf-20261003T051158` splits the same way at step
6 (decode): official '\n' = ' Activity' = −1.37851 takes the lower id 198, own reads ' Activity'
−1.333 over '\n' −1.455; its first six tokens and the 48-token prompt's 16 equal official.

The gateway arm of the same benchmark ran three fresh-VM sessions on one build. Session 1 equals
official on 6 of 8 (58 tokens step 14 at its tie; the 89-token first step reads 'C' −1.93 against
official 'Sure' −1.15) and its prefill log probabilities equal own `--fxb` bit for bit on the other
prompts; session 2 of the same guest equals official on 7 of 8 (78 tokens step 0) with prefill
log probabilities apart from session 1 on 8 of 8 prompts (0–2 of 16 steps equal) under identical
class admission; a guest with the chunked final stage equals official on 7 of 8. Gateway prefill
numerics therefore change from session to session, apart from the stage arithmetic.

## Probe method

`benchmarks/rngd-qwen-ids-*` holds the launcher (`EdfTask`): it parses the EDF CBOR header and
launches the PE image through the furiosa-torch HAL (`pert.load_inst`, `pert.launch`) with the X0
table `[weight block, reserved, DRAM stacks, task inputs, task outputs]`.

- Triple probes put `+big`, `tiny`, `−big` products at chosen K positions; `tiny` survives only
  when the accumulation structure cancels the big pair before it meets `tiny`. Consecutive
  triples map root boundaries; scans with a fixed big pair map groups and fold order.
- RMS probes read the normalized row through an identity projection (Q weight = I, LM head = I,
  or up = selector with gate fixed to 32) and choose tiny probe coordinates whose products sit
  within a few FP32 ulps of a BF16 midpoint, so each row pins its inverse to a few ulps.
- Midpoint rows: odd significands 129..169 with an inverse tuned to 1.5 ± a few ulps make every
  `x · 1.5` a BF16 midpoint, so the gamma-1 readout gives the sign of `inverse − 1.5` per row;
  a post-attention readout goes through up = n, gate = 2^14·n (SiLU = gate), down = 2^10 selectors
  and the known final norm.
