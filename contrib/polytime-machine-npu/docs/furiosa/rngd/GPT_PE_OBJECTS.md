# GPT portable source and licensed PE object target

## 1. Target inputs

The delivered target links four tensor roots from the current six marked Rust calls to the Apache 2.0 GPT2026.3 object library. The own compiler emits the source-bound public contract, scheduler table and FXB archive; the library supplies PE instructions, constants, private allocations and physical Copy fragments. [GPT_RESULTS.md](GOAL_STATUS_20260930.md) records the current serving result.

| Input | Location / value |
|---|---|
| Delivered object library | `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`, 946,838,734 B |
| Apache 2.0 text | model directory `LICENSE` |
| Named checkpoint | model directory `model.safetensors.index.json`, 687 tensors, 65,248,815,744 B |
| Portable Rust stages | `examples/ai-inference/gpt-oss-120b/serving/src/model.rs` |
| Call requests | `serving/src/lib.rs::invoke`, six ordinary calls with NPU request metadata |
| Delivered source image | `/mnt/build/polytime-goal2-gpt/gpt-source-sampler-policy.poly`, 8,352,594 B |
| Delivered deployment | `/mnt/build/polytime-goal2-gpt/layout-pe-object-legacy.json` |
| Delivered FXB | `/mnt/build/polytime-goal2-gpt/compiled-gpt-sampler-policy-legacy.fxb`, 947,118,143 B, 297 EDFs |

Current delivery uses format_version2, TP32/PP1, 297 source bindings and 687 checkpoint tensors. Its four roots are first, middle, last and attention; section7 gives the legacy buckets. Source calls also expose ordinary full-policy and greedy sampler bodies.
The initial RC0 link used `gpt-source.poly`(8,328,213 B), five marked roots, `layout-pe-object.json` and `compiled-gpt-semver.fxb`(2,844,331,279 B). Its supplied library is `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`. The following RC0 reference schedule preserves 372 EDFs: 13 tokenwise buckets, 11 sampler buckets and two161-variant attention families.

| Role | Own marked source entry | Variants | Public inputs / outputs |
|---|---|---:|---:|
| first_tokenwise | gpt_first_tokenwise | 13 | 14 / 2 |
| mid_tokenwise_moe | gpt_mid_tokenwise_moe | 13 | 28 / 2 |
| last_tokenwise_moe_with_lm_head | gpt_last_tokenwise_moe | 13 | 18 / 1 |
| sliding_window_attention | gpt_attention | 161 | 6 / 1 |
| full_attention | gpt_attention | 161 | 6 / 1 |
| random_sample | gpt_random_sample | 11 | 10 / 2 |

Full and sliding attention share the portable masked-attention equation; their selected PE objects retain separate original schedules. The supplied Bool mask and gathered cache slots encode the sequence/window relation.

## 2. Portable source equations and invocation words

The source takes dimensions and encoded storage through caller-owned words. First embeds input IDs, applies RMS normalization, projects Q/K/V with biases, rotates Q/K using the supplied BF16 coefficient matrix and writes K/V at scatter slots. Middle applies O projection/residual, post-attention RMS, selected-expert routing and the quantized expert mixture, then invokes the same Q/K/V sequence for the next layer. Last applies final RMS and the vocabulary head.

The MoE body ranks router logits, selects `active` experts and normalizes those selected logits with softmax. MXFP4 storage has two signed floating codes per byte and one exponent byte per block. The block extent enters through the public packed tensor shape: 16 UInt8 values × 2 codes = 32 elements. The source reads Up/Gate/Down as separate arrays and applies `gate.min(limit)/(1+exp(-alpha*gate)) * (up.clamp(-limit,limit)+1)` before the down projection and weighted expert accumulation.

The configuration supplies H=2880, I=2880, Qheads=64, KVheads=8, D=64, E=128, active=4 and V=201088. These values enter the invocation table. Portable bodies use the supplied extents. Installed primary `gpt_oss.py` defines selected-logit softmax with topk_first=True, renormalize=True and scale_in_fp32=True RMS; the object-linked physical arithmetic retains its compiled rounding path.

| Entry | Pointer words | Remaining words |
|---|---|---|
| first | 0..13 inputs,14 Q,15 hidden,16 scratch | 17 T,18 H,19 Qheads,20 KVheads,21 D,22 epsilon bits |
| middle | 0..27 inputs,28 Q,29 hidden,30 MoE scratch,31 QKV scratch | 32 T,33 H,34 I,35 Qheads,36 KVheads,37 D,38 E,39 active,40 epsilon,41 alpha,42 limit,43 quant block |
| last | 0..17 inputs,18 logits,19 hidden scratch,20 MoE scratch,21 norm scratch | 22 T,23 H,24 I,25 Qwidth,26 E,27 active,28 V,29 epsilon,30 alpha,31 limit,32 quant block |
| attention | 0..5 inputs,6 weighted V,7 score scratch | 8 queries,9 A,10 Qheads,11 KVheads,12 D,13 queries/sequence,14 scale bits |
| sampler | 0..9 inputs,10 IDs,11 log probabilities,12 score scratch,13 index scratch | 14 sample count,15 V,16 EOS identifier |

MoE scratch stores BF16 residual/normalized vectors, FP32 router/up/gate/down/accumulator vectors and selected indices/probabilities. QKV scratch stores one normalized row and current K/V. Last adds T×H hidden storage. Attention reuses A FP32 scores for each query/head. Sampler uses V FP32 scores and V native-size indices. `scratch_bytes` follows these source extents and ordinary pointer alignment.

## 3. Public tensor order

First inputs are embedding, IDs, Q weight/bias, K weight/bias, V weight/bias, rotary table, positions, scatter index, K cache, V cache and input RMS gamma. Outputs are BF16 query[T,4096] and hidden[T,2880]. Cache inputs 11/12 are mutable.

Middle inputs 0..6 are weighted V, hidden, O weight/bias, post-attention gamma and router weight/bias. Inputs 7..15 are Up blocks/scales/bias, Gate blocks/scales/bias and Down blocks/scales/bias. Inputs 16..27 repeat first-stage inputs 2..13. Cache inputs 25/26 are mutable. Outputs are query and updated hidden.

Last inputs 0..15 repeat the middle's post-attention/MoE inputs. Input16 is final gamma and input17 is vocabulary weight[V,H]. Its output is BF16 logits[T,V].

Attention inputs are query[B×q,4096], gather_index[B,A] I32, K/V cache[8192,1,8,64] BF16, mask[B,q,A] Bool and sinks[64] BF16. Its output is weighted V[B×q,4096]. The tokenwise stages perform cache scatter; attention reads the gathered cache state.

Sampler inputs are logits[4096,V] BF16, selected row indices[N] I32, noise[N] FP32, penalty[N,V] BF16, structured mask[N,V] Bool, apply_min_length[N] I32, temperature[N] FP32, top_k[N] I32, top_p[N] FP32 and min_p[N] FP32. Outputs are IDs[N] I32 and log_probs[N,V] FP32.

## 4. Logical packing and physical PE contract

| Tensor | Logical Host shape/type | Original device packing |
|---|---|---|
| Up/Gate blocks | [128,2880,90,16] UInt8 | [128,96,768,16] |
| Up/Gate exponent scales | [128,2880,90] UInt8 | [128,96,768] |
| Down blocks | [128,2880,90,16] UInt8 | [128,24,3072,16] |
| Down exponent scales | [128,2880,90] UInt8 | [128,3072,24] |
| Expert bias | [128,2880] BF16 | physical shape supplied by each EDF |

The own target preserves the original inter-chip partition tags, padded physical extents, element signatures and byte Copy fragments. Named checkpoint payloads retain their packed bytes. Public logical extents describe the Rust tensor algebra; the PE object's allocation plan supplies sharding and padding.

First128 has binary_shape=[4,2,1,69888], eight chip/cluster images and actual instruction sizes 69640/69032 on chip0 and 69672/69032 on chips1..3. Its stack sizes are 458752 and 737280 B, and its constant allocation is 524288 B. The private parameter table contains weight/reserved/two stacks followed by input/output allocations: public I/O ordinal i has argv byte offset 32+8i.

| Original instruction anchor | Read |
|---|---|
| first128 entry0→0x5b74; X20 preserved0x5b90 | private argv table |
| first128 PC0x6b64 /0x68ec | Kcache argv+120 / Vcache argv+128 |
| first128 PC0x7000 /0x61cc | query output argv+144 / hidden output argv+152 |
| attention128 entry0→0xdb4; X19 preserved0xdcc | private argv table |
| attention128 PC0x109c/0x1144 | gather argv+40 / query argv+32 |
| attention128 PC0x18d0/0x229c | Kcache argv+48 / Vcache argv+56 |
| attention128 PC0x1448/0x173c | mask argv+64 / sinks argv+72 |

These offsets reproduce through the original EDF `task_binaries_map` binary slots and AArch64 disassembly. The first object copies aliases 75→814 and76→815 in its cache update graph. Object linking preserves those device aliases and Copy node order.

`pe_object::lower_stage` resolves the declared marked entry and reachable closure, checkpoint references and public-port word bindings. `PeObject::link` emits source-selected public `inputs`/`outputs`, names and reordered signature. The object's `nodes`, private `Npu.task_data`, binary slots, constants, allocations, physical layouts, Copy order and cache aliases retain their contents. `extras.polytime_pe_object_link` records source bindings. Delivery has297 EDFs+manifest; the initial RC0 target has372+manifest. The library supplies arithmetic instructions; the own compiler supplies source binding, public ABI, schedule and container assembly.

## 5. Current SDK3 build and serve

```sh
g=/mnt/build/polytime-goal2-gpt
env CARGO_TARGET_DIR="$g/poly-target-sampler-policy" \
 CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=llvm' \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --locked \
 -p gpt-oss-120b-serving --target polyasm64-unknown-unknown --profile nostd
cp "$g/poly-target-sampler-policy/polyasm64-unknown-unknown/nostd/gpt_oss_120b_serving.poly" "$g/gpt-source-sampler-policy.poly"
/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
 --polyasm "$g/gpt-source-sampler-policy.poly" \
 --model /mnt/build/models/furiosa-ai/gpt-oss-120b \
 --layout "$g/layout-pe-object-legacy.json" \
 --loader-identity "$g/loader-legacy.json" \
 --output "$g/compiled-gpt-sampler-policy-legacy.fxb"
/mnt/build/venvs/furiosa-llm-2026.3.0/bin/furiosa-llm serve \
 /mnt/build/models/furiosa-ai/gpt-oss-120b \
 --fxb "$g/compiled-gpt-sampler-policy-legacy.fxb" \
 --served-model-name furiosa-ai/gpt-oss-120b --host 0.0.0.0 --port 8000 \
 --no-enable-jit-compilation
```

The own compiler writes package version `0.1.0` in `versions.furiosa_compiler.version` and `polytime-source-pe-object-link` in revision. The b7 ELF contains RO0x6044b6 `VersionInfo` and RO0x62eddd `empty string, expected a semver version`. These strings support a SemVer interpretation; the specific field-to-parser call remains an inference here. The supplied engine identity stays `2026.4.0-rc.0`. Both supplied and own RC0 targets produced a b7 manifest-read error; the legacy target loaded with compiler version `0.1.0`.

## 6. Initial gpt-source.poly callable boundaries

This table belongs to the initial RC0 `gpt-source.poly` image (8,328,213 B); its record numbers and step counts describe that image. The current8,352,594 B image has six marked calls and the delivered legacy schedule selects four tensor roots.

| Marked source entry | Record | Typed steps | Reachable records | Linked EDFs |
|---|---:|---:|---:|---:|
| gpt_first_tokenwise | 3058 | 514 | 4 | 13 |
| gpt_mid_tokenwise_moe | 3060 | 525 | 8 | 13 |
| gpt_last_tokenwise_moe | 3059 | 369 | 8 | 13 |
| gpt_attention | 3057 | 1044 | 5 | 322 |
| gpt_random_sample | 3061 | 1089 | 4 | 11 |

Each initial entry has one invocation-table pointer. First/middle/last carry portable normalization, projection and MoE; attention carries QK/mask/sink/PV; the RC0 sampler carries filtering, log probabilities and token selection. Current Rust sampler arithmetic is documented in [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md), section6.

The official engine selects buckets, binds layers/buffers, submits marked stages and returns HTTP data. Current `invoke` marks first/middle/last/attention/full-policy/greedy calls; the legacy deployment links the first four. Its installed SDK3 greedy path consumes Host BF16 logits, as recorded in [GPT_RESULTS.md](GOAL_STATUS_20260930.md). The separate guest `requested_decode_step<M>` calls `forward_logits` then `Decode::select_token` through its own source image.

For the initial RC0/b7 scope, Frontend2aae9de→278e880 materializes Host BF16 logits;2c37c90 and temperature<1e-5 select2cefa70→26f1840→2f99070 host argmax. The source-marked sampler and engine token-return path retain separate placement boundaries.

## 7. Legacy target: supplied 2026.3 object library

The legacy deployment uses the supplied `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` (946,838,734 B). Its original manifest passes the native loader and starts TP32 loading in the same VM. Its UUID is `211e5820-4675-4af9-bd5d-3c0565f3d1cd`, engine identity `2026.3.0-rc.5`/`7bfa76959`, compiler identity `2026.3.0`/`6317c7f93b` and format_version=2.

| Declared library/schedule | Own layout | Own FXB | Bytes / EDFs |
|---|---|---|---:|
| Current2026.3/SDK3 delivery | layout-pe-object-legacy.json | compiled-gpt-sampler-policy-legacy.fxb | 947,118,143 / 297 |
| Initial RC0 sampler schedule | layout-pe-object.json | compiled-gpt-semver.fxb | 2,844,331,279 / 372 |
| Initial RC0 tensor stages | layout-pe-object-b7.json | compiled-gpt-b7.fxb | 2,166,099,543 / 361 |

All layout/target filenames in this table reside in `/mnt/build/polytime-goal2-gpt/`. The 2026.3 target links the same four portable tensor roots to first/middle/last 7 buckets each and full/sliding 138 variants each. Token buckets are 4,8,16,32,64,256,512. It retains the original kernel-role order and original per-role bucket order. Attention words use `q=A-kv_cache_size`, `queries=B*q` and scratch `4*A` B; these values derive from the original bucket. Its declared schedule has host sampling after the BF16 logits stage.

The 2026.3 and RC0 model maps carry the same 16 semantic fields and TP32/PP1 topology. RC0 adds the `random_sample` role and `sampler` bucket. Native b7 role labels at RELATIVE0xa556868..0xa556928 reference RO0x5e8678 onward and advertise first/full/last/middle/sliding GPT stage families. Both original and own RC0 complete manifests produce the `parsing manifest.json` architecture-read error in b7; the original 2026.3 manifest reaches model loading. These observations place role/bucket schema as the primary SDK boundary while preserving the independent SemVer compiler field.

The legacy EDF extraction writes the original members into `target-contracts-legacy/`. Source ports keep original public ordinals; private inputs retain `attn_Q/K/V/O_proj_*` names and repeated `norm_weight` endpoints. Mid inputs 7..9 are Up,10..12 Gate,13..15 Down, matching the portable equation. Each repeated name is bound by `object_port` ordinal. `loader-legacy.json` supplies the original 2026.3 engine identity and the own compiler revision.

Section5 supplies the current Rust→PolyASM→FXB and SDK3 serve commands. The initial legacy link used `gpt-source.poly` and output `compiled-gpt-legacy.fxb`; current delivery uses the sampler-policy source and target paths in section1.

The own legacy target contains 298 archive members, 297 source bindings and the same 687 named checkpoint tensors. Licensed instruction arenas, Copy ordering, mutable aliases, private bindings and signatures come from this supplied 2026.3 library. The own writer generates its manifest, public EDF envelope and archive member paths.
