# Decoder logits, kernel roles, and token selection

The public decoder output is a BF16 logits tensor. The serving engine splits its row axis by request, selects each request's final row, and produces a vocabulary index. A kernel role controls EDF lookup; the sampling caller controls the operation submitted for that role. These are separate interfaces with separate source locations.

## Public row and result ABI

The Qwen artifact declares BF16 logits tensors `[T,151936]` for tokenwise buckets `T=128,1024,2048,3072,4096`; the last-tokenwise EDF has the same public dtype. The GPT legacy FXB declares BF16 logits from its last-tokenwise role. `split_logits_per_request` at b7 ELF `0x29ef100` receives the produced row extent, uses each request's row-count map (`0x26c3450→0x2775580`) and calls tensor slicing at `0x278ef60`. Request record `+0x290` supplies the request ID; the split result retains that ID beside its tensor. This relation separates a bucket extent from a request's actual row count.

The rank-two sampler `0x2c37c90` constructs row `Single(-1)` and vocabulary `All` at `0x2c37cb9..cdd`. Tensor slicing at `0x26e9390` computes `(rows-1)×row_stride_elements×2` bytes and sets the selected row count to one. The rank-three sampler `0x2c5b7c0` selects batch zero, final row and all vocabulary cells through `0x2c5b85e→0x26e95e0`. Both paths address the request's final valid logits row. The result stores a vocabulary index as an integer at `result+8`; `result+0xc/+0xd` carry status and termination fields.

## SDK 2026.3 BF16 probability arithmetic

For BF16 logits `L[0..V)`, the native FP32 vector is `e_i=expf(FP32(L_i)−max_j FP32(L_j))`. The 16 FP32 lanes accumulate `a_r=Σ e_i` over positions `i mod 16=r`; an ascending FP32 fold of `a_0..a_15` plus a scalar tail forms `S`. The probability stored for position `i` is `BF16_RNE(FP32(BF16_RNE(e_i))/S)`. These two BF16 stores and the unrounded exponential input to the lane sum match `services/ai-inference/protocol/src/sampling.rs::bf16_with_maximum` for finite logits. The Qwen artifact declares `V=151936`, while the portable tokenizer restricts token selection to its 151665 IDs.

In the SDK 2026.3 native ELF, `0x290243b..0x2902463` performs the BF16 exponential conversion, and `0x2902475` adds the FP32 exponential to its lane. The constants at RO `0x5821e4` and `0x582e3c` are `1` and `0x7fff`, the round-to-nearest-even increment. `0x29025d2..0x2902665` folds the 16 lanes; `0x290268f..0x2902733` expands BF16 exponentials, divides by `S` and stores BF16 probabilities. The selected-token report is the FP32 natural logarithm of the stored BF16 probability. [BF16_ORDERED_SELECTION.md](BF16_ORDERED_SELECTION.md) gives the portable top-k ordering and probability expression.

The b7 BF16 sampling view has 2-byte elements. `0x273daf0` processes that view, with NaN classification at `0x273dc97` (`0x7f80`) and FP32→BF16 stores at `0x273dd26..dd46`. The greedy backend `0x2cefa70→0x26f1840→0x2f99070` compares ordered 16-bit keys and updates its winner on strict greater values, retaining the first index for equal finite BF16 scores. Its returned vocabulary index reaches `0x2c37ecc`. Source code implements the same first-maximum rule at `examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_first_argmax` and the five-word wrapper `gpt_greedy_sample`.

## Installed engine dispatch

| Engine | Primary native extension | Greedy caller and selected row |
|---|---|---|
| SDK 2026.3 | `/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` | `0x282c89f→0x27f4c90`; `0x27f4cb9..cfd` selects row `-1` |
| SDK 2026.4b7 | `/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` | `0x2d21685→0x288a9b0→0x288aa60→0x2a0f220→0x2a0f42c→0x2c5b7c0` |

SDK 2026.3 reads the sampling temperature at params `+0x144` in `0x27f4d87`; a value below its FP32 `1e-5` scalar selects `0x27f4dec→0x28d1c50→0x27634d0→0x2c3f7b0`. The scalar backend reads each 2-byte vocabulary element, forms a signed order key, and returns the first strict maximum at `0x2c3f90b..912`. The chosen index reaches the request token array at `0x282c8ed`. Positive-temperature control reaches `0x290e1a0` and `0x28630e0` from `0x27f4e60/0x27f4e8f`.

The b7 rank-three sampler reads temperature at params `+0x1f4` in `0x2c5ba5a`. Its FP32 `1e-5` comparison selects the greedy chain `0x2c5ba6e→0x2cefa70`. The rank-two caller reaches the same greedy routine from `0x2c37da3`. The in-flight callback chain `0x29f91ff→0x2d23410→0x2692350→0x2b37f40→0x2b44b80→0x2b44c19→0x2d215d0→0x2d21685` joins the rank-three host sampler.

## Kernel-role and bucket metadata

The b7 role parser assigns `argmax` tag zero at `0x28a0279..28e`; the corresponding name is RO `0x5e8678` through RELATIVE pointer table `0xa556868`. SDK 2026.3 assigns the same role tag through `0x2612683..694`; its name table starts at `0x9f31630→0x5be39c`. The b7 bucket parser `0x2b48370..2b484e0` accepts `tokenwise`, `attention` and `vision_encoder` variants. A native greedy stage therefore uses `role="argmax"` with `bucket={"tokenwise":{"input_size":T}}`.

SDK 2026.3's role/bucket resolver `0x29d0400` compares a registry entry's role at `0x29d048c`, selects a bucket at `0x29d054d→0x26d86a0`, and returns the entry at `0x29d055c..561`. The decoder's dynamic attention role producer `0x263e6c7..6d7` chooses full-attention tag two or sliding-attention tag thirteen and stores its choice in the future at `+0x269`. The future poll `0x26066f9..6735` passes that role to the resolver. Greedy callers above consume the BF16 tensor view directly; the kernel-role parser supplies a lookup vocabulary for compiled stages.

The SDK 2026.3 role table at RELATIVE `0x9f31630` has 24 names. Tags 0..13 are `argmax`, `first_tokenwise`, `full_attention`, `last_tokenwise_dense_with_lm_head`, `last_tokenwise_moe_with_lm_head`, `last_tokenwise_no_lm_head`, `last_tokenwise_with_lm_head`, `mid_tokenwise`, `mid_tokenwise_dense_mlp_nope`, `mid_tokenwise_dense_mlp_rope`, `mid_tokenwise_moe`, `mid_tokenwise_moe_nope`, `mid_tokenwise_moe_rope`, `sliding_window_attention`. Tags14..23 name text/vision blocks. The resolver's direct literal callers supply model roles1..23; the dynamic attention caller supplies tag2 or13. This table distinguishes the parser's accepted role0 from the concrete host greedy caller.

The b7 SchedulerConfig JSON field `should_sample_inflight` enters native serde through RO `0x6004e7` and `0x2b299e0..a15`. The bool occupies native config byte `+0x86`; constructors at `0x2af5f13..fdd` and poll wrapper `0x29fe6a9..6bd` transfer the config into the request future. The public Python scheduler fields and this native byte use distinct serialization surfaces. The callback chain above identifies the sampling operation reached by that future.

## Compiler-owned greedy entry

The portable leaf `gpt_first_argmax(&[u16]) -> usize` compares BF16 scores with strict greater and carries the first winning index. `gpt_greedy_sample` accepts five words: BF16 logits pointer, optional i32 row-index pointer, i32 result pointer, sample count and vocabulary width. `contrib/polytime-fxb-compiler/src/native_codegen/argmax.rs` recognizes the typed leaf, `src/native_argmax.rs` emits its PE body, and `src/descriptor.rs` assembles its EDF. [PE_OBJECT_NATIVE_GREEDY.md](PE_OBJECT_NATIVE_GREEDY.md) gives the device packet, stack and DMA fields. The licensed GPT 297-stage schedule binds the first/middle/last/attention functions; the native greedy entry uses an explicit additional scheduler role when its layout includes that stage.

The [Furiosa release notes](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#engine-core-performance) describe compiled NPU sampler presets. The [installation guide](https://developer.furiosa.ai/v2026.4.0/en/get_started/furiosa_llm.html) and [package index](https://pypi.org/simple/furiosa-llm/) supply distribution coordinates. Role registration, public tensor ABI and host/device invocation retain the separate addresses above.

The Python 3.12/x86_64 distribution set uses matching `furiosa-llm`, `furiosa-llm-native` and `furiosa-native-llm-common` releases. The public b7 package metadata lists [432937 B for the Python distribution](https://pypi.org/pypi/furiosa-llm/2026.4.0b7/json), [62300971 B for its native extension](https://pypi.org/pypi/furiosa-llm-native/2026.4.0b7/json) and [52280667 B for the common native package](https://pypi.org/pypi/furiosa-native-llm-common/2026.4.0b7/json). Its declared dependency set includes torch 2.10.0 and torchvision 0.25. The installed model package carries its own 2026.2.0 identifier. The package metadata chooses files; the call chains above identify the executed sampler.

## Source coordinates

```sh
sdk3=/mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
b7=/mnt/build/venvs/furiosa-llm-2026.4.0b7/lib/python3.12/site-packages/furiosa/llm_native.cpython-312-x86_64-linux-gnu.so
objdump -d -M intel --start-address=0x27f4c90 --stop-address=0x27f4f90 "$sdk3"
objdump -d -M intel --start-address=0x290243b --stop-address=0x2902739 "$sdk3"
od -Ax -tx4 -j$((0x5821e4)) -N4 "$sdk3"
od -Ax -tx4 -j$((0x582e3c)) -N4 "$sdk3"
objdump -d -M intel --start-address=0x29d0400 --stop-address=0x29d056c "$sdk3"
objdump -d -M intel --start-address=0x2c5b7c0 --stop-address=0x2c5ba9d "$b7"
objdump -d -M intel --start-address=0x2b48370 --stop-address=0x2b484e0 "$b7"
```
