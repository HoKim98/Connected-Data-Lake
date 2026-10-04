# GPT ordinary source to licensed PE objects

## Inputs and source calls

`examples/ai-inference/gpt-oss-120b/serving/src/lib.rs::invoke` marks seven ordinary Rust calls into `guest/src/serving.rs`: first_tokenwise, mid_tokenwise_moe, last_tokenwise_moe_with_lm_head, full_attention, sliding_window_attention, random_sample and greedy_sample. Their serving word order is in [GPT_FXB_SERVE_PORTS.md](GPT_FXB_SERVE_PORTS.md); the tables below record the word order of the PE-object link schedule. The four tensor roots bind to the Apache-2.0 GPT PE library. The sampler functions retain ordinary source bodies; their own NPU bindings require scheduler roles and public ports.

| Input | Concrete location / extent |
|---|---|
| Licensed PE archive | `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` |
| License text | `/mnt/build/models/furiosa-ai/gpt-oss-120b/LICENSE`, Apache-2.0 |
| Packed checkpoint catalog | model directory `model.safetensors.index.json`, 687 tensors, 65,248,815,744 payload bytes |
| Portable library | `examples/ai-inference/gpt-oss-120b/guest/src/serving.rs` |
| Call markers | `examples/ai-inference/gpt-oss-120b/serving/src/lib.rs::invoke` |
| Own compiler | `contrib/polytime-fxb-compiler/src/{source,pe_object,manifest}.rs` and the EDF reader `read_edf` |

The model uses FXB format2, tensor parallelism32 and pipeline parallelism1. Its 297 EDF members comprise seven first, seven middle, seven last, 138 full attention and 138 sliding attention objects. Tokenwise bucket sizes are 4,8,16,32,64,256,512. Full and sliding attention consume the same portable masked-attention equation; the supplied Bool mask, gather index and cache contents select the sequence/window domain.

The companion RC0 object library at `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` contains 372 EDF objects: 13 first, 13 middle, 13 last, 161 full attention, 161 sliding attention and 11 random sampler. Its ten-input sampler ABI is in [SAMPLER_EDF_ABI.md](SAMPLER_EDF_ABI.md). These are distinct scheduler schedules with a shared ordinary model source.

## Portable tensor calculation

The source takes dimensions, tensor pointers and scratch pointers through `*const u64` words. First embeds token IDs, applies FP32-scale RMS, computes biased Q/K/V projections, applies supplied RoPE coefficients and scatters K/V. Middle adds O projection and residual, normalizes, computes router logits, selects four experts, accumulates expert output and computes the next Q/K/V. Last applies the same post-attention MoE, final RMS and vocabulary projection. Attention gathers K/V, applies QK scale/mask/softmax and multiplies probabilities by V. BF16 storage and FP32 arithmetic are expressed in ordinary Rust.

The model dimensions are H2880, I2880, 64 query heads, eight KV heads, head width64, 128 experts, four active experts and vocabulary201088. The invocation table supplies these values as scalar words. `gpt_oss.py` configures `topk_first=True`, selected-expert softmax renormalization and FP32 RMS scaling. Each MXFP4 weight byte carries two signed four-bit codes; a block has 16 bytes and one shared scale per 32 weight elements. The source treats Up/Gate/Down as separate tensor arrays and computes capped SwiGLU `gate.min(limit)/(1+exp(−alpha×gate)) × (up.clamp(−limit,limit)+1)` inside the weighted MoE fold. The object PE carries the physical packed MXFP4 arithmetic.

| Entry | Pointer words | Scalar words |
|---|---|---|
| first | 0..13 inputs, 14 Q, 15 hidden, 16 scratch | 17 T, 18 H, 19 Qheads, 20 KVheads, 21 head width, 22 epsilon bits |
| middle | 0..27 inputs, 28 Q, 29 hidden, 30 MoE scratch, 31 QKV scratch | 32 T, 33 H, 34 I, 35 Qheads, 36 KVheads, 37 head width, 38 experts, 39 active, 40 epsilon, 41 alpha, 42 cap, 43 block width |
| last | 0..17 inputs, 18 logits, 19 hidden scratch, 20 MoE scratch, 21 norm scratch | 22 T, 23 H, 24 I, 25 Qwidth, 26 experts, 27 active, 28 vocabulary, 29 epsilon, 30 alpha, 31 cap, 32 block width |
| attention | 0..5 inputs, 6 weighted V, 7 score scratch | 8 queries, 9 attention extent, 10 Qheads, 11 KVheads, 12 head width, 13 queries/sequence, 14 scale bits |
| RC0 sampler | 0..9 inputs, 10 IDs, 11 log probabilities, 12/13 scratch | 14 sample count, 15 vocabulary, 16 EOS identifier |

Scratch stores normalized/residual BF16 vectors, FP32 MoE intermediates, selected expert IDs and probabilities, QKV row buffers and FP32 attention scores. Each stage's `scratch_bytes` derives from the public bucket and ordinary pointer alignment. The source word ABI gives the loader a concrete mapping from caller arguments to model dimensions.

## Public tensor ports

| Stage | Inputs in ordinal order | Outputs |
|---|---|---|
| first, 14 ports | embedding, IDs, Q weight/bias, K weight/bias, V weight/bias, RoPE table, positions, scatter indices, K cache, V cache, input RMS gamma | BF16 query `[T,4096]`; BF16 hidden `[T,2880]` |
| middle, 28 ports | weighted V, hidden, O weight/bias, post-attention gamma, router weight/bias, Up blocks/scales/bias, Gate blocks/scales/bias, Down blocks/scales/bias, first inputs2..13 | BF16 query and hidden |
| last, 18 ports | middle inputs0..15, final RMS gamma, vocabulary weight | BF16 logits `[T,201088]` |
| attention, six ports | BF16 query `[B×q,4096]`, I32 gather `[B,A]`, BF16 K/V cache `[8192,1,8,64]`, Bool mask `[B,q,A]`, BF16 sinks `[64]` | BF16 weighted V `[B×q,4096]` |

First K/V cache input ordinals11/12 and middle ordinals25/26 are mutable. Attention reads K/V cache through input ordinals2/3; tokenwise stages own cache scatter. Up/Gate logical blocks are U8 `[128,2880,90,16]` and scales U8 `[128,2880,90]`. Their device layouts are `[128,96,768,16]` and `[128,96,768]`. Down device layouts are `[128,24,3072,16]` and `[128,3072,24]`. The PE object carries shard/padding tags and Copy fragments for these packed tensors.

## Private PE argument table

The first T128 PE binary has dimensions `[4,2,1,69888]`; its chip/cluster images use 69640/69032 bytes on chip0 and 69672/69032 on chips1..3. Its private stacks are 458752 and 737280 bytes; constants occupy 524288 bytes. Private argv contains weight, reserved slot and two stack pointers; public I/O ordinal `i` starts at byte `32+8i`.

| Instruction coordinate | Public pointer |
|---|---|
| first entry `0x5b74`, X20 at `0x5b90` | private argv base |
| first PC `0x6b64/0x68ec` | K/V cache at argv `+120/+128` |
| first PC `0x7000/0x61cc` | query/hidden output at argv `+144/+152` |
| attention entry `0xdb4`, X19 at `0xdcc` | private argv base |
| attention PC `0x109c/0x1144` | gather/query at argv `+40/+32` |
| attention PC `0x18d0/0x229c` | K/V cache at argv `+48/+56` |
| attention PC `0x1448/0x173c` | mask/sinks at argv `+64/+72` |

First cache Copy aliases 75→814 and 76→815 connect mutable public cache buffers to PE task outputs. The supplied `task_binaries_map` slots, private allocations, constants, copies and AArch64 images supply all PE-side addresses.

## Own object binding and FXB assembly

The deployment `pe_object_link` names `source_polyasm` and the model's Apache license file. Each stage declares `entry`, `role`, `bucket`, `pe_object`, public `inputs/outputs`, source `arguments`, `scratch_bytes` and `source_conditions`. `pe_object.rs::lower_stage` locates the marked source root and its ordinary source-library record; the source binding function in `source.rs` (`rg -n 'pub fn bind_source'`) compares their typed reachable instruction graphs. The linker relates each source pointer word to a public port and evaluates scalar/extent conditions. `PeObject::link` writes public names and reordered signature and retains private PE nodes, binaries, constants, layouts, Copy order and cache aliases. `manifest.rs::plan_manifest` supplies scheduler buckets and FXB archive paths. [SOURCE_OBJECT_BINDING.md](SOURCE_OBJECT_BINDING.md) gives the condition-expression grammar.

The 297-member schedule binds first, middle, last and attention. Its stage entries cover these four roles; its sampler and greedy marked source roots run as ordinary PolyASM functions. The 372-member schedule binds the sampler through eleven declared random-sample EDF entries. An `argmax` role and the host SDK sampling callback are separate interfaces; [NATIVE_SAMPLER.md](NATIVE_SAMPLER.md) gives the callback and row-selection addresses. All stage binaries use the same source word ABI and public tensor port map declared in the deployment.

The own `polytime-fxb compile` command receives `--polyasm`, `--model`, `--layout`, `--loader-identity` and `--output`. The source build supplies PolyASM; the stage layout supplies licensed EDF objects, public ports, word bindings and bucket schedules. The resulting FXB contains 297 scheduler EDF entries and 687 checkpoint tensor catalog entries.
