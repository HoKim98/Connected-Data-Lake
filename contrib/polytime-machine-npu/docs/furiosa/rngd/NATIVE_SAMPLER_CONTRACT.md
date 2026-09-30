# Installed-engine native sampler contract

2026-09-28. Primary b7 ELF: `/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so`.
SDK3 primary ELF/API: `/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/{llm_native.so,api.py}`.
ELF rodata file offset=VA; text file offset=VA−0x1000; data.rel.ro file offset=VA−0x2000.
The installed b7 role parser accepts `argmax=0` and its bucket parser accepts `tokenwise.input_size`.
The current ordinary temperature-zero frontend selects the final BF16 logits row and computes host Argmax.
The [official 2026.4 release](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#engine-core-performance) lists NPU sampler compilation for selected GPT-OSS/Qwen3-MoE presets and schedules execution integration as subsequent work.
The mixed compiler's source binding, EDF arithmetic and serving counts are recorded in [PE_OBJECT_NATIVE_GREEDY.md](PE_OBJECT_NATIVE_GREEDY.md).

## Kernel-role enum and serde

The primary pointer table is RELATIVE relocation `0xa556868+8*i`; lengths are u64 `RO0x5e65e0+8*i`.
Formatter `0x27ed2a0` reads the role byte, indexes `RO0x5e7164`, and returns the corresponding text.
JSON parser `0x28a0279..0x28a028e` compares `argm` and `ax`; `0x28a0725` stores tag0 and `0x28a080b` calls `0x2c456a0`.

| i | Literal | RO pointer | Length |
|---|---|---|---|
|0|argmax|5e8678|6|
|1|first_tokenwise|5e867e|15|
|2|full_attention|5e868d|14|
|3|last_tokenwise_dense_with_lm_head|5e869b|33|
|4|last_tokenwise_moe_with_lm_head|5e86bc|31|
|5|last_tokenwise_no_lm_head|5e86db|25|
|6|last_tokenwise_with_lm_head|5e86f4|27|
|7|last_tokenwise_with_seq_cls_heads|5e1ac0|32|
|8|mid_tokenwise|5e870f|13|
|9|mid_tokenwise_dense_mlp_nope|5e871c|28|
|10|mid_tokenwise_dense_mlp_rope|5e8738|28|
|11|mid_tokenwise_moe|5e8754|17|
|12|mid_tokenwise_moe_nope|5e8765|22|
|13|mid_tokenwise_moe_rope|5e877b|22|
|14|sliding_window_attention|5e8791|24|
|15|txt_first_tokenwise|5e87a9|19|
|16|txt_full_attention|5e87bc|18|
|17|txt_last_tokenwise_with_lm_head|5e87ce|31|
|18|txt_mid_tokenwise|5e87ed|17|
|19|txt_mid_tokenwise_with_deepstack|5dff20|32|
|20|txt_text_pre|5e87fe|12|
|21|vis_first_block|5e880a|15|
|22|vis_last_block|5e8819|14|
|23|vis_mid_block|5e8827|13|
|24|vis_mid_block_with_deepstack|5e8834|28|

SDK3's corresponding table starts at relocation `0x9f31630→RO0x5be39c="argmax"`; its schema-consumer edge is a separate item.

## Bucket and own public ABI

RawBucketMetadata parser `0x2b48370..0x2b484e0` accepts tokenwise0, attention1 and vision_encoder2.
Tokenwise comparison is `0x2b4842a..0x2b48442`; tag0 is selected at `0x2b484a3`.
Expected variants table `0xa57cdd8` holds RO pointers `0x60057c`, `0x600585`, `0x60058e`.
`0x2b484a7..0x2b484ae` passes this table and count3 to unknown-variant handling.
The mixed stages use `role:"argmax",bucket:{"tokenwise":{"input_size":T}}`.
Their portable entry exposes BF16 logits[T,V], i32 row indices[1] and i32 result[1], with five words `[logits,indices,result,N,V]`.
The own EDF graph exposes two inputs and one output; the installed engine's role0 public-port binding remains an open direct-call item.
GPT also retains its TP32 model mesh, while the native sampler currently executes on chip0/cluster0.

## Current model and greedy call boundaries

Kernel resolvers directly read role maps through `0x2c38b00`, `0x2c38d70`, `0x2c37fc0`, `0x2c385f0`.
Their directly observed caller roles are1/2/3/4/5/6/7/8/9/10/11/12/13/14/16/20/21.
The dynamic wrapper `0x2780b70` reads future+0x269 and calls `0x2c38b00` at `0x2780be2`.
Its constructor `0x28c00c4..0x28c00d4` chooses2/14 and `0x28c01d9` stores that role at+0x269.
The role0 submission edge remains open in this observed model-caller scope.

Rank3 ordinary sampling: `0x2d21685→0x288a9b0→0x288aa60→0x2a0f220→0x2a0f42c→0x2c5b7c0`.
`0x2c5b85e→0x26e95e0` selects batch0,row−1,vocabulary All from BF16 logits.
`0x2c5b9cd→0x273daf0` computes softmax; `0x2c5ba5a` reads temperature at params+0x1f4.
Temperature<RO0x5d74f4(1e−5) takes `0x2c5ba6e→0x2cefa70→0x26f1840→0x2f99070` host greedy.
The rank2 path is `0x2c37d7d/0x2c37d85→0x2c37da3→0x2cefa70`.
[SAMPLING_RUNTIME.md](SAMPLING_RUNTIME.md) records row addressing, BF16 comparison and token-result stores.

## Hidden SchedulerConfig field and in-flight work

RO0x6004e7/22B names `should_sample_inflight` in native SchedulerConfig serde.
`0x2b299e0..0x2b29a15` matches the field using RO0x523320 and RO0x51f840.
`0x2b2a14c→0x2b487b0` reads its bool; `0x2b2a161` stores the value at stack+0x1a.
Initial missing-field byte is2 (`0x2b294ae`); `0x2b2aa2e` masks it with1, yielding default0.
`0x2b2a431..0x2b2a436` stores the result at native config+0x86.
The direct constructor caller `0x2af5f13` places this 0x90B config at stack+0xa58.
`0x2af5f2a..0x2af5fdd` copies it to stack+0x510; its sampling byte then resides at stack+0x596.
`0x2af6864..0x2af686c` stores a config pointer at constructor future+0x88; `0x2af768c..0x2af7694` stores the alternative future's config pointer at+0x340.
The first constructor's poll wrapper `0x29fe6a9..0x29fe6bd` reads its shifted frame+0xa0 pointer and copies 0x90B into stack+0x180.
b7 Python `metadata/config_types.py:165` declares14 public fields and `:248..278` copies these declared fields from CLI arguments.
`cli/serve.py:205..294` exposes individual scheduling flags; native hidden-field injection remains a separate public-API item.
`api.py:471` serializes the public SchedulerConfig for NativeLLMEngine; SDK3 uses `api.py:437`.

The distinct `sample_inflight` span label is RO0x5f80f8, reached through metadata `0xa570698`/GOT0xa8f9608.
Function `0x29f8ae0` enters that span at `0x29f8b3a..0x29f8c43`.
`0x29f8d55→0x27922d0` constructs a BF16 rank3 Tensor view from byte storage and shape.
`0x29f8eb1→0x29ef100` splits logits by request; `0x29f8ef6→0x2d23360` creates the request-ID map.
`0x29f9180→0x26c3220→0x2d29b80` builds sampling records using request+0x268 IDs and corresponding logits.
`0x29f91ff→0x2d23410` collects their results into state+0xb8.
That collector's mapper `0x2692350→0x2b37f40` calls `0x2b44b80` at `0x2b37fc3`.
`0x2b44c19` calls `0x2d215d0`, whose `0x2d21685` reaches the ordinary rank3 host-sampling chain above.
Thus the observed in-flight work evaluates request sampling through the host callback; the native role0 kernel binding remains the additional execution contract.
Caller `0x2b1454b` requires future+0x240=true and an active state before `0x2b14591→0x29f8ae0`.
The second caller requires future+0x158=true at `0x2b14bd1`, then calls it at `0x2b14c11`.
Connecting native config+0x86 to these future predicate bytes remains the field-consumer item.
The observed work operates on request logits and sampling records; role0 kernel selection remains the additional submission item.

IO descriptor+0x3e has a separate identity: formatter `0x85279a5..0x85279bf` prints `mem_type` from RO0x5dcc60.
Copies at `0x2a4cfb1/0x2a4d018` and queue `0x8527252/0x85273a4` follow this memory descriptor.
This exact label keeps byte-offset aliases distinct from the hidden SchedulerConfig bool.

## Primary reproduction

```sh
task_elf=/mnt/build/claude-npu/b7/llm_native.cpython-312-x86_64-linux-gnu.so
readelf -rW "$task_elf" | rg '000000000a5568|000000000a5569'
od -An -tu8 -j $((0x5e65e0)) -N200 "$task_elf"
objdump -d -M intel --start-address=0x28a0270 --stop-address=0x28a0298 "$task_elf"
objdump -d -M intel --start-address=0x2b48370 --stop-address=0x2b484e0 "$task_elf"
objdump -d -M intel --start-address=0x2b299e0 --stop-address=0x2b29a18 "$task_elf"
objdump -d -M intel --start-address=0x2b2a128 --stop-address=0x2b2a168 "$task_elf"
objdump -d -M intel --start-address=0x2af5f03 --stop-address=0x2af5fe5 "$task_elf"
objdump -d -M intel --start-address=0x29fe6a9 --stop-address=0x29fe6c3 "$task_elf"
objdump -d -M intel --start-address=0x29f8ae0 --stop-address=0x29f9460 "$task_elf"
objdump -d -M intel --start-address=0x2b37fb3 --stop-address=0x2b37fc8 "$task_elf"
objdump -d -M intel --start-address=0x2b44bff --stop-address=0x2b44c1e "$task_elf"
objdump -d -M intel --start-address=0x2b14531 --stop-address=0x2b14596 "$task_elf"
objdump -d -M intel --start-address=0x2c5ba4c --stop-address=0x2c5ba88 "$task_elf"
```
