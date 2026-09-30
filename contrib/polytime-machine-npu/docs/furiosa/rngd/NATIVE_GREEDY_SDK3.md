# SDK2026.3 role selection and greedy invocation

2026-09-28. Primary SDK3 ELF reads close the ordinary serving sampler's host execution and the model-role lookup callers. The own native greedy EDF carries a complete source-bound entry; its serving submission requires a device-sampler integration edge.

## 1. Primary inputs and address domains

SDK3 primary: `/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so`, 170624217B, and adjacent `api.py`.
ELF `.text` VA0x2473500/file0x2472500; text file offsets subtract0x1000. `.rodata` offsets equal virtual addresses. `.data.rel.ro` VA0x9f2ebc0/file0x9f2cbc0; its file offsets subtract0x2000. Pointer tables use `readelf -rW` RELATIVE addends.
Supplied legacy FXB: `/mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`; the adjacent `LICENSE` supplies Apache-2.0.
Own companion: `/mnt/build/polytime-goal2-gpt/compiled-gpt-legacy-native-greedy-tokenwise.fxb`.

| Schedule | Role and bucket inventory |
|---|---|
| Supplied legacy297 | first7, mid_moe7, last_moe7, full_attention138, sliding_attention138 |
| Own mixed304 | Legacy297 plus argmax7; added buckets use `tokenwise.input_size=4,8,16,256,32,64,512` |
| Supplied RC0 full372 | Model361 plus `random_sample`11; sampler sizes4 through4096 in powers of2 |

These schedules retain the model's TP32/PP1 metadata. Role registration, bucket decoding, kernel selection and sampler submission each contribute a distinct invocation boundary.

## 2. Role0 registration

SDK3's role name table has24 entries. RELATIVE pointers at0x9f31630+8*i and lengths atRO0x590b28+8*i store:

| Enum | Name | Enum | Name |
|---:|---|---:|---|
| 0 | argmax | 12 | mid_tokenwise_moe_rope |
| 1 | first_tokenwise | 13 | sliding_window_attention |
| 2 | full_attention | 14 | txt_first_tokenwise |
| 3 | last_tokenwise_dense_with_lm_head | 15 | txt_full_attention |
| 4 | last_tokenwise_moe_with_lm_head | 16 | txt_last_tokenwise_with_lm_head |
| 5 | last_tokenwise_no_lm_head | 17 | txt_mid_tokenwise |
| 6 | last_tokenwise_with_lm_head | 18 | txt_mid_tokenwise_with_deepstack |
| 7 | mid_tokenwise | 19 | txt_text_pre |
| 8 | mid_tokenwise_dense_mlp_nope | 20 | vis_first_block |
| 9 | mid_tokenwise_dense_mlp_rope | 21 | vis_last_block |
| 10 | mid_tokenwise_moe | 22 | vis_mid_block |
| 11 | mid_tokenwise_moe_nope | 23 | vis_mid_block_with_deepstack |

RO0x5be39c holds `argmax`, length6. Parser0x2612683..0x2612694 compares `argm`/`ax` with immediates0x6d677261/0x7861 and assignsCL=0;0x261269e joins0x2612ae7. The accepted tag reaches0x28a1f00, whose0x28a1f0f storesSIL at result+1. Parser0x2612b0f..0x2612b17 stores the role at future+0xaa0;0x2612b65..0x2612b6b reads it while constructing bucket entries.
Formatter0x298aa00 uses a jump table atRO0x5bbbe4. Entry0 reaches0x298aa16 and emits `argmax` with length6. Logging0x257f432..0x257f441 reads the stage byte at+0x50 and indexes a role-name table.

## 3. Model-kernel lookup callers

The main resolver0x29d0400 receives RDI=result, RSI=registry, DL=role and RCX=requested bucket coordinates. Registry+0x48/+0x50/+0x60 supply the table, mask and length. At0x29d048c the entry role byte is compared withDL;0x29d054d calls bucket selection0x26d86a0. The accepted record reaches result at0x29d055c..0x29d0561.

| Primary routine | Direct E8 callers | Direct role arguments |
|---|---:|---|
| 0x29d0400, role+bucket selection | 41 | Literal set1,2,3,4,6,7,8,9,10,11,12,13,16,17,18,19,20,21,22,23; one dynamic attention role |
| 0x29d0660, alternate bucket selection | 9 | 15,2,13 |
| 0x29cfef0, role bucket enumeration | 17 | 20,19,15,1,2,13 |
| 0x29cf860, required role lookup | 3 | 10 at260889e,4 at260aa38,1 at260bb1e |

The table states the directly decoded E8 caller set. The dynamic caller's complete producer follows:

1. Constructor0x263e6c7 examines the per-layer byte;0x263e6cc choosesR14D=13,0x263e6d2..0x263e6d7 chooses2 for the other case.
2. 0x263e7cc storesR14B at stack+0x7d9. The future image starts at stack+0x570, so this is offset0x269.
3. 0x263e831 copies0x270B into the allocated future;0x263e68a registers vtable0x9f3b168. Its poll entry+0x18 uses RELATIVE0x9f3b180→0x26066c0.
4. Poll0x26066f9 reads future+0x269;0x2606721 puts that byte inEDX;0x2606735 calls0x29d0400.

This producer closes the observed register argument as full/sliding attention. The direct model lookup set above consumes model and attention roles. Role0's device submission remains the integration edge alongside the separately closed host sampler below.

## 4. Ordinary SDK3 serving greedy path

RO0x513e4d is `furiosa-generator/src/frontend/sampling/mod.rs`. Source locations0x9f4ad70..0x9f4add0 contain lines44,51,52,48,54, and their references lie inside0x27f4c90.
One explicit caller is0x282c89f. Predecessors0x282c7f1→0x2a0ee20 and0x282c806→0x2a0f010 form the tensor view;0x282c81f supplies sampling params from future+0x10b0 and0x282c826 supplies processors from future+0x1208. Caller0x282c897 supplies the copied view to0x27f4c90. Returned token0x282c8b2 is stored into the request token array at0x282c8ed.
The sampler builds a row descriptor Single(−1) at0x27f4cb9..0x27f4cdd and calls view slicing0x28ca900 at0x27f4cfd. ReturnedRDx/RBP/RBX hold base, extent and stride.
After processor calls, flag params+0x155 at0x27f4d70 selects an alternate branch. For flag0,0x27f4d7f reads FP32 approximately1e−5 fromRO0x583d58;0x27f4d87 compares it with temperature at params+0x144. Finite temperatures below this threshold enter the greedy branch.

| Address | Direct operation |
|---|---|
| 0x27f4db5..0x27f4dd1 | Build source base/length/stride1 view with raw tag0xf |
| 0x27f4dec | Call0x28d1c50 to return an i32 index vector |
| 0x28d1ca9 | Call0x27634d0 with that 2B source view |
| 0x276359f | CallGOT0xa282cf0, RELATIVE target0x2c3f7b0 |
| 0x27635d3 | Store the returned vocabulary index as i32 |
| 0x27f4e19 | Load the selected i32 index |
| 0x27f4f7d | Store token at result+8 and status bytes at+c/+d |

Backend0x2c3f7b0 chooses CPU scalar/SIMD implementations. Scalar0x2c3f869/0x2c3f89f reads u16 elements, builds signed order keys and uses strict greater comparisons at0x2c3f893/0x2c3f8ce. Earliest equal position remains selected;0x2c3f90b..0x2c3f912 returns the index. Its raw magnitude screening threshold is0x7c00 at0x2c3f878; the public model tensor's BF16 declaration supplies the separate port dtype boundary.
Direct callers of0x27f4c90 are0x282c89f,0x282d194,0x282f7ab,0x2834506,0x2834ffa,0x28375bb. These addresses connect the ordinary host sampler to request token storage.
For the positive-temperature branch0x27f4e60 calls0x290e1a0 and0x27f4e8f calls0x28630e0. That second target performs RNG/CDF selection. The greedy call above uses0x28d1c50.

## 5. Own native entry and caller contract

`examples/ai-inference/gpt-oss-120b/serving/src/model.rs::gpt_greedy_sample` uses five words: BF16 logits pointer, i32 row indices pointer, i32 result pointer, sample countN and vocabularyV. `gpt_first_argmax` seeds element0 and keeps the earliest strict maximum. `lib.rs::invoke` marks this as source stage5; stage4 preserves the full-policy `gpt_random_sample` entry.
The mixed first native member is `edfs/polytime-00297.edf`: public inputs IDs1/3 are BF16[T,201088] and RawInt32[1]; result ID5 is RawInt32[1]. Source inputs/outputs bind to private task I/O slots after weight/reserved/two-stack words. Current native arithmetic uses chip0/cluster0; chip0/cluster1 holds the return image. The FXB's model mesh remains TP32.
The supplied lastTW4 public logits are BF16[4,201088]; the output Copy returns1608704B across four chips. A serving sampler integration must bind the selected request row and the complete vocabulary to the own native stage, submit its placement and consume its i32 result. These caller duties connect the source's five-word ABI to the engine's request lifecycle. [PE_OBJECT_NATIVE_GREEDY.md](PE_OBJECT_NATIVE_GREEDY.md) gives the emitted PE/SFR/TUC fields.
SDK3 `api.py:430..437` constructs `NativeLLMEngine` with a serialized SchedulerConfig. The read constructor arguments expose scheduler configuration and sampling parameters. Exact ELF strings `should_sample_inflight` and `sample_inflight` each occur0 times in this SDK3 primary; these counts describe those names' availability.
The current native companion artifacts have serving call countsQwen0/GPT0. The model's licensed-object schedules have the team's measured output equality. The ordinary SDK3 sampler's direct host call establishes its arithmetic placement; the mixed native stage adds an emitted device implementation awaiting its invocation edge.
The [official2026.4 b15 release](https://developer.furiosa.ai/v2026.4.0/en/whatsnew/release-2026.4.0.html#engine-core-performance) provides NPU-sampling kernel compilation for selected GPT-OSS/Qwen3-MoE presets and assigns execution integration to follow-up work. [SDK_PRIMARY_PACKAGES.md](SDK_PRIMARY_PACKAGES.md) gives the installed3.0/b7 package inventory.

## 6. Reproduce from the primary ELF

```sh
p=/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
readelf -SW "$p"
readelf -rW "$p" | rg '9f31630|9f3b168|9f3b180|a282cf0'
objdump -d -M intel --start-address=0x2612683 --stop-address=0x2612b70 "$p"
objdump -d -M intel --start-address=0x263e6ac --stop-address=0x263e837 "$p"
objdump -d -M intel --start-address=0x26066c0 --stop-address=0x260673a "$p"
objdump -d -M intel --start-address=0x29d0400 --stop-address=0x29d056c "$p"
objdump -d -M intel --start-address=0x282c7df --stop-address=0x282c8f0 "$p"
objdump -d -M intel --start-address=0x27f4c90 --stop-address=0x27f4f90 "$p"
objdump -d -M intel --start-address=0x28d1c50 --stop-address=0x28d1cb0 "$p"
objdump -d -M intel --start-address=0x27634d0 --stop-address=0x27635e0 "$p"
objdump -d -M intel --start-address=0x2c3f7b0 --stop-address=0x2c3f930 "$p"
```

Direct E8 caller offsets follow `target=VA+5+signed32(displacement)`. Scan the `.text` span file0x2472500..0x9f2a741 and add0x1000 forVA; disassemble each matching site and its predecessor instructions. The role tables above use those decoded call arguments; the register-role row additionally follows its allocated future and poll vtable.
