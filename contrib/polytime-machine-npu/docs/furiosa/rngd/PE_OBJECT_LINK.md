# Source-bound licensed PE object linking

The compiler links a marked portable Rust entry to an Apache 2.0 PE object through an explicit deployment contract. The frontend reads the `.poly` function, call closure, public tensor descriptors and word arguments. The linker re-emits EDF metadata and the FXB archive with Polytime's CBOR and ZIP writers. The PE instruction arena, constant arena, private allocation plan and physical transfer fragments come from the declared object library.

## 1. Inputs and ownership

| Component | Source |
|---|---|
| Portable function bodies and NPU call requests | `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs`, `serving/src/lib.rs` |
| Source image | `/mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly`, 8403353 B |
| PE library | `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip` |
| License text | model directory `LICENSE`, Apache License, Version 2.0 |
| Model configuration and named checkpoint tensors | model directory `config.json` and Safetensors headers |
| Source stage/ABI contract | `/mnt/build/polytime-goal2-qwen/layout-pe-object.json` |
| Loader identity | `/mnt/build/polytime-goal2-qwen/loader-canonical.json` |
| Generated target | `/mnt/build/polytime-goal2-qwen/qwen-source-pe-object.fxb`, 10886217 B |

Object linking is an explicit stage backend. `DescriptorLowering::lower` plans the complete scheduler table once. A stage with `pe_object` enters `pe_object::lower_stage`; the other stages enter typed PolyASM native lowering. `pe_object_link` supplies the object library's license. The linked target uses the licensed library's instruction bodies and the own compiler's source binding and container assembly.

## 2. Portable source and deployment contract

`serving/src/lib.rs` places `marker::<Accelerator, arch::Npu, _>` at calls to five separate stage functions. Their bodies use ordinary pointers, integer dimensions and floating operations. Model dimensions and allocation addresses enter through invocation words.

```json
{
  "pe_object_link": {
    "license_file": "/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/LICENSE"
  },
  "artifact": {
    "template": "/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/artifact.json"
  },
  "stages": [{
    "entry": "first_tokenwise_separate",
    "role": "first_tokenwise",
    "bucket": {"tokenwise": {"input_size": 128}},
    "target_contract": "target-contracts/first_tokenwise-7482236ed330efa3c9df12377cc7f3a5.edf",
    "pe_object": "target-contracts/first_tokenwise-7482236ed330efa3c9df12377cc7f3a5.edf",
    "artifact_blob": "7482236ed330efa3c9df12377cc7f3a5",
    "inputs": [{"contract_port": 0}],
    "outputs": [{"contract_port": 0}],
    "arguments": [{"input": 0}, {"output": 0}]
  }]
}
```

This schema excerpt shows the binding keys. The complete first stage supplies all 9 inputs, 4 outputs and 23 invocation words. The deployment importer expands `contract_port` to the exact logical name, dtype and dimensions and preserves its ordinal as `object_port`. Ordinals disambiguate repeated logical names.

| Entry | Marked record in this source image | Words | Public inputs / outputs | Buckets |
|---|---:|---:|---:|---|
| `first_tokenwise_separate` | 3043 | 23 | 9 / 4 | T=128,1024,2048,3072,4096 |
| `mid_tokenwise_separate` | 3103 | 31 | 16 / 4 | same 5 T buckets |
| `last_tokenwise_separate` | 3085 | 20 | 9 / 1 | same 5 T buckets |
| `prefill_attention` | 3109 | 17 | 8 / 1 | B=1,A=1024,2048,3072,4096 |
| `decode_attention` | 3023 | 19 | 10 / 1 | B=128,A=1024,2048,3072,4096 |

The compiler resolves each entry through `SourcePlan::roots`, follows its reachable records and requires every public input/output in the source word ABI. Public dtype, logical shape and mutable cache flags enter the link contract. Named `constant_tensor` arguments resolve through `CheckpointCatalog`; optional port `checkpoint_tensor` bindings resolve the named checkpoint shape.

The separate source entries carry the original kernelwise port order. First and middle take the full token bucket in words 17 and 24 and emit Q/K/V/hidden separately. Last permutes those public inputs into the shared portable post-attention/head body; its identical-row helper computes one result for equal input rows and copies the same BF16 result to each row. Prefill uses current K/V, scatter maps and Bool validity; decode reads the gathered prefix before the current-cache update. `QWEN_CALL_ABI.md` and `LTW_RUNTIME.md` give the invocation slots and cache addressing equations. The linked PE's physical bucket geometry remains the declared object geometry, while the public stage and word arguments retain the source invocation contract.

## 3. EDF object and parameter-table mechanics

`PeObject::read` decodes the framed CBOR with a bounded stream reader. Byte strings become `CborValue::FileBytes {path,offset,len}`. PE images and constant arenas retain their source file spans through the final CBOR write. `TargetContract` supplies typed public endpoints and private task bindings.

`PeObject::link` constructs a fresh top-level EDF map from the selected graph components. Source port order determines public `inputs` and `outputs`. Source names update Host/DRAM placeholders; existing physical shapes, device tensor indices, mutable aliases, graph Copy order and private NPU task bindings retain their object allocation contract. An existing signature follows the selected port permutation. A null signature retains the object's host/DRAM descriptors as its public type contract.

All 23 original objects use `binary_shape=[1,1,1,P]`. `P` is the padded instruction-slot size. The first128 object has P=51712 and actual instruction length 51664. Its constant allocation is 131072 B. The last128, attention1024 and attention2048 objects carry null weight blocks. The own stream writer preserves that distinction.

| Mid128 logical public port | Device tensor | Private input ordinal | PE argv byte offset |
|---|---:|---:|---:|
| 4 `mlp_gate_proj_weight` | 934 | 10 | 112 |
| 5 `mlp_up_proj_weight` | 940 | 4 | 64 |
| 6 `mlp_down_proj_weight` | 947 | 15 | 152 |

The private table has four reserved 8 B words: `argv_offset=32+8*ordinal`. Mid PE PC0x3064 reads Up at argv+64 and PC0x308c supplies DMA destination 0x10000000. Gate reads argv+112 at PC0x4ac0. Public order and private ordinal are separate compiler binding axes.

The generated manifest records `extras.polytime_pe_object_link`: source entry, record, typed parameter count, instruction count, reachable records, invocation arguments, public ports, object path and Apache license identifier. The model dimensions come from its config and the scheduler entries come from the deployment's source stage table.

## 4. Own compiler commands

```sh
env CARGO_TARGET_DIR=/mnt/build/polytime-goal2-qwen/poly-target \
 CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS='-Zcodegen-backend=llvm' \
 POLYASM_LLVM_EMITTER=/mnt/build/connected-data-lake/target/debug/polyasm-llvm-emit \
 cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --locked \
 -p qwen2-5-0-5b-serving --target polyasm64-unknown-unknown --profile nostd

env CARGO_TARGET_DIR=/mnt/build/connected-data-lake/target \
 cargo build --release --locked -p polytime-fxb-compiler --bin polytime-fxb

/mnt/build/connected-data-lake/target/release/polytime-fxb compile \
 --polyasm /mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly \
 --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct \
 --layout /mnt/build/polytime-goal2-qwen/layout-pe-object.json \
 --loader-identity /mnt/build/polytime-goal2-qwen/loader-canonical.json \
 --output /mnt/build/polytime-goal2-qwen/qwen-source-pe-object.fxb \
 --export-model /mnt/build/polytime-goal2-qwen/model-pe-object
```

The kernelwise export writes the same linked EDF products to `binary_bundle.zip` and supplies `artifact.json` and named checkpoint tensors for the installed serving loader.

The FXB archive names members `edfs/polytime-00000.edf` through `edfs/polytime-00022.edf`. Artifact export names the same EDF products `<artifact_blob>.edf` and connects each template `data_blob` to that identifier. The template carries per-layer checkpoint names and the original 49-stage first/attention/middle/.../last execution graph. The 23 generated products provide its shared role/bucket variants.

## 5. Serving ABI and result boundary

Installed b7 `LLM.from_pretrained` selects the artifact engine through `fxb=None` plus a model-directory `artifact.json`. Its original `composition_type=kernelwise` consumes the 23-stage separate contract. Supplying the CLI `--fxb` argument selects the v3 WTL engine with fused first-stage ports. The source-bound kernelwise target uses the artifact engine:

```sh
furiosa-llm serve /mnt/build/polytime-goal2-qwen/model-pe-object \
 --no-enable-jit-compilation
```

The actual VM deployment and output comparison determine model-result agreement. The linked PE instruction and constant bytes come from the licensed original object library. The own compiler supplies source entry selection, typed public ABI, scheduler table, EDF re-emission, FXB assembly and artifact packaging. Hardware execution remains in the PE objects after loading.

## 6. Mixed object and own native sampler stages

`descriptor.rs::DescriptorLowering::lower` emits native code only for entries whose stages supply ordinary source.
Licensed stages retain their shared manifest ordinal, public port mapping, private PE allocations and Copy fragments.
Native stages use `raw::aarch64_with_replacements`, captured typed operations and `EdfStage::write_file`.
Both products enter the same `LoweredModel` and `FxbBundle`.
The manifest records native entry/record, typed parameter/step counts, closure, words, ports and selected argmax records
in `extras.polytime_native_lowering`; licensed stages retain `extras.polytime_pe_object_link`.

Qwen `serving.rs::greedy_sample` takes five words: logits BF16, optional row indices I32, result I32, sample count, vocabulary.
Its ordinary `first_argmax(&[u16]) -> usize` keeps the earliest strict maximum, seeded by the first BF16 value.
The 72-step typed pattern in `native_codegen/argmax.rs` captures that loop's pointer, length and returned index.
`native_argmax::emit_callable` packs values and descending position tags; `device_argmax` uses Branch, Logic and IntMax.
The retained winner occupies packet position zero, so each subsequent batch preserves first-index ties.
Caller-selected row indices select each request's actual final row; model vocabulary comes from `config.json`.

`/mnt/build/polytime-goal2-qwen/layout-pe-object-mixed.json` declares the 23 licensed stages and five native greedy variants.
Each native variant takes BF16 `[T,V]`, I32 `[1]` row indices and emits I32 `[1]`, with its five-word invocation.
Its compiler schedule uses role `argmax` and bucket `argmax.input_size=T`; installed sampler dispatch owns the loader connection.
The artifact template continues to describe the 23 original kernelwise variants. This mixed target uses direct FXB output:

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-qwen/qwen-final-bf16-whole-dpe.poly --model /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct --layout /mnt/build/polytime-goal2-qwen/layout-pe-object-mixed.json --loader-identity /mnt/build/polytime-goal2-qwen/loader-canonical.json --output /mnt/build/polytime-goal2-qwen/qwen-source-pe-object-native-greedy.fxb
```

Both mixed compilations completed through the own CLI. Integer deployment ports use the native EDF literal `RawInt32`.

| Mixed product | Licensed / native EDFs | Source sampler / selected leaf | FXB bytes |
|---|---:|---|---:|
| `qwen-source-pe-object-native-greedy.fxb` | 23 / 5 | `greedy_sample` record 3080 → BF16 argmax record 1070 | 12338112 |
| `compiled-gpt-legacy-native-greedy.fxb` | 297 / 7 | `gpt_greedy_sample` record 3060 → BF16 argmax record 1089 | 949237540 |

Each native root has one typed pointer parameter and 148 typed steps; its closure consists of that root and selected leaf.
Qwen words are `[input0,input1,output0,1,151936]`; GPT words are `[input0,input1,output0,1,201088]`.
The generated Qwen native members occupy ordinals 23–27; GPT occupies 297–303.
GPT's new portable six-root image is `/mnt/build/polytime-goal2-gpt/gpt-source-greedy.poly` (8331813 B).
Its ordinary BF16 greedy entry joins the original full-policy `gpt_random_sample` as a separate placement request.
The mixed legacy schedule selects the four model roots and the new greedy root.

```sh
/mnt/build/connected-data-lake/target/release/polytime-fxb compile --polyasm /mnt/build/polytime-goal2-gpt/gpt-source-greedy.poly --model /mnt/build/models/furiosa-ai/gpt-oss-120b --layout /mnt/build/polytime-goal2-gpt/layout-pe-object-legacy-mixed.json --loader-identity /mnt/build/polytime-goal2-gpt/loader-legacy.json --output /mnt/build/polytime-goal2-gpt/compiled-gpt-legacy-native-greedy.fxb
```

The b7 HTTP frontend currently materializes BF16 host logits and takes its CPU greedy branch.
An active NPU token-return claim requires the installed engine to select and submit the native sampler EDF.
The source-derived sampler product and the installed frontend's chosen execution path carry separate boundaries.
