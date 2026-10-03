# Kernelwise 계획과 serving 입력

`polytime-fxb-compiler/src/manifest.rs::KernelwisePlan`은 `config.json`과 checkpoint 이름으로 dense decoder의 역할·bucket·공개 포트를 만든다. layout의 `kernelwise` 항목은 역할별 source 인자 template만 담는다.

| 역할 (manifest) | 입력/출력 | bucket |
|---|---|---|
| `first_tokenwise` | 9/4 | `{"tokenwise":{"input_size":T}}` |
| `mid_tokenwise` | 16/4 | 같음 |
| `last_tokenwise_with_lm_head` | 9/1 | 같음 |
| `full_attention` prefill | 8/1 | `{"attention":{"batch_size":1,"attention_size":A,"kv_cache_size":0}}` |
| `full_attention` decode | 10/1 | `batch_size` B ∈ `decode_batches()`, `kv_cache_size` A−1 |

기본 T = {128,1024,2048,3072,4096}, A = {1024,2048,3072,4096}. `KernelwiseOptions::decode_batches`는 `decode_batch`(128)와 그보다 작은 tokenwise 크기를 decode B로 쓴다. layout T에 1을 두면 sequence 하나의 decode step이 B=1 attention과 T=1 tokenwise stage로 돈다. prefill은 크기가 같은 T·A bucket을 쓰므로 T·A에 64·96을 두면 prompt의 padding row가 32개 미만이다. cache 포트는 bf16[B·A/block+100, block, kv_heads, head_dim]이고 mutable이다. 포트 이름은 loader handle(`embedding_table`, `rope_table`, `k_cache` …)이다.

위 포트 수는 artifact 경로(`interface` 기본값 `"artifact"`)의 값이다. `interface = "fxb"`는 `--fxb` 경로가 요구하는 cache-writing tokenwise·gather attention ABI를 만든다. 두 경로의 차이와 로더 operand layout 템플릿은 [FXB_SERVE_PORTS.md](FXB_SERVE_PORTS.md)에 둔다.

`descriptor.rs::kernelwise_stages`가 역할 template을 bucket마다 펼친다. 인자 word: `{"input":이름|번호}`, `{"output":…}`, `{"scratch":식}`, `{"u64":식}`, `{"f32":식}`, `{"constant_tensor":이름}`, `{"constant_layers":{"tensor"|"tensors",from,to},"offset":식}`. 식은 수, config 숫자 필드, `head_dim`, `layers`, `T`·`B`·`Q`·`A`·`K`와 `add`·`mul`·`max`·`min`·`sub`·`div`·`align`·`rsqrt`다.

role key `dense_attention`·`tensor_scores`(bool)는 stage key가 되어 attention leaf의 tensor unit 경로를 싣는다([ATTENTION_TENSOR_UNIT.md](ATTENTION_TENSOR_UNIT.md), [NATIVE_ATTENTION.md](NATIVE_ATTENTION.md)). stage의 `entry`는 호출 그래프로 marker 호출의 callee record를 고른다: `{"case":k}`(dispatch caller가 첫 정수 인자 k로 닿는 호출) 또는 `{"call":n}`(PC 순서 n번째 호출). `bucket_entries` 항목 `{"symbol":"T","value":1,"entry":…}`은 bucket 기호가 그 값인 stage의 entry가 된다.

`artifact_export.rs::export_kernelwise_artifact`는 `artifact.template = "native"`일 때 같은 계획으로 `artifact.json`(v3.0, stage 0 first, 홀수 attention, 짝수 mid, 마지막 last)과 `binary_bundle.zip`을 쓴다. 가중치 포트는 `param_file_0 = model.safetensors`의 checkpoint 이름에, scheduler 포트는 origin(`input_ids`, `position_ids`, `kv_caches[layer,0|1]`, `attention_metadata__full_cache_{write,load}_block_mapping`, `attention_masks_mask`, `logits`)에 연결된다.

```sh
polytime-fxb compile --polyasm qwen.poly --model MODEL --layout layout.json --loader-identity loader.json --output model.fxb --export-model model
furiosa-llm serve model --fxb model.fxb --no-enable-jit-compilation --devices npu:0:0-3
```

모델별 포트 표는 [QWEN2_5_0_5B_FXB.md](QWEN2_5_0_5B_FXB.md)에 있다.
