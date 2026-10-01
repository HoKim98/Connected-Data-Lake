# --fxb 경로의 Qwen2 operand layout

`furiosa-llm serve <dir> --fxb model.fxb`는 v3 engine을 켜고 로더 내장 아키텍처
템플릿으로 operand layout을 만든다. 이 layout은 FXB EDF의 이름이 아니라
`llm_native.so`의 아키텍처 정의에서 온다. `npu_module.rs:60`은 템플릿 길이를
EDF I/O 수와 비교하고, `:129`는 템플릿 항목의 입력 index로 EDF 입력을 집는다.

| 확인 | 값 |
|---|---|
| 로더 so | `furiosa/llm_native.cpython-312-x86_64-linux-gnu.so` (2026.3.0, a13b5a4ca) |
| 비교 | `assert operand_layout.len() == edf.io_count()` (`npu_module.rs:60`) |
| 결속 | 템플릿 항목의 입력 ordinal로 EDF 입력 배열을 집는다 (`:129`) |
| Qwen2 arch | config `architectures=[Qwen2ForCausalLM]`, `model_type=qwen2` → llama 계열 WTL 경로 |
| 체크포인트 이름 | 로더가 `model.layers.<L>.self_attn.{q,k,v}_proj.{weight,bias}`, `o_proj.weight`, `input_layernorm.weight`, `post_attention_layernorm.weight`, `mlp.{gate,up,down}_proj.weight`, `model.norm.weight`, `model.embed_tokens.weight`를 직접 연다 |

Qwen2 dense의 역할별 operand 수 (관측):

| 역할 | operand layout 길이 | 구성 |
|---|---|---|
| `first_tokenwise` | 13 | 입력 11 + 출력 2(`query_flat`, `hidden_states`) |

`first_tokenwise`의 입력 index 10이 참조되므로 입력은 11개다. GPT-OSS first(입력 14)는
`embedding_table, input_ids, attn_q/k/v_proj_weight, attn_q/k/v_proj_bias, rope_table,
position_ids, kv_scatter_index, k_cache, v_cache, input_norm_weight` 순이다. Qwen2는
세 bias 포트를 빼 11개가 되고, bias는 weight_block 상수로 들어간다. first/mid는
`kv_scatter_index`로 현재 K·V를 cache에 쓰고, attention은 `kv_gather_index`로
전체 위치를 cache에서 읽는다(attention 입력 5: `query, kv_gather_index, k_cache,
v_cache, attention_mask`, 출력 1). 이는 artifact 경로(first 9/4, attention 8·10/1)와
다른 ABI다.

현재 구현: `manifest.rs::KernelInterface`가 layout `kernelwise.interface`로
`"artifact"`(기본)와 `"fxb"`를 가른다. fxb 분기는 cache-writing tokenwise와
gather attention 포트를 만든다. 미해결: fxb first/mid가 아직 bias 포트를 담아
operand 수가 로더 템플릿(11+2)보다 많다. bias를 weight_block 상수로 옮기고
공유 mid EDF가 layer별 bias를 담는 방식이 다음 단계다. artifact 경로는
`interface` 기본값이라 영향받지 않는다.

```sh
rg -n 'KernelInterface|interface' contrib/polytime-fxb-compiler/src/manifest.rs
unzip -p model.fxb manifest.json | jq .kernels.first_tokenwise
```
