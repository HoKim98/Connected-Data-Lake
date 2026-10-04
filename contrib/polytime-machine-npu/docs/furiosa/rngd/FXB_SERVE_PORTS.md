# --fxb 경로의 Qwen2 operand layout

`furiosa-llm serve <dir> --fxb model.fxb`는 로더 내장 아키텍처 정의로 역할별 operand
layout을 만들고 EDF 입출력을 순서대로 결선한다. `npu_module.rs:60`은 layout 길이와
EDF I/O 수를, `:129`는 입력 ordinal을 쓴다. 주소는 SDK3 `llm_native.so`의 주소다.

| 항목 | 값 |
|---|---|
| 아키텍처 선택 | `0x2637cc2`: `LlamaForCausalLM`·`Qwen2ForCausalLM` 모두 llama 경로(`0x2638ed4`) |
| operand enum | Debug `0x279c180`: 0 Weight, 1 ModelBuffer{name}, 2 Activation{direction,name}, 3 KvCache{kv}, 4 LoadBlockMapping, 6 TokenwiseBlockMapping, 7 AttentionMask, 8 InputIds, 9 PositionIds, 11 Logits |
| Weight 결선 | Weight 항목이 아키텍처 weight 목록을 순서대로 받는다(llama mid `0x2642b4b`: o, post_ln, gate, up, down, 다음 층 q, k, v, input_ln) |
| bias | llama weight 목록은 weight·norm 이름만 담는다. q/k/v bias 형식 문자열은 gpt_oss(`0x26081d1`)만 참조한다 |

llama layout(생성 위치) → 자체 EDF 포트 이름:

| 역할 | 입력 | 출력 |
|---|---|---|
| first `0x26390a9` | embedding_table, input_ids[T], attn_q/k/v_proj_weight, rope_table(`rotary_cache`), position_ids[T], kv_scatter_index[1,T], k_cache*, v_cache*, input_norm_weight | query_flat[T,Q], hidden_states |
| mid `0x29eb750` | weighted_v(`attn_out`), hidden_states(`residual`), attn_o_proj_weight, post_attention_norm_weight, mlp_gate_weight, mlp_up_weight, mlp_down_weight, 다음 층 q/k/v weight, rope_table, position_ids, kv_scatter_index, k_cache*, v_cache*, input_norm_weight | query_flat, hidden_states_out |
| last `0x29eabd0` | weighted_v, hidden_states, o, post_ln, gate, up, down, final_norm_weight, lm_head_weight | logits[T,V] |
| full_attention `0x2639416` | query[B·q,Q], kv_gather_index[B,A], k_cache, v_cache, attention_mask[B,q,A] | output |

`*`는 mutable 입력(`copies` 쌍)이다. cache는 모든 EDF에서 bf16[B_max·A_max+100, 1, kv, d]다.

Qwen2 bias는 EDF 상수다. first(0층)·mid(1..L-1층)는 `constant_layers.tensors`로 층마다 V·K·Q bias를
이은 row 표를 싣고 Q·K·V word가 `offset`으로 제 위치를 가리키며, mid word 38이 row 간격이다.
`"bytes": 16`을 더한 q_proj.weight 표가 층별 key다(`descriptor.rs::layer_table`, key 중복은 컴파일 오류).
`serving.rs::mid_tokenwise`는 Q weight operand 앞 16 B와 같은 key의 행을 고르고 연속 bias를 한 copy로 옮긴다.

고정 VM·자체 모듈은 이 FXB를 적재·서빙하며 48 token prompt의 생성 16 token id가 공식 FXB와 같다.
manifest 역할: first 6, mid 6, last 6, full_attention 15(B=1 prefill, B=128·1 decode).
layout은 `prefill_attention`을 `sequence_attention`, `decode_attention`을 `cached_attention`
entry에, T=1 tokenwise bucket을 `*_tokenwise_row`에 묶는다. 각 쌍은 같은 operand word를 읽는다([EDF_PROGRAM_BYTES.md](EDF_PROGRAM_BYTES.md)).

```sh
polytime-fxb compile --polyasm qwen.poly --model MODEL --layout layout.json --loader-identity loader.json --output model.fxb --export-model model
furiosa-llm serve model --fxb model.fxb --devices npu:0:0-3 --no-enable-jit-compilation
```
