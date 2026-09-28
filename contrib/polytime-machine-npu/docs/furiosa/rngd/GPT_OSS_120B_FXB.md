# furiosa-ai/gpt-oss-120b FXB 구조

형식 정의는 FXB_FORMAT.md. 이 문서는 두 공식 FXB 의 역할, bucket, EDF 목록, 칩 배치,
역할별 입출력을 적는다. 값은 전부 두 파일에서 직접 읽었다. 해석을 붙인 곳은 (추정) 으로 표시한다.

## 1. 파일과 라이선스

| 항목 | 2026.4 | 2026.3 |
|---|---|---|
| 디렉터리 | `/mnt/build/models/furiosa-ai/gpt-oss-120b` | `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3` |
| FXB | `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb` | `gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` |
| FXB 크기 | 2843952669 B, 373 항목 | 946838734 B, 298 항목 |
| furiosa_llm | 2026.4.0-rc.0 / c03e58497 | 2026.3.0-rc.5 / 7bfa76959 |
| furiosa_compiler | 0.11.0-dev / fc43f6a779 | 2026.3.0 / 6317c7f93b |
| created_at | 2026-09-10T02:17:56.214208048+00:00 | 2026-06-29T07:51:53.219327464+00:00 |
| uuid | a1d68976-f18d-46ce-9a98-732a793bfe38 | 211e5820-4675-4af9-bd5d-3c0565f3d1cd |
| 가중치 | `model-00000…00014-of-00014.safetensors` 15 개, `original/` 7 개 | index json 만 |

FXB 파일 이름은 `<모델>-<furiosa_compiler revision>-<10 hex>-<created_at YYMMDDhhmm>.fxb` 이다.
라이선스: 두 디렉터리 모두 `LICENSE` 11357 B = Apache License 2.0 전문, README front matter
`license: apache-2.0`, `base_model: openai/gpt-oss-120b`, `library_name: furiosa-llm`.
`USAGE_POLICY`(201 B)는 적용 법령 준수를 요구한다. Apache-2.0 은 복제, 수정, 재배포, 역공학 결과
공개를 허용하고 LICENSE 사본 동봉과 변경 표기를 요구한다. `polytime-npu-serving.json` 은 polytime 이
더한 파일이다.

README: TP 32 PE = RNGD 카드 4 장(카드당 PE 8). 서빙 명령 `furiosa-llm serve furiosa-ai/gpt-oss-120b`
(도구 호출: `--enable-auto-tool-choice --tool-call-parser openai`).

manifest: `format_version 2`, `parallel_config {32, 1}`, `model` 16 키 = `architecture GptOssForCausalLM,
hub_repo_id openai/gpt-oss-120b, hidden_size 2880, intermediate_size 2880, num_hidden_layers 36,
num_attention_heads 64, num_key_value_heads 8, head_dim 64, num_local_experts 128, num_experts_per_tok 4,
vocab_size 201088, sliding_window 128, max_position_embeddings 131072, rms_norm_eps 1e-05,
quant_method mxfp4, rope_scaling {yarn, factor 32, original 4096, beta_fast 32, beta_slow 1}`.
config.json `layer_types` 는 sliding_attention, full_attention 을 번갈아 36 개 둔다(0 번 sliding).

## 2. 역할과 EDF 수

| 역할 | 2026.4 | 2026.3 | 파일 이름 |
|---|---|---|---|
| first_tokenwise | 13 | 7 | `edfs/first_tokenwise_tw<T>.edf` |
| mid_tokenwise_moe | 13 | 7 | `edfs/mid_tokenwise_moe_tw<T>.edf` |
| last_tokenwise_moe_with_lm_head | 13 | 7 | `edfs/last_tokenwise_moe_with_lm_head_tw<T>.edf` |
| full_attention | 161 | 138 | `edfs/full_attention_b<B>_a<A>_kv<K>.edf` |
| sliding_window_attention | 161 | 138 | `edfs/sliding_window_attention_b<B>_a<A>_kv<K>.edf` |
| random_sample | 11 | – | `edfs/random_sample_sampler<N>.edf` |
| 합계(고유 바이트) | 372 (236) | 297 (179) | |

sliding_window_attention 의 고유 내용 = prefill q 마다 1 + chunked q 마다 1 + decode B 마다 1
(2026.4: 10 + 10 + 10 = 30, 2026.3: 7 + 7 + 8 = 22). chunked 와 decode 는 A 값 전체가 한 내용을 공유한다.
full 과 바이트가 같은 짝: 2026.4 full b1·b4·b8 a128 kv127 (= 같은 B 의 sliding decode), full b1 a128 kv0,
full b1 a256 kv128 (= sliding q 128 chunked 10 개); 2026.3 full b32·b128 a128 kv127.

## 3. bucket

tokenwise T: 2026.4 {1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}, 2026.3 {4, 8, 16, 32, 64, 256, 512}.
sampler N (2026.4): {4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}.
attention 두 역할은 같은 bucket 집합을 쓴다. q = A − K.

2026.4 (B = 1 이 95 개)
- prefill K = 0: A ∈ {128, 256, 384, 512, 640, 768, 1024, 2048, 3072, 4096}
- decode K = A − 1: A ∈ {128, 256, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072}
- chunked (A: q): 256: 128 / 512: 128–384 / 1024: 128–768 / 2048: 128–768, 1024 /
  4096: 128–1024, 2048 / 8192…131072: 128–768, 1024, 2048, 3072, 4096 (128–768 은 128 간격)
- B > 1 decode: b2 {1024…131072}, b4·b8 {128, 256, 1024…131072}, b16 {256, 1024…131072},
  b32 {256, 1024…65536}, b64 {256, 1024…32768}, b128 {256, 1024…16384}, b256 {256, 1024…8192},
  b512 {1024, 2048, 4096} (… 는 2 배씩)

2026.3 (B = 1 이 79 개)
- prefill K = 0: A ∈ {128, 256, 384, 512, 640, 768, 1024}
- decode K = A − 1: A ∈ {128, 256, 1024, …, 131072} (10 개)
- chunked (A: q): 256: 128 / 384: 256 / 512: 128–384 / 640: 512 / 768: 640 / 896: 768 / 1024: 128–768 /
  1152: 1024 / 2048…65536: 128–768, 1024 / 131072: 128–640
- B > 1 decode: b4·b8·b16 {128, 256, 1024…131072}, b32 {128, 256, 1024…65536}, b64 {… 32768}, b128 {… 16384},
  b256 {128, 256, 1024, 2048, 4096}

## 4. 칩·클러스터 배치

- 모든 EDF: `binary_shape = [4, 2, 1, N]`, `binary_info` 키 8 개 `chip0_cluster0 … chip3_cluster1`.
  TP 32 = 칩 4 × 클러스터 2 × PE 4. 이미지 8 개는 칩·클러스터마다 다른 기계어다
  (first_tokenwise_tw1: actual 50232 / 49528 / 50248 / 49544 B), Task cycle 은 8 개가 같다.
- `weight_block.host_shape = [chip 4, inner N]`, 칩마다 상수 N 바이트.
- 텐서 분할 표기(signature 의 `npu_tensor.inter_chip_axes`): `Lk×4` = k 번 축 4 등분, `B×4` = 4 칩 복제.
- KV 캐시: tokenwise 가 `kv_scatter_index` 로 쓰고(mutable 입력, `copies` 2 쌍), attention 이
  `kv_gather_index` 로 읽는다. 캐시 텐서 bf16[8192, 1, 8, 64] 는 kv head 축 L2×4 (칩당 2 head).
- hidden_states 분할: 2026.4 는 T ≤ 16 에서 B×4, T ≥ 32 에서 L0×4. 2026.3 은 전 bucket L0×4.
- lm_head/logits: 2026.4 `lm_head_weight` L0×4, `logits` L1×4(vocab 축). 2026.3 `lm_head_weight` B×4,
  `logits` L0×4(토큰 축).
- first_tokenwise_tw1(2026.4) io_blocks 16 개 중 출력 2 개가 `NpuDramShared`, 나머지 `NpuDram`.

## 5. 역할별 입출력 (2026.4 이름, 모양은 원래 텐서, [분할])

이름은 Copy 노드로 이은 장치 placeholder 에서 읽는다. `*` = mutable. 2026.3 은 같은 순서이고
몇 이름이 대문자 형태(`attn_Q_proj_weight`, `norm_weight`)다.

first_tokenwise (입력 14, 출력 2, Copy 16, `copies` 2 쌍)
- `embedding_table` bf16[201088, 2880] [L1], `input_ids` i32[T] [B], `attn_q_proj_weight` bf16[4096, 2880] [L0],
  `attn_q_proj_bias` [4096] [L0], `attn_k_proj_weight` [512, 2880] [L0], `attn_k_proj_bias` [512] [L0],
  `attn_v_proj_weight` [512, 2880] [L0], `attn_v_proj_bias` [512] [L0], `rope_table` bf16[131072, 32, 2, 2] [B],
  `position_ids` i32[T] [B], `kv_scatter_index` i32[1, T] [B], `k_cache*` bf16[8192, 1, 8, 64] [L2],
  `v_cache*` 같음, `input_norm_weight` bf16[2880] [B]
- → `query_flat` bf16[T, 4096] [L1], `hidden_states` bf16[T, 2880]

mid_tokenwise_moe (입력 28, 출력 2, Copy 30, `copies` 2 쌍)
- `weighted_v` [T, 4096] [L1], `hidden_states` [T, 2880], `attn_o_proj_weight` [2880, 4096] [L1],
  `attn_o_proj_bias` [2880] [B], `post_attention_norm_weight` [2880] [B], `router_weight` [128, 2880] [B],
  `router_bias` [128] [B],
  `mlp_up_weight` u8[128, 2880, 90, 16] [L1], `mlp_up_scale` u8[128, 2880, 90] [L1], `mlp_up_bias` bf16[128, 2880] [L1],
  `mlp_gate_weight`, `mlp_gate_scale`, `mlp_gate_bias` (up 과 같은 모양·분할),
  `mlp_down_weight` u8[128, 2880, 90, 16] [L2], `mlp_down_scale` u8[128, 2880, 90] [L2], `mlp_down_bias` [128, 2880] [B],
  다음 층 `attn_{q,k,v}_proj_{weight,bias}`, `rope_table`, `position_ids`, `kv_scatter_index`, `k_cache*`,
  `v_cache*`, `input_norm_weight` (first 의 3–14 번과 같은 모양)
- → `query_flat` [T, 4096] [L1], `hidden_states_out` [T, 2880]
- MXFP4: weight u8 [expert 128, out 2880, K 블록 90 = 2880/32, 16 B = FP4 32 개], scale u8 [128, 2880, 90]
  (E8M0 추정).

last_tokenwise_moe_with_lm_head (입력 18, 출력 1, Copy 19)
- mid 의 앞 16 개, `final_norm_weight` [2880] [B], `lm_head_weight` bf16[201088, 2880]
- → `logits` bf16[T, 201088]

full_attention / sliding_window_attention (입력 6, 출력 1, Copy 7)
- `query` bf16[B·q, 4096] [L1], `kv_gather_index` i32 [B], `k_cache` bf16[8192, 1, 8, 64] [L2],
  `v_cache` 같음, `attention_mask` Bool [B], `sinks` bf16[64] [L0] → `output` bf16[B·q, 4096] [L1]
- full: gather G = A, mask [B, q, A].
- sliding decode: gather [B, 128], mask [B, 1, 128]. sliding prefill·chunked: gather [B, min(A, q + 128)],
  mask [B, q, min(A, 256)] (예: b1 a4096 kv2048 → gather [1, 2176], mask [1, 2048, 256]).

random_sample (입력 10, 출력 2, Copy 12)
- `logits` bf16[4096, 201088] [L1] (모든 N 에서 4096 행), `logit_indices` i32[N] [B],
  `noise` f32[N], `penalty` bf16[N, 201088], `structured_mask` Bool[N, 201088], `apply_min_length` i32[N],
  `temperature` f32[N], `top_k` i32[N], `top_p` f32[N], `min_p` f32[N] (이 9 개 [L0])
- → `result` i32[N] [L0], `log_probs` f32[N, 201088] [L0]

stage 사슬(추정): first(L0 QKV + KV 기록) → sliding(L0) → mid_moe(L0 MoE + L1 QKV) → full(L1) → …
→ mid_moe(L34 MoE + L35 QKV) → full(L35) → last(L35 MoE + lm_head) → random_sample.
EDF 하나를 역할·bucket 마다 모든 층이 함께 쓴다.

## 6. 크기와 Task cycle (chip0_cluster0)

2026.4 tokenwise (EDF 크기 B / Task cycle)

| T | first | mid_tokenwise_moe | last_…_with_lm_head |
|---|---|---|---|
| 1 | 1111673 / 23175 | 2786522 / 81328 | 2692332 / 312097 |
| 2 | 1200354 / 28724 | 2755338 / 97582 | 2699078 / 316533 |
| 4 | 1784678 / 34835 | 3624410 / 133437 | 2904045 / 373654 |
| 8 | 1220444 / 33691 | 3077502 / 189356 | 2547021 / 444149 |
| 16 | 1240292 / 33520 | 3171816 / 312280 | 3115231 / 568185 |
| 32 | 1350827 / 41560 | 8736046 / 607441 | 8073601 / 919332 |
| 64 | 1324109 / 60478 | 9754780 / 671970 | 9159153 / 1004332 |
| 128 | 1330315 / 80333 | 11454159 / 801326 | 11316110 / 1136696 |
| 256 | 1401160 / 115898 | 10963311 / 1031685 | 11139964 / 1489146 |
| 512 | 1450896 / 207524 | 13607705 / 1464038 | 12992704 / 2268541 |
| 1024 | 1492742 / 324305 | 14263902 / 2457672 | 14939489 / 3999302 |
| 2048 | 1509664 / 558417 | 17727189 / 4113943 | 18081402 / 7408406 |
| 4096 | 1500908 / 1142374 | 22164905 / 6764777 | 24903148 / 15563745 |

2026.3 tokenwise

| T | first | mid_tokenwise_moe | last_…_with_lm_head |
|---|---|---|---|
| 4 | 1467561 / 49048 | 3899132 / 201731 | 3853567 / 1170485 |
| 8 | 1600576 / 47529 | 4072028 / 279369 | 3544642 / 1255322 |
| 16 | 1396548 / 55950 | 4199087 / 398954 | 4374665 / 1358505 |
| 32 | 1373957 / 75320 | 9415582 / 824070 | 8965523 / 1960974 |
| 64 | 1259182 / 95187 | 12225628 / 1045477 | 12011503 / 2031576 |
| 256 | 1126600 / 202904 | 14829906 / 1849476 | 14457599 / 3485487 |
| 512 | 1083992 / 333023 | 15867249 / 2122286 | 15676648 / 3560867 |

attention decode (EDF 크기 / Task cycle, 2026.4 → 2026.3)
- full b1 a1024 kv1023: 1085581 / 19074 → 990800 / 21955; full b1 a4096 kv4095: 1685794 / 22815 → 799944 / 25199
- full b8 a4096 kv4095: 1592739 / 32639 → 1171406 / 45692; full b128 a4096 kv4095: 33053557 / 421332 → 12102064 / 330331
- sliding b1 decode: 2673293 / 16296 → 1469784 / 15704; sliding b128 decode: 1030578 / 19053 → 979751 / 20795

random_sample 2026.4 (N: EDF 크기 / Task cycle / weight_block): 4: 39968087 / 286584 / 38273024,
64: 52813194 / 584115 / 50855936, 256: 97366539 / 3017385 / 94519296, 4096: 68218862 / 29892601 / 64634880.

재현: FXB_FORMAT.md 9 절 코드에 FXB 경로를 넘기면 역할, bucket, 파일, binary_shape, Task cycle,
입출력 수를 EDF 마다 한 줄로 출력한다.
