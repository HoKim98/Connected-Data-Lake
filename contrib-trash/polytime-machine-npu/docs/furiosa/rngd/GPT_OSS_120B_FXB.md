# furiosa-ai/gpt-oss-120b FXB/EDF 구조

두 공급 FXB는 ZIP `manifest.json`으로 역할과 bucket을, 각 EDF의 `Edf` CBOR로
PE 이미지·메모리 블록·공개 포트를 지정한다. 프레임과 공통 필드는
[FXB 형식](FXB_FORMAT.md)에 둔다.

## 1. 파일과 라이선스

| 항목                        | RC0 묶음                                                       | RC5 묶음                                            |
| --------------------------- | -------------------------------------------------------------- | --------------------------------------------------- |
| 디렉터리                    | `/mnt/build/models/furiosa-ai/gpt-oss-120b`                    | 같은 디렉터리                                       |
| FXB                         | `gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb`            | `gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb` |
| FXB 크기                    | 2843952669 B, 373 항목                                         | 946838734 B, 298 항목                               |
| `versions.furiosa_llm`      | `2026.4.0-rc.0` / `c03e58497`                                  | `2026.3.0-rc.5` / `7bfa76959`                       |
| `versions.furiosa_compiler` | `0.11.0-dev` / `fc43f6a779`                                    | `2026.3.0` / `6317c7f93b`                           |
| uuid                        | a1d68976-f18d-46ce-9a98-732a793bfe38                           | 211e5820-4675-4af9-bd5d-3c0565f3d1cd                |
| 가중치                      | `model-00000…00014-of-00014.safetensors` 15개, `original/` 7개 | 동일 디렉터리의 가중치                              |

같은 디렉터리의 `LICENSE`(11357 B)는 Apache-2.0 전문이고 README의
`license` 필드는 `apache-2.0`이다. PE 객체를 담은 배포물에는 LICENSE 사본과
변경 표기가 따른다. `USAGE_POLICY`는 모델 사용 조건을 함께 제공한다.

`parallel_config={tensor_parallel_size:32,pipeline_parallel_size:1}`은
4칩×2클러스터×4PE 배치와 대응한다.

manifest: `format_version 2`, `parallel_config {32, 1}`, `model` 16 키 = `architecture GptOssForCausalLM,
hub_repo_id openai/gpt-oss-120b, hidden_size 2880, intermediate_size 2880, num_hidden_layers 36,
num_attention_heads 64, num_key_value_heads 8, head_dim 64, num_local_experts 128, num_experts_per_tok 4,
vocab_size 201088, sliding_window 128, max_position_embeddings 131072, rms_norm_eps 1e-05,
quant_method mxfp4, rope_scaling {yarn, factor 32, original 4096, beta_fast 32, beta_slow 1}`.
config.json `layer_types` 는 sliding_attention, full_attention 을 번갈아 36 개 둔다(0 번 sliding).

## 2. 역할과 EDF 수

| 역할                            | RC0 | RC5 | ZIP 항목 이름                                       |
| ------------------------------- | --- | --- | --------------------------------------------------- |
| first_tokenwise                 | 13  | 7   | `edfs/first_tokenwise_tw<T>.edf`                    |
| mid_tokenwise_moe               | 13  | 7   | `edfs/mid_tokenwise_moe_tw<T>.edf`                  |
| last_tokenwise_moe_with_lm_head | 13  | 7   | `edfs/last_tokenwise_moe_with_lm_head_tw<T>.edf`    |
| full_attention                  | 161 | 138 | `edfs/full_attention_b<B>_a<A>_kv<K>.edf`           |
| sliding_window_attention        | 161 | 138 | `edfs/sliding_window_attention_b<B>_a<A>_kv<K>.edf` |
| random_sample                   | 11  | –   | `edfs/random_sample_sampler<N>.edf`                 |
| 합계                            | 372 | 297 | `manifest.json`은 별도 항목                         |

`manifest.kernels[role][i]={bucket,file}`이며 각 `file`은 ZIP의 실제 EDF 항목이다.
파일 이름과 공개 포트 형상을 함께 읽어 bucket을 구별한다.

## 3. bucket

tokenwise T: RC0 {1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096};
RC5 {4, 8, 16, 32, 64, 256, 512}.
sampler N (RC0): {4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096}.
attention 두 역할은 같은 bucket 집합을 쓴다. q = A − K.

RC0 (B=1 bucket 95개)
- prefill K = 0: A ∈ {128, 256, 384, 512, 640, 768, 1024, 2048, 3072, 4096}
- decode K = A − 1: A ∈ {128, 256, 1024, 2048, 4096, 8192, 16384, 32768, 65536, 131072}
- chunked (A: q): 256: 128 / 512: 128–384 / 1024: 128–768 / 2048: 128–768, 1024 /
  4096: 128–1024, 2048 / 8192…131072: 128–768, 1024, 2048, 3072, 4096 (128–768 은 128 간격)
- B > 1 decode: b2 {1024…131072}, b4·b8 {128, 256, 1024…131072}, b16 {256, 1024…131072},
  b32 {256, 1024…65536}, b64 {256, 1024…32768}, b128 {256, 1024…16384}, b256 {256, 1024…8192},
  b512 {1024, 2048, 4096} (… 는 2 배씩)

RC5 (B=1 bucket 79개)
- prefill K = 0: A ∈ {128, 256, 384, 512, 640, 768, 1024}
- decode K = A − 1: A ∈ {128, 256, 1024, …, 131072} (10 개)
- chunked (A: q): 256: 128 / 384: 256 / 512: 128–384 / 640: 512 / 768: 640 / 896: 768 / 1024: 128–768 /
  1152: 1024 / 2048…65536: 128–768, 1024 / 131072: 128–640
- B > 1 decode: b4·b8·b16 {128, 256, 1024…131072}, b32 {128, 256, 1024…65536}, b64 {… 32768}, b128 {… 16384},
  b256 {128, 256, 1024, 2048, 4096}

## 4. 칩·클러스터 배치

- 모든 EDF: `binary_shape=[4,2,1,N]`, `binary_info` 키 8개 `chip0_cluster0 … chip3_cluster1`.
  TP 32 = 칩 4 × 클러스터 2 × PE 4. 이미지 8 개는 칩·클러스터마다 다른 기계어다
  (first_tokenwise_tw1: actual 50232 / 49528 / 50248 / 49544 B).
- `weight_block.host_shape = [chip 4, inner N]`, 칩마다 상수 N 바이트.
- 텐서 분할 표기(signature 의 `npu_tensor.inter_chip_axes`): `Lk×4` = k 번 축 4 등분, `B×4` = 4 칩 복제.
- KV 캐시: tokenwise 가 `kv_scatter_index` 로 쓰고(mutable 입력, `copies` 2 쌍), attention 이
  `kv_gather_index` 로 읽는다. 캐시 텐서 bf16[8192, 1, 8, 64] 는 kv head 축 L2×4 (칩당 2 head).
- hidden_states 분할: RC0 T≤16은 B×4, T≥32는 L0×4. RC5 모든 bucket은 L0×4.
- lm_head/logits: RC0 `lm_head_weight` L0×4, `logits` L1×4(vocab 축). RC5 `lm_head_weight` B×4,
  `logits` L0×4(토큰 축).
- RC0 first_tokenwise_tw1의 io_blocks 16개 중 출력 2개가 `NpuDramShared`, 나머지가 `NpuDram`이다.

## 5. 역할별 입출력 (RC0 이름, 원본 텐서 모양, 칩 분할)

이름은 Copy 노드로 이은 장치 placeholder에서 읽는다. `*` = mutable. RC5는 같은 순서이고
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
  인접 층 `attn_{q,k,v}_proj_{weight,bias}`, `rope_table`, `position_ids`, `kv_scatter_index`, `k_cache*`,
  `v_cache*`, `input_norm_weight` (first 의 3–14 번과 같은 모양)
- → `query_flat` [T, 4096] [L1], `hidden_states_out` [T, 2880]
- MXFP4: weight u8 [expert 128, out 2880, K 블록 90 = 2880/32, 16 B = FP4 32 개], scale u8 [128, 2880, 90]
  (스케일은 별도의 U8 텐서).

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

layer 역할: first(L0 QKV + KV 기록) → sliding(L0) → mid_moe(L0 MoE + L1 QKV) →
full(L1) → … → mid_moe(L34 MoE + L35 QKV) → full(L35) → last(L35 MoE + lm_head).
RC0의 random_sample은 logits와 sampling 인자를 받아 `result`와 `log_probs`를 내는 별도 EDF다.

## 6. EDF 바이트·메모리·포트 읽기

| ZIP 항목                                      | 길이(B)  | LE u64 L @ EDF+0 | CBOR 첫 바이트 @+8 | 공개 입출력 |
| --------------------------------------------- | -------: | ---------------: | ------------------ | ----------- |
| RC0 `first_tokenwise_tw1.edf`                 | 1111673  | 1111649          | `a1`               | 14 / 2      |
| RC0 `mid_tokenwise_moe_tw1.edf`               | 2786522  | 2786498          | `a1`               | 28 / 2      |
| RC0 `last_tokenwise_moe_with_lm_head_tw1.edf` | 2692332  | 2692308          | `a1`               | 18 / 1      |
| RC0 `random_sample_sampler4.edf`              | 39968087 | 39968063         | `a1`               | 10 / 2      |
| RC5 `first_tokenwise_tw4.edf`                 | 1467561  | 1467537          | `a1`               | 14 / 2      |

EDF 8B의 `a1`은 `{"Edf":…}` 한 항목이다. RC0 first T1의 `nodes`는
Npu 1개 + Copy 16개이며 `task_binaries_map.binaries` 첫 PE 명령은 EDF byte60의
`45 0c 00 14`(AArch64 branch)다. `binary_shape=[4,2,1,N]`의 N은 이미지 slot 크기;
`binary_info.chip<c>_cluster<k>[0].actual_binary_size`가 각 PE의 유효 길이다.
예를 들어 first T1의 chip0/1 cluster0/1 유효 길이는
50232/49528/50248/49544B다. PE 배열의 chip·cluster 순서는
chip0_cluster0, chip0_cluster1, …, chip3_cluster1이다.

`task_data.inputs/outputs`의 각 원소는
`{tensor_index,block_index,offset,size_in_bytes}`다. `io_block_map[tensor_id]`의
`[block_index,offset,size]`와 맞물려 public Copy의 장치 ID를 private block에 결선한다.
`io_blocks`의 `kind`는 `NpuDram` 또는 `NpuDramShared`다. `dram_stack_blocks`는
`[block,tensor_offsets]` 쌍이고 `weight_block`은 내장 상수 byte열과
host/DRAM 분포 형상을 담는다. `sram_stack_size`는 PE SRAM stack 바이트 수다.
PE X0 주소 표는 weight block, 예약 word, 두 DRAM stack, 각 IO block 순서다.

`Edf.copies`의 K/V cache 입력 ID와 갱신 ID는 같은 block 구간을 가리킨다.
`signature.inputs[i]=[tensor_description,mutable]`의 `mutable=true`도 동일한
장치 쓰기 규칙을 표현한다. 공개 port의 원본 형상은 `signature.original_tensor`,
칩별 배치는 `signature.npu_tensor`와 `Copy.srcs_and_dsts`를 함께 읽는다.

## 7. 공급 CLI의 FXB 입력

SDK3([설치 위치](SDK_PRIMARY_PACKAGES.md))의 `furiosa_llm.cli.serve`는 `--fxb` 경로와
`--no-enable-jit-compilation`을 받는다. `server/models.py`가 모델 디렉터리,
FXB 경로, 장치와 서빙 옵션을 `LLM`에 전달한다. `furiosa_llm/api.py:337..364`는
명시한 FXB를 v3 엔진에 연결하고, `:430..447`은 `served_model_name`과
`fxb_path`를 `NativeLLMEngine`에 전달한다. CLI 입력 디렉터리의
`config.json`, tokenizer, MXFP4 checkpoint shard 15개, `LICENSE`,
`USAGE_POLICY`는 모델의 공개 tensor와 응답 형식을 공급한다.

```sh
furiosa-llm serve /mnt/build/models/furiosa-ai/gpt-oss-120b \
  --fxb FXB_FILE --served-model-name furiosa-ai/gpt-oss-120b \
  --host 0.0.0.0 --port 8000 --no-enable-jit-compilation
```

`FXB_FILE`은 이 문서의 role·bucket·공개 형상과 대응하는 manifest와 EDF를
담는다. `server/serving_chat.py`는 `gpt_oss` 모델형의 Harmony 응답 형식을
선택한다. 함수와 PE 결선은 [GPT runtime](GPT_RUNTIME.md)에 있다.

```sh
unzip -p /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb manifest.json | jq '.kernels|with_entries(.value|=length)'
unzip -p /mnt/build/models/furiosa-ai/gpt-oss-120b/gpt-oss-120b-fc43f6a779-c03e584974-2609100217.fxb edfs/first_tokenwise_tw1.edf | od -Ax -tx1 -N 32
```
