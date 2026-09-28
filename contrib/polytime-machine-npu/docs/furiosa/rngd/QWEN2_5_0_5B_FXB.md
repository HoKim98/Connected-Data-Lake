# furiosa-ai/Qwen2.5-0.5B-Instruct EDF 구조

공식 배포물은 레거시 형식(`artifact.json` v3.0 + `binary_bundle.zip`)이다. 7 절 스크립트가
같은 EDF 23 개를 FXB(`manifest.json` format_version 2)로 옮긴다. 형식 정의는 FXB_FORMAT.md.

## 1. 파일과 라이선스

디렉터리 `/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct`

| 파일 | 크기(B) | 내용 |
|---|---|---|
| `artifact.json` | 1195226 | version 3.0, furiosa_llm_version 7f200bf, furiosa_compiler_version b4e5762f15 |
| `binary_bundle.zip` | 10844556 | STORE, 루트에 `<data_blob>.edf` 23 개 |
| `params-Qwen2.5-0.5B-Instruct-qwen2-24L-W16A16KV16-…/model.safetensors` | | bf16 가중치 (`lm_head.weight` 가 임베딩 겸용) |
| `LICENSE` | 11343 | Apache License 2.0 전문 |
| `README.md` | 3803 | front matter `license: apache-2.0`, `base_model: Qwen/Qwen2.5-0.5B-Instruct` |

라이선스: Apache-2.0. 복제, 수정, 재배포, 역공학 결과 공개를 허용하고, 재배포 시 LICENSE 사본
동봉과 수정 파일의 변경 표기를 요구한다(제4조). README 의 license 필드는 저장소 단위로 적혀
있으므로 `artifact.json`, `binary_bundle.zip` 도 같은 조건으로 본다(판단).

모델 수치: hidden 896, intermediate 4864, layer 24, head 14, kv head 2, head_dim 64, vocab 151936,
rope_theta 1e6, rms_norm_eps 1e-6, tie_word_embeddings true, W16A16KV16(bf16).
배치: `pipelines[0].devices = {"0": "npu:0:0-3"}` (NPU 0 의 PE 0–3, 클러스터 1 개),
`parallel_config.tensor_parallel_size = 4`. 모든 EDF 의 `binary_shape = [1, 1, 1, N]`,
`binary_info` 키는 `chip0_cluster0` 하나다.

## 2. stage 49 개

| stage | kind | 역할 | 가중치 (param 이름) |
|---|---|---|---|
| 0 | tokenwise | first_tokenwise | `lm_head.weight`(embedding_table), L0 `input_layernorm`, L0 `q_proj.{weight,bias}`, L0 `k_proj.weight`, L0 `v_proj.weight`, L0 `rotary_emb.cos_sin_cache` |
| 2k−1 (k=1..24) | attention | full_attention | `kv_caches[k−1, 0/1]`, block mapping, mask |
| 2k (k=1..23) | tokenwise | mid_tokenwise | L(k−1) `o_proj`, `post_attention_layernorm`, `mlp.{gate,up,down}_proj`; Lk `input_layernorm`, `{q,k,v}_proj.{weight,bias}`; L0 `rotary_emb.cos_sin_cache` |
| 48 | tokenwise | last_tokenwise_with_lm_head | L23 `o_proj`, `post_attention_layernorm`, `mlp.*`; `model.norm.weight`; `lm_head.weight` |

stage 사이 흐름: first → (Q, K, V, hidden) → attention → weighted_v → mid(weighted_v, hidden) →
(Q, K, V, hidden) → … → last → logits. mid 23 stage 는 bucket 마다 EDF 하나를, attention 24 stage 도
bucket 마다 EDF 하나를 함께 쓴다. EDF 수 = first 5 + mid 5 + last 5 + attention 8 = 23.
attention stage `metadata = {"mask_dim": 3}`, `symbols = [batch_size, q_len, kv_len]`.

## 3. bucket

`pipeline_metadata_list[0]` (`composition_type: "kernelwise"`)
- tokenwise `input_size` T ∈ {128, 1024, 2048, 3072, 4096}
- attention prefill: B = 1, A ∈ {1024, 2048, 3072, 4096}, K = 0 (레거시 key `"1,A,A"`)
- attention decode: B = 128, A ∈ {1024, 2048, 3072, 4096}, K = A − 1 (레거시 key `"128,1,A"`)

## 4. EDF 23 개

열: 이미지 = `binary_shape[3]`, actual = `actual_binary_size`, cycle = Task `cycle_estimation`,
wblock = `weight_block.block.size`(– 는 null), sram = `sram_stack_size`, dstack = `dram_stack_blocks[0]` 크기.
모든 EDF 는 CBOR 뒤 0 16 바이트, `dram_stack_blocks[1]` 은 NpuDramShared 0 바이트.

| 역할 | bucket | EDF 이름 | 크기 | 이미지 | actual | cycle | wblock | sram | dstack |
|---|---|---|---|---|---|---|---|---|---|
| first | T128 | 7482236ed330efa3c9df12377cc7f3a5 | 193502 | 51712 | 51664 | 31963 | 131072 | 1846272 | 262144 |
| first | T1024 | 74faff9a3ffe41dfef6e7869e325e54e | 328236 | 55296 | 55152 | 88616 | 262144 | 3683328 | 4096 |
| first | T2048 | 1788d70e9ec30ed707a56b22414203a3 | 392204 | 53760 | 53728 | 100621 | 327680 | 6455296 | 8192 |
| first | T3072 | 095a04785fa1906dede7c68a1a19e00e | 394081 | 55552 | 55344 | 109955 | 327680 | 6455296 | 12288 |
| first | T4096 | 78ff81542048312dfc02b5c0295a6ce9 | 393825 | 55296 | 55232 | 122780 | 327680 | 7438336 | 16384 |
| mid | T128 | b0377e65585f5c0f9658b0978b5ddf50 | 168660 | 87040 | 86992 | 132703 | 65536 | 9371648 | 1294336 |
| mid | T1024 | 405bae1f8ff16bec9373736c12ac3249 | 182388 | 100608 | 100416 | 447027 | 65536 | 10813440 | 10485760 |
| mid | T2048 | f1d129249c7b86d6eb37f8a01d5b4d2e | 194098 | 112384 | 112336 | 725722 | 65536 | 10944512 | 19922944 |
| mid | T3072 | 8d347af8ec6a8959233017aba8a56f4b | 187931 | 106240 | 106096 | 1008450 | 65536 | 16089088 | 29884416 |
| mid | T4096 | 1ff0f0fa434a1c0375b335a55651a262 | 189478 | 107776 | 107568 | 1226451 | 65536 | 10878976 | 16384 |
| attn | b1 a1024 kv0 | d881ed2c7a76f4ec72ec0074ddfc2c9c | 60369 | 52480 | 52304 | 114229 | – | 29523968 | 8192 |
| attn | b1 a2048 kv0 | 5dfc4d0212bbca1fe1011b46b51f0e40 | 76968 | 69120 | 68992 | 455161 | – | 16973824 | 3670016 |
| attn | b1 a3072 kv0 | 97f7fe237f95648cda2f0f16f81054a2 | 158359 | 141056 | 140832 | 1987730 | 8192 | 22380544 | 265027584 |
| attn | b1 a4096 kv0 | 3269ec15c4d004a5b97aa8b9e1fdf39c | 177652 | 160256 | 160176 | 1997526 | 8192 | 15138816 | 32768 |
| attn | b128 a1024 kv1023 | 3476f596a0b1cfa91c102191cb3356d4 | 710977 | 109312 | 109200 | 161948 | 591872 | 16875520 | 1052672 |
| attn | b128 a2048 kv2047 | 021575aaa395894a2068c93100ad8c28 | 1294230 | 168192 | 168112 | 251790 | 1116160 | 16908288 | 2101248 |
| attn | b128 a3072 kv3071 | 336acb386b76bf345e4adf3a413e4830 | 2388629 | 214016 | 213904 | 350212 | 2164736 | 12779520 | 3149824 |
| attn | b128 a4096 kv4095 | 18a5f8d36af74e7cfdae162c3d85657e | 2429594 | 254976 | 254896 | 447234 | 2164736 | 16941056 | 4198400 |
| last | T128 | 3aa4aab44071be8cb22388260eee3ea3 | 83942 | 75264 | 75232 | 627273 | – | 14942208 | 1294336 |
| last | T1024 | f12a75c41950c066db4a04cfc79150d1 | 185476 | 110848 | 110688 | 2858471 | 65536 | 17203200 | 10477568 |
| last | T2048 | 66f131ae7ac95ef0d69d2b77debb3e0f | 253967 | 178688 | 178608 | 5510044 | 65536 | 17301504 | 19922944 |
| last | T3072 | adac0d1b949b62e95264bb64c113b605 | 239784 | 164352 | 164272 | 7953113 | 65536 | 17235968 | 284426240 |
| last | T4096 | db5195c87f9acae82776d0bcb38d47cc | 156780 | 137728 | 137568 | 9818342 | 8192 | 17072128 | 11010048 |

## 5. 역할별 입출력 placeholder

공개 placeholder 는 전부 `buffer_type: Host`, `UnlabeledShape`. 장치 쪽 짝은 `Dram`, `DramShape`
(inter_chip `Broadcast × 1`). `signature` null. `copies`: tokenwise `{}`, attention `{k_cache 장치 id: 갱신 id,
v_cache 장치 id: 갱신 id}` (짝이 같은 io block, 예: 3476f596 `{437: 497, 554: 588}`). bf16 = Bfloat16, i32 = RawInt32.

first_tokenwise (입력 9, 출력 4, Copy 13 = htod 9 + dtoh 4)
- 입력: `embedding_table` bf16[151936, 896], `input_ids` i32[T], `norm_weight` bf16[896],
  `attn_Q_proj_weight` bf16[896, 896], `attn_Q_proj_bias` bf16[896], `attn_K_proj_weight` bf16[128, 896],
  `attn_V_proj_weight` bf16[128, 896], `rope_table` bf16[32768, 32, 2, 2], `position_ids` i32[T]
- 출력: `attn_Q` bf16[T, 896], `attn_K` bf16[T, 128], `attn_V` bf16[T, 128], `hidden_states` bf16[T, 896]
- L0 K/V bias 는 입력 목록 밖이고 `weight_block` 상수로 들어간다(6 절).

mid_tokenwise (입력 16, 출력 4, Copy 20)
- 입력: `weighted_v` [T, 896], `attn_O_proj_weight` [896, 896], `hidden_states` [T, 896], `norm_weight` [896],
  `mlp_gate_proj_weight` [4864, 896], `mlp_up_proj_weight` [4864, 896], `mlp_down_proj_weight` [896, 4864],
  `norm_weight` [896], `attn_Q_proj_weight` [896, 896], `attn_Q_proj_bias` [896], `attn_K_proj_weight` [128, 896],
  `attn_K_proj_bias` [128], `attn_V_proj_weight` [128, 896], `attn_V_proj_bias` [128],
  `rope_table` [32768, 32, 2, 2], `position_ids` i32[T] (나머지 bf16)
- 출력: first 와 같은 4 개

last_tokenwise_with_lm_head (입력 9, 출력 1, Copy 10)
- 입력: mid 의 앞 8 개(두 번째 `norm_weight` = `model.norm.weight`), `embedding_table` [151936, 896]
- 출력: `output_logits` bf16[T, 151936]

full_attention prefill, B = 1, q = A (입력 8, 출력 1, Copy 9)
- `attn_Q` [A, 896], `attn_K` [A, 128], `attn_V` [A, 128], `k_scatter_index` i32[1, A],
  `k_cache` bf16[A + 100, 1, 2, 64], `v_scatter_index` i32[1, A], `v_cache` bf16[A + 100, 1, 2, 64],
  `attention_mask` Bool[1, A, A] → `weighted_v` bf16[A, 896]

full_attention decode, B = 128, q = 1 (입력 10, 출력 1, Copy 11)
- `attn_Q` [128, 896], `attn_K` [128, 128], `attn_V` [128, 128], `k_gather_index` i32[128, A − 1],
  `k_cache` [128·A + 100, 1, 2, 64], `v_gather_index` i32[128, A − 1], `v_cache` [128·A + 100, 1, 2, 64],
  `k_scatter_index` i32[128, 1], `v_scatter_index` i32[128, 1], `attention_mask` Bool[128, 1, A]
  → `weighted_v` bf16[128, 896]. 예: A = 1024 에서 k_cache io_block 33580032 B = 131172 × 256.

## 6. weight_block 상수

first_tokenwise 는 L0 `k_proj.bias`, `v_proj.bias`(bf16) 를 FP32 로 넓혀 행마다 복제한다.
K bias 앞 4 값: −8.8125, −3.328125, −6.3125, 0.6171875.
- T128 (131072 B = 256 행 × 512 B): 행 r = [K bias[32c : 32c+32] FP32 128 B][V bias 같은 조각 128 B]
  [선택 비트 128 B][0 × 128 B], c = r >> 6. 선택 비트: q = r >> 2 일 때 u64 0–3 을 256 비트 LE 정수로
  보면 비트 4q 가 1, u64 4–7 은 각각 비트 q 가 1.
- T1024 (262144 B = 256 행 × 1024 B): 행 = [K bias 128 × FP32][V bias 128 × FP32].
- T2048/3072/4096 (327680 B = 256 행 × 1280 B): 행 = [K 512 B][V 512 B][선택 비트 128 B][0 × 128 B].
  선택 비트 내용은 bucket 마다 다르다.
- mid(65536 B), last(65536/8192 B), prefill a3072/a4096(8192 B): 0 이 대부분인 희소 비트 표
  (nonzero u64 256–1280 개, 용도 추정: lane/행 선택 마스크).
- decode attention(591872–2164736 B): 조밀한 구조체 표. u64 의 89–98 % 가 nonzero 값이고 첫 64 B 에
  `0x000055e4030529d0` 같은 호스트 주소 모양 값이 들어 있다(용도 추정: DMA/명령 서술자 틀).
- last T128, prefill a1024/a2048 은 null.

## 7. 레거시 → FXB 변환

```python
import json, sys, zipfile
src, out = sys.argv[1], sys.argv[2]            # model dir, output .fxb
art = json.load(open(f"{src}/artifact.json"))
pipe = art["model"]["pipelines"][0]
stages = sorted(pipe["stages"].items(), key=lambda kv: int(kv[0].split("_")[1]))
kernels, files = {}, {}
for pos, (name, st) in enumerate(stages):
    if st["kind"] == "attention": role = "full_attention"
    elif pos == 0: role = "first_tokenwise"
    elif pos == len(stages) - 1: role = "last_tokenwise_with_lm_head"
    else: role = "mid_tokenwise"
    for key, task in st["tasks"].items():
        if st["kind"] == "attention":
            b, q, a = map(int, key.split(","))
            bucket = {"attention": {"attention_size": a, "batch_size": b, "kv_cache_size": a - q}}
        else:
            bucket = {"tokenwise": {"input_size": int(key)}}
        path = f"edfs/{task['data_blob']}.edf"
        if path not in files:
            files[path] = task["data_blob"] + ".edf"
            kernels.setdefault(role, []).append({"bucket": bucket, "file": path})
hf = art["model"]["model_metadata"]["hf_configs"]
keep = ["hidden_size", "intermediate_size", "max_position_embeddings", "num_attention_heads",
        "num_hidden_layers", "num_key_value_heads", "rms_norm_eps", "rope_parameters",
        "sliding_window", "tie_word_embeddings", "vocab_size"]
model = {"architecture": hf["architectures"][0], "hub_repo_id": art["metadata"]["name"],
         **{k: hf[k] for k in keep}, "rope_theta": hf["rope_parameters"]["rope_theta"]}
manifest = {"format_version": 2, "uuid": sys.argv[3], "created_at": sys.argv[4],
            "versions": {"furiosa_llm": {"version": sys.argv[5], "revision": sys.argv[6]},
                         "furiosa_compiler": {"version": art["metadata"]["furiosa_compiler_version"],
                                              "revision": art["metadata"]["furiosa_compiler_version"]}},
            "model": model,
            "parallel_config": {"tensor_parallel_size": 1, "pipeline_parallel_size": 1},
            "kernels": kernels}
bundle = zipfile.ZipFile(f"{src}/binary_bundle.zip")
with zipfile.ZipFile(out, "w", zipfile.ZIP_STORED) as z:
    for path, data in [*((p, bundle.read(m)) for p, m in files.items()),
                       ("manifest.json", json.dumps(manifest).encode())]:
        with z.open(path, "w") as entry:
            entry.write(data)
```

인자 `… f625b7bb-7cf9-40c0-9140-3377bf32d4cf 2026-09-27T11:49:19.352160Z 2026.4.0b7 cc3d23f` 로 만든
파일은 `/mnt/build/claude-npu/official-v3/official-repack.fxb` 와 kernels, model, EDF 바이트가 같다.
서빙(러너 `/mnt/build/claude-npu/runner/run-claude-qwen-v3-vm.sh`): 모델 디렉터리에
`prepare-v3-model-alias.py <src> <dst> lm_head.weight model.embed_tokens.weight` 로 임베딩 별칭을 더한 뒤
`furiosa-llm serve <dst> --fxb model.fxb --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct
-tp 1 -pp 1 -dp 1 --devices npu:0 --no-enable-jit-compilation`.

## 8. polytime 자체 FXB 와의 차이

자체: `/mnt/build/polytime-npu-work/qwen-serving-aligned/qwen.fxb` (EDF 16, `polytime-000NN.edf`).

| 항목 | 공식 레거시 | 자체 FXB |
|---|---|---|
| 역할 | first, mid, last, full_attention | 같은 넷 + argmax |
| tokenwise T | 128, 1024–4096 | 1, 64, 128 |
| attention | b1 prefill, b128 decode | b1 a64/a128, kv 0 과 A − 1 |
| first 출력 | attn_Q, attn_K, attn_V, hidden_states | query_flat, hidden_states (K/V 는 k_cache/v_cache mutable 입력에 기록) |
| K/V 캐시 | attention 입력 [A+100, 1, 2, 64], `copies` 2 쌍 | tokenwise mutable 입력 [8192, 1, 2, 64], `copies` {} |
| L0 K/V bias | weight_block FP32 상수 | 입력 `attn_K_proj_bias`, `attn_V_proj_bias` |
| placeholder | UnlabeledShape, 이름 호스트·장치 | TaggedShape, 이름 장치 쪽 |
| backtraces | Task 1 항목 | 빈 목록 |
| sram_stack_size | 1.8–29.5 MB | 0 |
