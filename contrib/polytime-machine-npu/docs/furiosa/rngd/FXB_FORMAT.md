# FXB 형식

FXB는 `manifest.json`과 역할별 EDF를 담는 ZIP 컨테이너다. EDF 한 개는 PE 기계어,
태스크 인자, 메모리 블록, 공개 텐서 결선을 담는다. PE = EDF. GPT 공급 파일은 FXB이며,
Qwen 공급 파일은 `artifact.json`과 `binary_bundle.zip`으로 같은 EDF를 지정한다.
모델별 파일명과 포트는 [Qwen 구조](QWEN2_5_0_5B_FXB.md),
[GPT 구조](GPT_OSS_120B_FXB.md)에 둔다. 작성 코드는

## 1. ZIP 컨테이너

| 항목          | 값                                                                                                                                                  |
| ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------- |
| 압축 방식     | 로컬 헤더+8의 method `0` = STORE                                                                                                                    |
| 로컬 헤더     | signature `0x04034b50`, 길이 30B, flags `0`, method `0`, CRC32 `+14`, 압축/원본 크기 `+18/+22`, 이름 길이 `+26`, extra 길이 `+28`                   |
| 데이터 offset | 로컬 헤더 주소 + 30 + 이름 길이 + extra 길이. 일반 항목의 extra 길이 0; 크기 4GiB 이상 항목은 ZIP64 extra 20B                                       |
| 중앙 디렉터리 | signature `0x02014b50`, 고정 46B + 이름 + ZIP64 extra; 원본·압축 크기 `+24/+20`, 로컬 헤더 주소 `+42`, Unix regular file `external_attr=0x81a40000` |
| EOCD 레코드   | signature `0x06054b50`, 길이 22B; 항목 수 `+8/+10`, 중앙 디렉터리 크기 `+12`, offset `+16`, 주석 길이 0                                             |
| ZIP64         | 4GiB 크기·주소 또는 65535개 이상 항목: `0x06064b50` 56B, locator `0x07064b50` 20B; 32비트 한계 필드는 최대값으로 채움                               |
| 항목 이름     | FXB `edfs/<name>.edf` 및 `manifest.json`; Qwen bundle `<data_blob>.edf`                                                                             |

GPT 공급 FXB의 역할별 EDF 수는 RC0 묶음 372개, RC5 묶음 297개다([GPT 구조](GPT_OSS_120B_FXB.md) §1). Qwen 공급 bundle의 EDF 수는 23개다.

## 2. manifest.json (format_version 2)

| 필드                                                | 형식과 의미                                                                       |
| --------------------------------------------------- | --------------------------------------------------------------------------------- |
| `format_version`                                    | 정수 `2`; manifest 구조 선택자                                                    |
| `uuid`                                              | 모델 묶음 식별 문자열                                                             |
| `created_at`                                        | 아카이브 메타데이터 문자열                                                        |
| `versions.furiosa_llm`, `versions.furiosa_compiler` | 각각 `{version, revision}`; 로더 및 컴파일 산출물 식별                            |
| `model`                                             | `architecture`, `hub_repo_id`, 모델 차원·RoPE·양자화 설정의 JSON 객체             |
| `parallel_config`                                   | `{tensor_parallel_size, pipeline_parallel_size}`; GPT 공급 파일은 `{32,1}`        |
| `kernels`                                           | `{역할: [{bucket, file}, …]}`; bucket이 실행 형상을 고르고 file이 ZIP 항목을 고름 |
| `extras`                                            | 공급 GPT manifest 키 집합 밖의 확장 객체; 자체 작성기는 빈 객체도 직렬화          |

`model` 공통 키: `architecture, hub_repo_id, hidden_size, intermediate_size, max_position_embeddings,
num_attention_heads, num_hidden_layers, num_key_value_heads, rms_norm_eps, sliding_window, vocab_size`.
Qwen 은 `rope_parameters, rope_theta, tie_word_embeddings`, gpt-oss 는 `head_dim, num_local_experts,
num_experts_per_tok, quant_method("mxfp4"), rope_scaling(yarn)` 를 더 싣는다.

역할 이름: dense는 `first_tokenwise, mid_tokenwise, last_tokenwise_with_lm_head,
full_attention`; GPT MoE는 `first_tokenwise, mid_tokenwise_moe,
last_tokenwise_moe_with_lm_head, full_attention, sliding_window_attention` 및
RC0 공급 파일의 `random_sample`이다.

bucket 표기
- `{"tokenwise": {"input_size": T}}`: 입력 토큰 축 T.
- `{"attention": {"batch_size": B, "attention_size": A, "kv_cache_size": K}}`: 요청 B 개,
  질의 길이 q = A − K. K = 0 은 prefill, K = A − 1 은 decode, 그 사이 값은 chunked prefill.
- `{"sampler": {"input_size": N}}`: 출력 샘플 축 N.

`file`은 ZIP 내부 경로다. GPT 공급 이름은 `edfs/<역할>_tw<T>.edf`,
`edfs/<역할>_b<B>_a<A>_kv<K>.edf`, `edfs/random_sample_sampler<N>.edf`다.
Qwen artifact는 각 `tasks[key].data_blob`으로 루트 `<data_blob>.edf` 항목을 지정한다.
이름 패턴보다 manifest의 `file` 및 artifact의 `data_blob` 참조가 EDF 선택의 기준이다.

## 3. EDF 프레임

`[u64 LE L][CBOR 본문 L 바이트][0x00 × 16]`, 파일 크기 `8+L+16`.
Qwen first T128의 0–7B는 `c6 f3 02 00 00 00 00 00`(L=193478), 8B는
`a1`(원소 한 개의 CBOR map)이다. GPT first T1의 0–7B는
`61 f6 10 00 00 00 00 00`(L=1111649), 8B도 `a1`이다.

CBOR 규칙
- 길이 확정형 항목만 쓴다. 구조체 필드 키는 텍스트, 텐서 id 맵 키는 unsigned 정수.
- enum: unit 변형은 텍스트(`"Host"`), 값을 품은 변형은 키 하나짜리 맵(`{"Npu": {...}}`).
- 빈 선택 값은 CBOR null (`signature`, `weight_block`, `executed_context`).
- 큰 바이트열(`binaries`, `weight_block.block.buffer`)은 major type 2.

## 4. CBOR 최상위: `{"Edf": {...}}`

| 키             | 내용                                                                                                                                                                                                   |
| -------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `nodes`        | `{"Copy": …}` 와 `{"Npu": …}` 목록. Qwen 배열은 `[Copy…,Npu]`, gpt-oss 배열은 `[Npu,Copy…]` 배치                                                                                                       |
| `inputs`       | 공개 입력 placeholder id 목록. 호출 인자 순서                                                                                                                                                          |
| `outputs`      | 공개 출력 placeholder id 목록                                                                                                                                                                          |
| `placeholders` | `{"inner": {id: placeholder}}`                                                                                                                                                                         |
| `copies`       | `{mutable 입력 장치 id: 갱신 텐서 id}`. 두 id 는 `io_block_map` 에서 같은 블록을 가리킨다 (KV 캐시 in-place 갱신). Qwen 공식 attention EDF 8 개와 gpt-oss first/mid 가 k_cache, v_cache 두 쌍을 싣는다 |
| `signature`    | null(Qwen 공식) 또는 `{"inputs": [[desc, mutable], …], "outputs": [desc, …]}`                                                                                                                          |

`desc = {"npu_tensor": DramShape, "intra_chip_size": null, "original_tensor": TaggedShape,
"element_type": …}`. `mutable` 이 true 이면 장치가 입력을 갱신한다(gpt-oss k_cache/v_cache).

## 5. Copy 노드

`{"input": id, "output": id, "srcs_and_dsts": [칩별 [[src, dst], …]], "is_htod": bool}`
- `is_htod` true: 호스트 placeholder → DRAM placeholder (입력). false: DRAM → 호스트 (출력).
- 조각 `{"axes": [{"tag": "None", "size": n, "stride": s}, …], "base": b}`. Copy 조각의 `size`, `stride`, `base`는 바이트 좌표다.
  예: gpt-oss 임베딩 [201088, 2880] bf16 을 칩 4 개로 열 분할하면 src axes
  `[201088 stride 5760][1440 stride 1]`, dst axes `[201088 stride 1440][1440 stride 1]`.

## 6. Npu 노드

`task_binaries_map`
- `binaries`: 모든 PE 이미지를 칩 → 클러스터 순으로 이어 붙인 바이트열. 길이 = `binary_shape` 곱.
- `binary_shape`: `[칩 수, 칩당 클러스터 수, 1, 이미지 크기]`. 이미지 크기는 256 바이트 배수이고
  구간 `[actual_binary_size,N)`의 값은 0이다. Qwen `[1,1,1,N]`, gpt-oss `[4,2,1,N]`.
- `binary_info`: `{"chip<c>_cluster<k>": [{"actual_binary_size", "backtraces"}]}`, 키 순서 chip0_cluster0,
  chip0_cluster1, chip1_cluster0 …
- `backtraces`: `{"inner": [항목…], "max_profile_count": {Trace, Warn, Debug, Error, Info}}`.
  항목 = `input_tensors, output_tensors, backtrace_target, executed_context, notes, op_name,
  profile_uid, end_profile_uid, cycle_estimation, profile_level`. `backtrace_target` 는
  `Task | LirInstruction | Synchronization | AsyncLoadStore`. `Task` 항목의 `cycle_estimation`은
  태스크 전체 cycle 예측값이다. Qwen 공식은 `Task` 항목 1 개만 싣는다.
- PE 이미지는 AArch64 기계어다. 0번 명령 `b <entry>`가 body 시작점으로 분기한다.

`task_data`
| 키                  | 내용                                                                                     |
| ------------------- | ---------------------------------------------------------------------------------------- |
| `inputs`, `outputs` | `[{tensor_index, block_index, offset, size_in_bytes}]`: 장치 인자                        |
| `io_blocks`         | `[{size, kind, buffer: b""}]`, kind = `NpuDram` 또는 `NpuDramShared`. 칩당 크기          |
| `io_block_map`      | `{tensor_id: [block_index, offset, size]}`: 공개 인자 + 내부 별칭                        |
| `weight_block`      | null 또는 `{block: {size, kind: "NpuDram", buffer}, host_shape, dram_shape}`             |
| `dram_stack_blocks` | `[[{size, kind: "NpuDram"}, {tensor_id: offset}], [{size, kind: "NpuDramShared"}, {…}]]` |
| `sram_stack_size`   | PE 당 SRAM 스택 바이트                                                                   |

`weight_block`은 EDF 내장 상수 영역이다. `host_shape`와 `dram_shape`는 각각 호스트와
칩별 DRAM 좌표를 지정한다. `buffer` 길이는 `block.size`와 연결된다.
PE의 X0 주소 표는 `[0]` weight block, `[1]` 예약, `[2,2+stack_count)` DRAM stack,
`[2+stack_count,2+stack_count+io_count)` I/O block이다. `tensor_index`와
`io_block_map`이 public placeholder를 실제 block 주소에 연결한다.

## 7. placeholder

`{shape, element_type, buffer, buffer_type, name, source, metadata}`
- `shape` 변형
  - `{"UnlabeledShape": {"inner": {"sizes": [..]}}}` (Qwen 호스트)
  - `{"TaggedShape": {"inner": {"inner": [{"tag": {"LabelStride": {"label": {"inner": "0"}, "stride": 1}}, "size": n}]}}}`
  - `{"DramShape": {"inner": {"inter_chip_axes": {"inner": [{tag, size}]}, "intra_chip_axes": {"axes": [{tag, size, stride}], "offset": 0}}}}`
  - inter_chip tag `"Broadcast"` = 모든 칩에 복제, `LabelStride` label `"k"` = k 번 축을 칩 수로 나눔.
- `element_type`: `Bfloat16, Float32, RawInt32, RawUint8, Bool`.
- `buffer`: 빈 bytes. `buffer_type`: `Host | Dram | Unknown`.
- `name`: Qwen 공식은 호스트·장치 양쪽에 이름을 둔다. gpt-oss 는 장치(`Dram`) 쪽에 이름을 두고
  호스트 쪽은 `""` 이다. 공개 id → Copy → 장치 id 로 이름을 찾는다.
- `source`: `{"Some": {"tensor_uids": [{"PyTorch": {"node", "index"}}]}}` 또는 `"Unknown"`.
- `metadata`: `[]` 또는 `[{"ScopeId": n}, {칩 분할 문맥}, {"OriginalShape": …}]`.

## 8. artifact.json 배포 형식과의 대응

| artifact.json v3.0 + binary_bundle.zip                             | FXB                                                                           |
| ------------------------------------------------------------------ | ----------------------------------------------------------------------------- |
| `binary_bundle.zip` 루트 `<data_blob>.edf`                         | `edfs/<이름>.edf` (EDF 바이트 동일)                                           |
| `model.pipelines[0].stages.stage_N.tasks[key].data_blob`           | `kernels[역할][i].file`                                                       |
| stage 위치 + `kind`                                                | 역할: stage_0 first, attention → full_attention, stage_48 last, 나머지 mid    |
| tokenwise key `"T"`                                                | `{"tokenwise": {"input_size": T}}`                                            |
| attention key `"B,Q,A"`                                            | `{"attention": {"batch_size": B, "attention_size": A, "kv_cache_size": A-Q}}` |
| `pipeline_metadata_list[0].{tokenwise_buckets, attention_buckets}` | kernels 의 bucket 집합                                                        |
| `model.model_metadata.hf_configs`                                  | `model`                                                                       |
| `metadata.furiosa_compiler_version`                                | `versions.furiosa_compiler`                                                   |
| `pipelines[0].devices {"0": "npu:0:0-3"}`                          | `binary_shape` 앞 두 값 + serve 인자                                          |

## 9. 바이트 접근 절차

```sh
unzip -p MODEL.fxb manifest.json | jq '.format_version,.kernels,.parallel_config'
unzip -p MODEL.fxb edfs/first_tokenwise_tw1.edf | od -Ax -tx1 -N 32
unzip -p /mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct/binary_bundle.zip 7482236ed330efa3c9df12377cc7f3a5.edf | od -Ax -tx1 -N 32
```

EDF 0–7B를 LE u64 `L`로 해석하고 8..`8+L`을 CBOR로 읽는다. 최상위 `Edf`
map에서 `nodes[*].Npu.task_binaries_map`을 고른다. `binaries`를
`binary_shape[3]` 바이트씩 칩·클러스터 순으로 나누고 각 조각의
`binary_info.chip<c>_cluster<k>[0].actual_binary_size` 바이트를 AArch64 입력으로 읽는다.
typed block·port 구조로 읽는다.
