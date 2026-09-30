# FXB 형식

FXB 는 `furiosa-llm serve` 가 읽는 RNGD 실행 묶음이다. ZIP 한 개에 역할별 EDF 와
`manifest.json` 을 담는다. EDF 한 개는 PE 태스크 한 개(PE 이미지 + 텐서 결선 + 상수)다.
PE = EDF. 모델 가중치는 모델 디렉터리의 safetensors 에 두고, 로더가 이름으로 읽어
EDF 입력에 싣는다(로딩 경로는 추정).

기준 파일: GPT_OSS_120B_FXB.md 의 두 공식 FXB, QWEN2_5_0_5B_FXB.md 의 레거시 재포장 FXB.

## 1. ZIP 컨테이너

| 항목 | 값 |
|---|---|
| 압축 | method 0 (STORE) 전용 |
| 항목 순서 | `edfs/*.edf` 전부, 마지막에 `manifest.json` |
| 로컬 헤더 | flag 0, extra 길이 0, 데이터 기술자 미사용, 정렬 패딩 0 |
| 데이터 오프셋 | 헤더 오프셋 + 30 + 이름 길이 (예: `edfs/first_tokenwise_tw1.edf` → 58) |
| 속성(공식) | version made by 10, 시스템 3(Unix), external_attr `0x81a40000` (0644) |
| ZIP 주석 | 길이 0 |
| 큰 파일 | 4 GiB 초과 값은 ZIP64 (polytime 작성기 `contrib/polytime-machine-npu/src/model_binary/mod.rs` 가 0x06064b50/0x07064b50 레코드를 쓴다) |

gpt-oss 2026.4 는 373 항목(EDF 372 + manifest), 2026.3 은 298 항목(EDF 297 + manifest).

## 2. manifest.json (format_version 2)

| 필드 | 형식 | Qwen 재포장 | gpt-oss 2026.4 |
|---|---|---|---|
| `format_version` | 정수 | 2 | 2 |
| `uuid` | UUID 문자열 | f625b7bb-… | a1d68976-… |
| `created_at` | RFC 3339 | 2026-09-27T11:49:19.352160Z | 2026-09-10T02:17:56.214208048+00:00 |
| `versions.furiosa_llm` | `{version, revision}` | 2026.4.0b7 / cc3d23f | 2026.4.0-rc.0 / c03e58497 |
| `versions.furiosa_compiler` | `{version, revision}` | b4e5762f15 / b4e5762f15 | 0.11.0-dev / fc43f6a779 |
| `model` | HF config 부분집합 | Qwen2ForCausalLM 14 키 | GptOssForCausalLM 16 키 |
| `parallel_config` | `{tensor_parallel_size, pipeline_parallel_size}` | 1 / 1 | 32 / 1 |
| `kernels` | `{역할: [{bucket, file}]}` | 4 역할 23 개 | 6 역할 372 개 |
| `extras` | JSON object | `{"wtl":false}`로 분리 Q/K/V 선택 | WTL 기본값 true |

`model` 공통 키: `architecture, hub_repo_id, hidden_size, intermediate_size, max_position_embeddings,
num_attention_heads, num_hidden_layers, num_key_value_heads, rms_norm_eps, sliding_window, vocab_size`.
Qwen 은 `rope_parameters, rope_theta, tie_word_embeddings`, gpt-oss 는 `head_dim, num_local_experts,
num_experts_per_tok, quant_method("mxfp4"), rope_scaling(yarn)` 를 더 싣는다.

역할 이름: dense 는 `first_tokenwise, mid_tokenwise, last_tokenwise_with_lm_head, full_attention`.
MoE 는 `first_tokenwise, mid_tokenwise_moe, last_tokenwise_moe_with_lm_head, full_attention,
sliding_window_attention, random_sample`(2026.4). polytime 자체 FXB 는 `argmax` 역할을 더 쓴다.

bucket 표기
- `{"tokenwise": {"input_size": T}}`: 토큰 T 개를 한 번에 처리한다.
- `{"attention": {"batch_size": B, "attention_size": A, "kv_cache_size": K}}`: 요청 B 개,
  질의 길이 q = A − K. K = 0 은 prefill, K = A − 1 은 decode, 그 사이 값은 chunked prefill.
- `{"sampler": {"input_size": N}}`: 샘플 N 개.

`file` 은 ZIP 안 경로다. gpt-oss 이름은 `edfs/<역할>_tw<T>.edf`, `edfs/<역할>_b<B>_a<A>_kv<K>.edf`, `edfs/random_sample_sampler<N>.edf`; Qwen 재포장은
`edfs/<data_blob 32 hex>.edf`; polytime `edfs/polytime-NNNNN.edf`. 로더는 `file` 문자열로
EDF 를 찾는다(추정: 이름 규칙은 관례). 같은 바이트의 EDF 가 여러 이름으로 들어간다
(gpt-oss 2026.4: 참조 372, 고유 내용 236).

## 3. EDF 프레임

`[u64 LE L][CBOR 본문 L 바이트][0x00 × 16]`, 파일 크기 = 8 + L + 16. 공식 EDF 692 개(gpt-oss 372 + 297,
Qwen 23) 전부 이 틀이고 본문 첫 바이트는 0xa1(원소 1 개 맵)이다.

CBOR 규칙(관측)
- 길이 확정형 항목만 쓴다. 구조체 필드 키는 텍스트, 텐서 id 맵 키는 unsigned 정수.
- enum: unit 변형은 텍스트(`"Host"`), 값을 품은 변형은 키 하나짜리 맵(`{"Npu": {...}}`).
- 빈 선택 값은 CBOR null (`signature`, `weight_block`, `executed_context`).
- 큰 바이트열(`binaries`, `weight_block.block.buffer`)은 major type 2.

## 4. CBOR 최상위: `{"Edf": {...}}`

| 키 | 내용 |
|---|---|
| `nodes` | `{"Copy": …}` 와 `{"Npu": …}` 목록. Qwen 공식: Copy 들 뒤에 Npu 1 개. gpt-oss: Npu 1 개 뒤에 Copy 들 |
| `inputs` | 공개 입력 placeholder id 목록. 호출 인자 순서 |
| `outputs` | 공개 출력 placeholder id 목록 |
| `placeholders` | `{"inner": {id: placeholder}}` |
| `copies` | `{mutable 입력 장치 id: 갱신 텐서 id}`. 두 id 는 `io_block_map` 에서 같은 블록을 가리킨다 (KV 캐시 in-place 갱신). Qwen 공식 attention EDF 8 개와 gpt-oss first/mid 가 k_cache, v_cache 두 쌍을 싣는다 |
| `signature` | null(Qwen 공식) 또는 `{"inputs": [[desc, mutable], …], "outputs": [desc, …]}` |

`desc = {"npu_tensor": DramShape, "intra_chip_size": null, "original_tensor": TaggedShape,
"element_type": …}`. `mutable` 은 true 일 때 장치가 입력을 갱신한다(gpt-oss k_cache/v_cache).

## 5. Copy 노드

`{"input": id, "output": id, "srcs_and_dsts": [칩별 [[src, dst], …]], "is_htod": bool}`
- `is_htod` true: 호스트 placeholder → DRAM placeholder (입력). false: DRAM → 호스트 (출력).
- 조각 `{"axes": [{"tag": "None", "size": n, "stride": s}, …], "base": b}`. 단위는 바이트.
  예: gpt-oss 임베딩 [201088, 2880] bf16 을 칩 4 개로 열 분할하면 src axes
  `[201088 stride 5760][1440 stride 1]`, dst axes `[201088 stride 1440][1440 stride 1]`.

## 6. Npu 노드

`task_binaries_map`
- `binaries`: 모든 PE 이미지를 칩 → 클러스터 순으로 이어 붙인 바이트열. 길이 = `binary_shape` 곱.
- `binary_shape`: `[칩 수, 칩당 클러스터 수, 1, 이미지 크기]`. 이미지 크기는 256 바이트 배수이고
  `actual_binary_size` 뒤를 0 으로 채운다. Qwen `[1,1,1,N]`, gpt-oss `[4,2,1,N]`.
- `binary_info`: `{"chip<c>_cluster<k>": [{"actual_binary_size", "backtraces"}]}`, 키 순서 chip0_cluster0,
  chip0_cluster1, chip1_cluster0 …
- `backtraces`: `{"inner": [항목…], "max_profile_count": {Trace, Warn, Debug, Error, Info}}`.
  항목 = `input_tensors, output_tensors, backtrace_target, executed_context, notes, op_name,
  profile_uid, end_profile_uid, cycle_estimation, profile_level`. `backtrace_target` 는
  `Task | LirInstruction | Synchronization | AsyncLoadStore`. `Task` 항목의 `cycle_estimation` 이
  태스크 전체 추정 사이클이다. Qwen 공식은 `Task` 항목 1 개만 싣는다.
- PE 이미지는 AArch64 기계어이고 오프셋 0 명령은 `b <entry>` 다.
  역어셈블: `aarch64-linux-gnu-objdump -D -b binary -m aarch64 image.bin`.

`task_data`
| 키 | 내용 |
|---|---|
| `inputs`, `outputs` | `[{tensor_index, block_index, offset, size_in_bytes}]`: 장치 인자 |
| `io_blocks` | `[{size, kind, buffer: b""}]`, kind = `NpuDram` 또는 `NpuDramShared`. 칩당 크기 |
| `io_block_map` | `{tensor_id: [block_index, offset, size]}`: 공개 인자 + 내부 별칭 |
| `weight_block` | null 또는 `{block: {size, kind: "NpuDram", buffer}, host_shape, dram_shape}` |
| `dram_stack_blocks` | `[[{size, kind: "NpuDram"}, {tensor_id: offset}], [{size, kind: "NpuDramShared"}, {…}]]` |
| `sram_stack_size` | PE 당 SRAM 스택 바이트 |

`weight_block` 은 컴파일러가 만든 상수다. `host_shape.axes = [chip×C (stride N), inner×N (stride 1)]`,
`dram_shape = {inter_chip_axes: [chip×C], intra_chip_axes: [inner×N]}`, `buffer` 길이 = C × N.
PE 진입 시 X0 가 가리키는 주소 표: 0 번 weight_block, 1 번 예약, 2 번부터 dram_stack_blocks,
그 뒤 io_blocks (polytime 작성기 규약, `contrib/polytime-fxb-compiler/src/edf.rs`).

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

## 8. 레거시 배포 형식과의 대응

| 레거시 (artifact.json v3.0 + binary_bundle.zip) | FXB |
|---|---|
| `binary_bundle.zip` 루트 `<data_blob>.edf` | `edfs/<이름>.edf` (EDF 바이트 동일) |
| `model.pipelines[0].stages.stage_N.tasks[key].data_blob` | `kernels[역할][i].file` |
| stage 위치 + `kind` | 역할 (stage_0 first, attention → full_attention, 끝 stage last, 나머지 mid) |
| tokenwise key `"T"` | `{"tokenwise": {"input_size": T}}` |
| attention key `"B,Q,A"` | `{"attention": {"batch_size": B, "attention_size": A, "kv_cache_size": A-Q}}` |
| `pipeline_metadata_list[0].{tokenwise_buckets, attention_buckets}` | kernels 의 bucket 집합 |
| `model.model_metadata.hf_configs` | `model` |
| `metadata.furiosa_compiler_version` | `versions.furiosa_compiler` |
| `pipelines[0].devices {"0": "npu:0:0-3"}` | `binary_shape` 앞 두 값 + serve 인자 |
| `tasks[].inputs` → `tensors[].value.name` (param_files) | 로더가 역할별 인자 순서로 가중치를 채움 (추정) |

변환 스크립트는 QWEN2_5_0_5B_FXB.md 7 절에 둔다.

## 9. 읽기 코드

```python
import json, struct, sys, zipfile

class Cbor:
    def __init__(self, data): self.d, self.i = memoryview(data), 0
    def take(self, n):
        s = self.d[self.i:self.i + n]; self.i += n; return s
    def arg(self, v):
        return v if v < 24 else int.from_bytes(self.take(1 << (v - 24)), "big")
    def item(self):
        b = self.take(1)[0]; major, v = b >> 5, b & 31
        if major == 7:
            if v in (20, 21): return v == 21
            if v in (22, 23): return None
            fmt = {25: ">e", 26: ">f", 27: ">d"}[v]
            return struct.unpack(fmt, self.take(struct.calcsize(fmt)))[0]
        n = self.arg(v)
        if major == 0: return n
        if major == 1: return -1 - n
        if major == 2: return bytes(self.take(n))
        if major == 3: return str(self.take(n), "utf8")
        if major == 4: return [self.item() for _ in range(n)]
        if major == 5: return {self.item(): self.item() for _ in range(n)}
        return ("tag", n, self.item())

def read_edf(raw):
    length = int.from_bytes(raw[:8], "little")
    return Cbor(raw[8:8 + length]).item()["Edf"]

fxb = zipfile.ZipFile(sys.argv[1])
manifest = json.loads(fxb.read("manifest.json"))
for role, variants in manifest["kernels"].items():
    for v in variants:
        edf = read_edf(fxb.read(v["file"]))
        npu = next(n["Npu"] for n in edf["nodes"] if "Npu" in n)
        info = npu["task_binaries_map"]["binary_info"]
        task = [b["cycle_estimation"] for b in info["chip0_cluster0"][0]["backtraces"]["inner"]
                if b["backtrace_target"] == "Task"]
        print(role, json.dumps(v["bucket"]), v["file"],
              npu["task_binaries_map"]["binary_shape"], task,
              len(edf["inputs"]), len(edf["outputs"]))
```

PE 이미지 추출: `npu["task_binaries_map"]["binaries"]` 를 `binary_shape[-1]` 단위로 자르고,
각 조각의 앞 `actual_binary_size` 바이트를 쓴다.
