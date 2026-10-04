# PolyASM 호출과 라이선스 PE 객체 연결

이 경로는 일반 Rust 함수의 PolyASM 호출 그래프를 명시적 PE 객체와 결합한다. `contrib/polytime-fxb-compiler/src/source.rs`가 함수 구조를 대응시키고, `pe_object.rs`가 EDF 공개 포트를 구성한다. PE 명령어·상수·전용 메모리 배치는 모델의 Apache-2.0 EDF 객체가 공급한다. 자체 compiler는 source 호출, stage·bucket, 공개 포트, manifest, FXB ZIP을 만든다.

| 구성 요소 | 소스 |
|---|---|
| 일반 함수 | `examples/ai-inference/qwen2.5-0.5b/guest/src/serving.rs` |
| 호출 위치의 NPU 요청 | `examples/ai-inference/qwen2.5-0.5b/serving/src/lib.rs::invoke` |
| 함수 대응·폐포 | `contrib/polytime-fxb-compiler/src/source.rs` |
| 공개 포트·PE 객체 | `contrib/polytime-fxb-compiler/src/{descriptor,pe_object}.rs` |
| EDF와 artifact 작성 | `model_binary.rs`, `artifact_export.rs` |
| 객체 라이선스 | 모델 디렉터리 `LICENSE` |

## Deployment 입력

배포 JSON의 상대 경로는 JSON의 부모 디렉터리를 기준으로 해석한다. 모델 디렉터리는 config, artifact, checkpoint, tokenizer, 라이선스를 제공한다.

| 필드 | 연결 대상 |
|---|---|
| `pe_object_link.source_polyasm` | 함수 본문 대응에 쓰는 일반 PolyASM 라이브러리 |
| `pe_object_link.license_file` | Apache-2.0 라이선스 본문 |
| `artifact.template` | `"native"`: kernelwise 구성으로 artifact graph 작성 ([KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)) |
| `stages[].entry` | 입력 root의 힌트 호출 선택자(`{"case":k}`·`{"call":n}`); 라이브러리 root는 closure가 명령 단위로 대응하는 record |
| `stages[].role/bucket` | scheduler kernel 종류와 형상 |
| `stages[]` 원형 EDF 키 | 공개 포트 원형 EDF 경로; 키 이름은 `descriptor.rs::DescriptorLowering::read` |
| `stages[].pe_object` | 장치 명령·상수·Copy·private binding의 EDF |
| `stages[].artifact_blob` | pipeline `data_blob` 식별자 |
| `stages[].inputs/outputs` | 공개 포트 순서·형상·dtype·mutable |
| `stages[].arguments` | 일반 함수의 64비트 word 배열 |
| `stages[].source_conditions` | 스칼라·차원·I32 index 조건 |
| `stages[].scratch_bytes` | 함수 작업 공간 크기 |

포트 항목의 원형 포트 ordinal 키(`DescriptorLowering::read`) 값 4와 `"mutable":true`는 원형 공개 입력 4의 형상·dtype과 쓰기 속성을 연결한다. `object_port`의 기본값은 같은 ordinal이며 중복된 공개 이름도 ordinal로 구별한다. `arguments`는 `{"input":i}`, `{"output":i}`, `{"scratch":byte}`, `{"constant_tensor":"name"}`, 정수 word, `{"f32":x}`를 담는다. 포트·상수·word의 원형 해석은 [COMPILER_INDEX.md](COMPILER_INDEX.md)의 EDF·FXB 문서에 있다.

## Qwen stage와 EDF 구성

| 함수 | 공개 입력/출력 | word 수 | bucket |
|---|---:|---:|---|
| `first_tokenwise_separate` | 9/4 | 23 | T=128,1024,2048,3072,4096 |
| `mid_tokenwise_separate` | 16/4 | 31 | 같은 T 집합 |
| `last_tokenwise_separate` | 9/1 | 20 | 같은 T 집합 |
| `prefill_attention` | 8/1 | 17 | B=1; A=1024,2048,3072,4096 |
| `decode_attention` | 10/1 | 19 | B=128; 같은 A 집합 |

세 tokenwise 함수의 15개 bucket과 두 attention 함수의 8개 bucket은 23개 EDF 객체를 사용한다. Pipeline의 여러 호출은 같은 bucket 객체를 공유한다. Attention 공개 입력 4·6은 K/V cache이며 mutable 쓰기 권한을 갖는다.

`PeObject::read`는 EDF CBOR와 byte arena의 file span을 읽는다. `PeObject::link`는 공개 입력·출력 tensor ID 배열, host signature, 공개·장치 placeholder 이름을 stage 포트에 연결한다. 객체의 실행 node, 물리 Copy fragment, 상수, stack, private task binding과 PE 명령어는 객체의 값을 유지한다. Public ordinal은 private task ordinal과 독립적이다. Private argv는 예약 네 word와 `32+8i` byte 위치의 입력 주소를 사용한다.

Manifest `extras.polytime_pe_object_link`는 root 이름·record, 호출 그래프, word·포트·조건, 라이브러리 경로와 라이선스 식별자를 보관한다. Source 구조 대응의 세부 대상은 [COMPILER_INDEX.md](COMPILER_INDEX.md)의 PolyASM 호출 문서에 있다.

## 컴파일·서빙 명령

`RNGD_WORK/layout.json`은 위 stage와 `artifact_blob`을, `loader.json`은 모델 identity를 담는다. `RNGD_MODEL`은 공식 모델 디렉터리다. 명령의 작업 디렉터리는 저장소 루트다.

```sh
rg -n 'get\("[a-z_]+"\)' contrib/polytime-fxb-compiler/src/descriptor.rs
RNGD_WORK=/mnt/build/rngd-compile
RNGD_MODEL=/mnt/build/models/furiosa-ai/Qwen2.5-0.5B-Instruct
cargo build --release --offline -p polytime-frontend-llvm --bin polyasm-llvm-emit -p polytime-fxb-compiler --bin polytime-fxb
CARGO_TARGET_DIR="$RNGD_WORK/poly-target" \
CARGO_TARGET_POLYASM64_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=llvm \
POLYASM_LLVM_EMITTER="$PWD/target/release/polyasm-llvm-emit" \
cargo +polyasm-stage1-current build -Zbuild-std=core,alloc --offline \
  -p qwen2-5-0-5b-serving --target polyasm64-unknown-unknown --profile nostd
target/release/polytime-fxb compile \
  --polyasm "$RNGD_WORK/poly-target/polyasm64-unknown-unknown/nostd/qwen2_5_0_5b_serving.poly" \
  --model "$RNGD_MODEL" --layout "$RNGD_WORK/layout.json" \
  --loader-identity "$RNGD_WORK/loader.json" \
  --output "$RNGD_WORK/model.fxb" --export-model "$RNGD_WORK/model"
furiosa-llm serve "$RNGD_WORK/model" \
  --served-model-name furiosa-ai/Qwen2.5-0.5B-Instruct \
  --host 0.0.0.0 --port 8000 -tp 1 -pp 1 -dp 1 \
  --devices npu:0:0-3 --no-enable-jit-compilation
```

자체 FXB의 EDF payload와 artifact `binary_bundle.zip`의 EDF payload는 같은 stage를 표현한다. Artifact member 이름은 각 stage의 `artifact_blob`이다. `artifact.json`의 kernelwise pipeline·checkpoint 연결은 [KERNELWISE_SERVE.md](KERNELWISE_SERVE.md)를 따른다.
