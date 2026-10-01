# 단일 PolyASM의 Gateway·NPU 결합

`wasm-direct gateway`는 HTTP PolyASM의 직접 호출에 붙은 NPU 요청을 읽는다. HTTP 처리·tokenizer·모델 함수는 같은 source의 함수이고 CPU에서도 같은 인자·배열·연산을 쓴다.

```rust
marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
```

| 객체 | 소유 내용 |
|---|---|
| `HintedDeployment` | 힌트 callee 역할, 모델 디렉터리, layout, 호출 계약([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)) |
| `PreparedOffloads` | 호출 위치, EDF·FXB stage |
| `DeviceClaim`·`RngdSession` | PCI 함수, 자체 모듈, chip fd, HBM([DEVICE_CLAIM.md](DEVICE_CLAIM.md)) |
| `ResidentProgram` | 상주 EDF 프로그램·상수·stack·I/O tensor |
| `Execution`·`CallContext` | 호출 계약, bucket 계획, host 가시성 |
| `OffloadModule` | AOT binding과 context |

## 시작

`offload.rs::open` → `cache::prepare_hinted`(FXB 캐시 또는 `compile.rs::prepare_hinted_offloads`) → `claim_sessions`(가장 작은 EDF의 chip·cluster 요청) → PE bootstrap·`start_pe` → `ResidentProgram::load`(stage ordinal의 task ID `ordinal+1`) → `admission::admit`([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md)). `lane.rs`는 binding을 AOT에 넘기고 준비 실패에서 CPU image를 낸다.

## 호출

AOT entry `entry(file,memory,context)`의 `file[0]`은 guest word 배열 주소다([LLVM_ABI.md](LLVM_ABI.md)). `execute`는 word의 bucket 기호로 실제 포트 형상을 만들고, 실제 차원이 bucket 이내인 EDF 중 입력·출력 byte 합이 가장 작은 EDF를 고른다. 계획 map의 키는 pointer word를 0으로 정규화한 word 배열이고 상한은 256개다. 계약 밖의 호출은 `Outcome::Declined`로 CPU 본문을 실행한다.

## Host 가시성

`lane.rs`는 `open(..., true)`로 출력을 장치에 둔다. `DirtyOutput`이 guest 주소·dirty 범위·행 폭을 보관하고, AOT의 load·store·memory 연산은 page map의 카운터로 host 접근 게이트(`resident_host_access`)를 호출한다. 게이트는 접근 범위와 dirty 행의 교집합만 `download_output_range`로 읽는다. 같은 주소의 다음 장치 입력은 `TensorLayout::covers_prefix`와 generation이 맞을 때 `DeviceResident`로 연결된다. CPU가 읽는 I32 index, 입력·출력 block 공유, 다른 물리 배치는 guest 값을 거친다. 호출이 mutable 입력(KV cache)에 쓴 행은 `DirtyOutput{input:true}`로 장치 할당에 남고, 같은 layout의 다음 호출은 `DeviceResidentMutable`로 읽으며(`can_reuse_mutable_input`, `input_layouts_agree`), guest 접근과 다른 layout은 `download_input_range`로 행을 받는다.

## 실행

```sh
cargo build -p wasm-direct --release --no-default-features \
  --features npu,bench-http,tracing,wasm-direct-dylib-polytime/llvm
target/release/wasm-direct gateway --polytime-mode aot --polytime-emitter llvm \
  --watcher-dir "$RNGD_SERVE" --addr 0.0.0.0:8000 --max-local-threads 1
```

자체 모듈 `furiosa_rngd.ko`는 실행 파일 옆에 둔다.
