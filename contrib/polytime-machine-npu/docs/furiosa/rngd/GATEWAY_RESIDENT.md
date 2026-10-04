# 단일 PolyASM의 Gateway·NPU 결합

`wasm-direct gateway`는 HTTP PolyASM의 직접 호출에 붙은 NPU 요청을 읽는다. HTTP 처리·tokenizer·모델 함수는 같은 source의 함수이고 CPU에서도 같은 인자·배열·연산을 쓴다.

```rust
marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
```

| 객체 | 소유 내용 |
|---|---|
| `Tracer`·`StagePlan` | 인자 word 분류, bucket별 port·stage([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)) |
| `PreparedOffloads` | 호출 위치, EDF·FXB stage |
| `DeviceClaim`·`RngdSession` | PCI 함수, 자체 모듈, chip fd, HBM([DEVICE_CLAIM.md](DEVICE_CLAIM.md)) |
| `ResidentProgram` | 상주 EDF 프로그램·상수·stack·I/O tensor |
| `Execution`·`CallContext` | 관측·배치 단계, bucket plan, host 가시성 |
| `OffloadModule` | AOT binding과 context |

## 시작

`offload.rs::open`이 힌트 호출 위치마다 binding을 만들고 `lane.rs`가 AOT에 넘긴다. warm-up 호출은 관측 단계를 거쳐 CPU 본문을 실행하고, 힌트 호출을 거친 첫 work 응답이 배치 thread를 연다: `StagePlan::derive` → `cache::prepare_stages` → `claim_sessions`(가장 작은 EDF의 chip·cluster 요청) → PE bootstrap·`start_pe` → `ResidentProgram::load` → `admission::admit`([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md)) → 서빙. 로그 `Polytime NPU deployment serves N buckets`가 서빙 시작이다.

## 호출

AOT entry `entry(file,memory,context)`의 `file[0]`은 guest word 배열 주소다([LLVM_ABI.md](LLVM_ABI.md)). `execute`는 즉시값 word의 key와 runtime word의 class로 plan과 stage를 고른다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). 표 밖의 호출은 `Outcome::Declined`로 CPU 본문을 실행한다. 단일 chip에서 task 하나인 장치 호출은 padding clear와 함께 `RngdSession::queue_task`의 줄에 들어가고, PE가 idle 상태이면 줄 전체가 RUN_BATCH 요청 하나로 나간다. 응답 work마다 `place_programs`가 많이 실행된 program을 PE cache에 둔다([PE_FRAME_CACHE.md](PE_FRAME_CACHE.md)). 16 KiB 이상 D2H는 staging page를 거친다([PDMA_HOST_STAGING.md](PDMA_HOST_STAGING.md)).

## Host 가시성

`lane.rs`는 `open(..., true)`로 출력을 장치에 둔다. 같은 주소를 입력으로 받는 장치 호출은 `TensorLayout::covers_prefix`와 generation이 맞으면 `DeviceResident`로 연결되고, guest 접근·heap 해제·host 연산이 닿는 범위만 돌아온다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)).

## 실행

```sh
cargo build -p wasm-direct --release --no-default-features \
  --features npu,bench-http,tracing,wasm-direct-dylib-polytime/llvm
target/release/wasm-direct gateway --polytime-mode aot --polytime-emitter llvm \
  --watcher-dir "$RNGD_SERVE" --addr 0.0.0.0:8000 --max-local-threads 1
```

자체 모듈 `furiosa_rngd.ko`는 실행 파일 옆에 둔다.
