# 단일 PolyASM의 Gateway·NPU 결합

`wasm-direct gateway`는 HTTP PolyASM의 직접 호출에 붙은 NPU 요청을 읽는다. HTTP 처리·tokenizer·모델 함수는 같은 source의 함수이고 CPU에서도 같은 인자·배열·연산을 쓴다.

```rust
marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
```

| 객체                      | 소유 내용                                                                         |
| ------------------------- | --------------------------------------------------------------------------------- |
| `Tracer`·`StagePlan`      | 인자 word 분류, bucket별 port·stage([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)) |
| `PreparedOffloads`        | 호출 위치, EDF·FXB stage                                                          |
| held group·`RngdSession`  | PCI 함수, 자체 모듈, chip fd, HBM([DEVICE_CLAIM.md](DEVICE_CLAIM.md))             |
| `ResidentProgram`         | 상주 EDF 프로그램·상수·stack·I/O tensor                                           |
| `Execution`·`CallContext` | 관측·배치 단계, bucket plan, host 가시성                                          |
| `OffloadModule`           | AOT binding과 context                                                             |

## 시작

`offload.rs::open`이 힌트 호출 위치마다 binding을 만들고 `lane.rs`가 AOT에 넘긴다. warm-up 호출은 관측 단계를 거쳐 CPU 본문을 실행하고, 힌트 호출을 거친 첫 work 응답이 배치 thread를 연다: `StagePlan::derive` → `cache::prepare_stages` → `deploy::deploy`(가장 작은 EDF의 chip·cluster shape로 plan·deploy, [DEVICE_CLAIM](DEVICE_CLAIM.md)) → PE bootstrap·`start_pe` → `ResidentProgram::load` → `admission::admit`([GATEWAY_ADMISSION.md](GATEWAY_ADMISSION.md)) → 서빙. 로그 `Polytime NPU deployment serves N buckets`가 서빙 시작이다.

## 지연 상주

`--polytime-lazy=true`는 장치 출력과 장치가 쓴 mutable 입력을 guest 접근까지 카드에 둔다. Llama-3.1-8B-Instruct-v2026.3(goal 2, 카드 하나, 요청 4개)에서 호출마다 input loop은 25-76 µs, output은 27-33 µs다(끄면 prompt 8에서 88·245 µs, prompt 128에서 531·1251 µs). ITL은 prompt 8에서 15.70 ms(끄면 15.76), prompt 128에서 16.47 ms(끄면 18.75)다. 앞 요청 뒤의 첫 token마다 TTFT가 prompt 8에서 3-4 ms, prompt 128에서 2-4 ms 늘어난다(첫 요청은 그대로다). 작업 응답 때 장치 byte를 모두 내려받아도, 봉인한 입력을 응답 때 모두 열어도 그 비용은 그대로이고, prefill 호출은 0.2 ms 길다: 비용은 장치 호출과 장치 보유 byte 밖, 요청 사이의 host 상태에 있다.

## 호출

AOT entry `entry(file,memory,context)`의 `file[0]`은 guest word 배열 주소다([LLVM_ABI.md](LLVM_ABI.md)). `execute`는 즉시값 word의 key와 runtime word의 class로 plan과 stage를 고른다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). 표 밖의 호출은 `Outcome::Declined`로 CPU 본문을 실행한다. 단일 chip에서 task 하나인 장치 호출은 padding clear와 함께 `RngdSession::queue_task`의 줄에 들어가고, PE가 idle 상태이면 줄 전체가 RUN_BATCH 요청 하나로 나간다. 응답 work마다 `place_programs`가 많이 실행된 program을 PE cache에 둔다([PE_FRAME_CACHE.md](PE_FRAME_CACHE.md)). 16 KiB 이상 D2H는 staging page를 거친다([PDMA_HOST_STAGING.md](PDMA_HOST_STAGING.md)).

## Host 가시성

`lane.rs`는 `open(..., true)`로 출력을 장치에 둔다. 같은 주소를 입력으로 받는 장치 호출은 `TensorLayout::covers_prefix`와 generation이 맞으면 `DeviceResident`로 연결되고, guest 접근·heap 해제·host 연산이 닿는 범위만 돌아온다([GATEWAY_HOST_VISIBILITY.md](GATEWAY_HOST_VISIBILITY.md)).

## 장치에 남는 출력의 재사용

| 규칙                                                                                                                                                                                                                                                         | 코드                               |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------- |
| 입력 범위 전체를 한 출력 record가 담으면 그 장치 tensor를 그대로 읽는다; 64 KiB 이상 fresh 출력은 guest page를 혼자 차지해(`POLYTIME_OWN_PAGES`) 그 record가 한 조각으로 남는다. 조각난 record를 만나는 입력은 그 조각들을 host로 내린 뒤 host 사본을 올린다 | `offload.rs::execute_with`         |
| stage가 처음부터 끝까지 쓰는 fresh 출력(trace의 `written`이 `[0, capacity]`)은 새 장치 할당의 zero clear를 건너뛴다                                                                                                                                          | `mark_whole_output`, `resident.rs` |
| sealed page가 seal을 잃을 때마다 범위와 epoch를 lock-free log(`SealLog`, 256개)에 남긴다; 감시하는 입력의 epoch 이후 손실이 모두 log에 있고 그 page 밖이면 page 표 scan을 건너뛰고 unwritten으로 판정한다                                                    | `offload.rs::unwritten`            |

Qwen2.5-0.5B decode 호출의 48개 KV 입력(278528 B)은 page를 혼자 차지한 fresh 출력의 장치 tensor를 읽어 요청당 host-to-device가 8.4 KB다; 호출마다 KV를 올리는 구성은 190.5 MB다(`benchmarks/rngd-cluster-gateway-*` labels r2e2, r2q10).

## decode token 한 개의 시간

Qwen2.5-0.5B, prompt 1024, 두 cluster(npu:0:0-7) decode 호출의 구간(`Polytime call parts` 8호출 차분, label r2q13):

| 구간      | µs   | 내용                                                                                                                  |
| --------- | ---- | --------------------------------------------------------------------------------------------------------------------- |
| allocated | 1240 | fresh port의 guest allocator 호출(IR evaluator); page 단위 정렬이 memalign 경로를 타서 원래 정렬의 할당(740)보다 길다 |
| judged    | 260  | 입력 판정                                                                                                             |
| invoked   | 6430 | PE task 실행 6070(PE counter), RUN 요청 준비 70                                                                       |
| settled   | 570  | page 닫기·watch                                                                                                       |
| between   | 6500 | guest: logits 접근, sampler(`op::softmax`·`argmax`·`topk`, 어휘 151936), 응답 stream, 다음 호출 입력 구성             |

`Polytime resident window`의 task 평균은 요청 하나의 prefill 1회(약 87 ms)와 decode 15회를 함께 담는다.

## 실행

```sh
cargo build -p wasm-direct --release --no-default-features \
  --features npu,bench-http,tracing,wasm-direct-dylib-polytime/llvm
target/release/wasm-direct gateway --polytime-mode aot --polytime-emitter llvm \
  --watcher-dir "$RNGD_SERVE" --addr 0.0.0.0:8000 --max-local-threads 1
```

자체 모듈 `furiosa_rngd.ko`는 실행 파일 옆에 둔다.
