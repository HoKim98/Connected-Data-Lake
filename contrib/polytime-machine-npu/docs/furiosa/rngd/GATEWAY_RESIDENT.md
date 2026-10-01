# 단일 PolyASM의 Gateway·NPU 결합

`wasm-direct gateway`는 일반 HTTP PolyASM의 직접 호출에 붙은 NPU 요청 메타데이터를 읽는다. HTTP 처리·tokenizer·모델 함수는 같은 일반 source의 함수다. 호출 힌트는 호출 위치에 속하며 모델 함수는 CPU에서도 같은 Rust 인자·배열·연산을 사용한다.

```rust
marker::<Accelerator, arch::Npu, _>(serving::decode_attention)(words.as_ptr());
```

## 객체와 소유권

| 객체 | 입력과 소유 내용 |
|---|---|
| `HintedDeployment` | 힌트 callee 역할, 모델 디렉터리, kernelwise layout, 호출 계약([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)) |
| `PreparedOffloads` | PolyASM callsite, source 조건, EDF·FXB stage |
| `RngdSession` | 자체 모듈의 chip fd, io_uring, HBM 범위 |
| `ResidentProgram` | FXB 이미지·상수·stack·I/O tensor와 chip session |
| `Execution` | 호출 ABI, 상주 객체, 작업 buffer, host 가시성 |
| `CallContext` | 직접 호출의 EDF 후보와 word·bucket 계획 |
| `OffloadModule` | AOT entry와 context 주소 배열 |

`offload.rs::prepare`는 `compile.rs::prepare_hinted_offloads`로 배치를 파생하고 `prepare_offloads`를 호출한다. `source.rs::SourcePlan::discover`는 힌트가 붙은 `(caller_record,call_pc,callee_record)`를 얻고 직접 호출 폐포를 만든다. 폐포의 간접 호출·host operation·syscall과 단일 Trap stub는 구체적인 `ClosureIssue`를 낸다. 일반 본문의 guarded Trap은 `guarded_exits`에 기록하고, 배포의 `source_conditions`가 공개 scalar·shape·I32 원소 범위를 지정한다. `Ready`는 stage ordinal 집합을, `Deferred`는 각 호출의 폐포·lowering·바인딩 사유를 보관한다. AOT binding은 `Ready`의 정확한 세 좌표를 사용한다.

## 장치와 상주 프로그램

`offload.rs::open`은 FXB를 연 뒤 `claim_sessions`로 장치를 얻는다. 가장 작은 EDF의 `chip_count`·`clusters_per_chip`이 `DeviceClaim::acquire`의 요청이고, claim이 PCI 함수·자체 모듈·chip 번호·PE mask를 정한다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)). Session template은 `DriverConfig{cache_programs:true}`이며 각 session에 ATU window, peer group, `pe_bootstrap::emit_image`, PE node가 이어진다. `ResidentProgram::load`는 stage ordinal의 EDF member를 chip별 프로그램·상수·stack으로 적재하고 task ID `ordinal+1`을 부여한다.

PE 관리 필드는 [PE_OWNER_START.md](PE_OWNER_START.md), [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 있다. EDF 할당·전송은 [RESIDENT_MEMORY.md](RESIDENT_MEMORY.md), [RESIDENT_TRANSFERS.md](RESIDENT_TRANSFERS.md)를 따른다.

## AOT 호출 ABI와 bucket

`OffloadBinding`은 위 세 좌표, `entry`, `context`, host 접근 게이트 주소·page map 주소를 담는다. Native entry는 `entry(file,memory,context)`의 platform C ABI를 사용한다. `file[0]`은 guest `*const u64` word 배열 주소, `memory`는 guest 선형 메모리의 host base, `context`는 module 소유 `CallContext`다. Entry는 AOT status와 guest x0를 반환한다. 스칼라 슬롯·주소 배치는 [LLVM_ABI.md](LLVM_ABI.md)에 있다.

`CallContract`(`hinted.rs`)가 entry별 symbol·bucket·pointer word, 실제 포트 형상, 채움·상주·열 배치·변경 행을 정한다([HINTED_DEPLOYMENT.md](HINTED_DEPLOYMENT.md)). 고정 정수와 FP32 bit는 컴파일 word와 같은 값을 요구한다. 실제 차원이 EDF bucket 차원 이내인 후보 가운데 입력·출력 bucket byte 합이 가장 작은 EDF가 선택된다. 계획 map의 키는 scalar·shape word이며 pointer word는 0으로 정규화한다. Map의 상한은 256개다.

## Host 가시성과 장치 값

`ResidentProgram::record_device_outputs`는 출력의 HBM buffer와 generation을 기록한다. `record_host_contents`는 실제 D2H 범위의 guest byte를 기록한다. `PreparedStage.guarded_outputs`는 source word가 공개 출력 하나만 가리키는 포트의 후보 집합이다. Gateway의 `Execution`은 재사용 가능한 출력의 guest 주소·남은 dirty 범위·행 byte 폭을 `DirtyOutput`에 저장한다. Guest heap 주소, 입출력 주소 독립성, 직접 host 형상, 물리 block 일치가 장치 상주 후보의 조건이다.

Host 접근 게이트는 guest 접근 범위와 dirty 행의 교집합을 `resident.rs::download_output_range`로 전달한다. 이 함수는 Copy fragment의 chip별 최종 소유 구간만 DMA로 읽고 Copy 바깥의 byte는 0으로 채운다. 동일한 주소의 장치 입력은 `TensorLayout::covers_prefix`와 generation이 맞을 때 `DeviceResident`로 연결된다. 다른 물리 배치, 일부 mutable 행의 보존 범위, 입력·출력 block 공유, CPU가 읽는 I32 index는 guest 값이 필요하므로 host 접근 게이트를 사용한다.

AOT는 scalar/vector load·store, atomic, memory copy·set·compare, guest allocator 필드 접근을 page map에 연결한다. Page별 atomic 카운터 0은 직접 host 접근을 선택한다. Host operation에 전달되는 guest 메모리와 guest heap 해제도 dirty byte를 materialize한다. `Execution::establish_guest_memory`는 guest base·capacity와 page map의 소유권을 묶는다. `lane.rs`는 `offload::open(..., true)`로 출력을 장치에 두고, guest 접근과 다음 호출의 장치 입력이 그 출력을 읽는다.

## 실행 명령

`RNGD_SERVE`는 HTTP PolyASM 디렉터리다.

```sh
cargo build -p wasm-direct --release --no-default-features \
  --features npu,bench-http,tracing,wasm-direct-dylib-polytime/llvm
target/release/wasm-direct gateway --polytime-mode aot --polytime-emitter llvm \
  --watcher-dir "$RNGD_SERVE" --addr 0.0.0.0:8000 --max-local-threads 1
```
