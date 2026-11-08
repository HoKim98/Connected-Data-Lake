# 힌트 기반 Gateway 배치

Gateway는 PolyASM의 NPU 힌트와 warm-up에서 guest가 하는 일만으로 EDF·FXB를 만든다. 경로: `lane.rs::emit` → `offload.rs::open`(binding) → warm-up 관측 → 힌트 호출을 거친 첫 work 응답(`lane.rs::answered` → `OffloadModule::answered`) → `offload.rs::deployment` → `compile.rs::prepare_stage_offloads`.

## 인자 word 분류 (`trace.rs::Tracer::run`)

port 클래스 콜리는 매개변수 하나로 인자 word 배열의 guest 주소를 받는다. 인자를 레지스터로 받는 콜리는 linear 클래스로 간다(`offload/discover.rs::discover`).

bucket의 첫 호출에서 callee를 PolyASM interpreter로 실제 guest memory 위에 실행한다. guest memory를 가리키는 값의 word `i`는 lane 주소 `(i+1)<<40 + 값`으로 들어가므로 각 접근이 출처 word를 스스로 밝힌다.

| 분류                   | 기준                                                            |
| ---------------------- | --------------------------------------------------------------- |
| 주소 base              | lane 접근이 있는 word, 접근 byte 범위·첫 접근 종류·쓰기 폭 기록 |
| 값 word(extent·scalar) | callee가 값으로 읽는 word(lane 접근 0회), bucket key            |
| 로드 여부              | 인자 배열 byte 읽기                                             |

쓰기는 private overlay에 남고 guest의 CPU 본문은 guest memory 원본에서 실행된다. tensor unit 행렬 leaf(`native_matmul::find_leaves`)는 인자가 정하는 범위로 대신 기록하고 K 폭을 `inner_widths`로 모은다.

## 파일 (`FileRegion`, `file_backing`)

`dispatch.rs::host_call`이 guest `pread`(fd, offset, guest 주소, 길이)를 `offload.rs::observe_host_call`로 넘긴다. 읽기 전용 주소 word의 범위가 파일 영역 안이면 safetensors header의 tensor 전체 범위와 dtype을 port에 준다. 그 word 범위의 처음·가운데·끝 64 byte가 파일 byte와 같을 때만 파일 영역을 따른다(`file_bytes_held`): guest가 읽기 buffer를 해제하고 다시 할당한 자리(이전 forward가 돌려준 KV cache 등)는 다른 byte를 담고, 그 word는 자기 범위만으로 port를 이룬다. 낡은 파일 영역을 따르는 KV word는 범위가 수백 KB 넓어져 이웃 KV word와 한 port로 묶이고, 서빙의 다른 할당 배치에서 그 호출은 `address words alias differently than the bucket`으로 CPU 본문을 실행한다.

| 항목           | 내용                                                                                                       |
| -------------- | ---------------------------------------------------------------------------------------------------------- |
| 기록 조건      | port 콜리를 가진 execution이 warm-up을 관측하는 동안(`OBSERVERS` > 0), 그 밖의 host 호출은 atomic load 1회 |
| 경로           | descriptor마다 첫 `pread`에서 `/proc/self/fd/N`을 한 번 읽고 `PipeClose`에서 지운다                        |
| 영역           | guest 시작 주소 순 `BTreeMap`, 새 영역과 겹치는 영역을 지운다                                              |
| host 호출 gate | NPU execution이 살아 있는 동안(`DEVICES` > 0)                                                              |

## Host 힌트 (`offload/native.rs`)

`marker::<Accelerator, arch::Host, _>(f)` 호출 지점은 `native::open`이 binding으로 연결한다(linear 호출 규약, 인자 레지스터 전체). 별도 thread가 콜리를 PolyASM interpreter(`CpuReference`)와 host native kernel에서 의사난수 probe로 실행하고, 결과 byte가 모두 같은 kernel이 그 콜리를 서빙한다. admission이 끝나기 전의 호출과 모든 kernel과 결과가 다른 콜리의 호출은 `OFFLOAD_DECLINED`로 콜리 본문을 실행한다(machine-host stub은 declined 상태에서 콜리 record로 이어진다).

| kernel   | 인자 word                                                                                                                                                        | probe                                                                                            | host 구현                                                                        |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| `Sha256` | state(`u32` 8개), blocks, block 수                                                                                                                               | block 0·1·2·3·7개                                                                                | `sha2::compress256`(SHA 확장)                                                    |
| `Q6Scan` | ship date·discount·quantity·price 열(주소·행 수 쌍 4개), bounds(C layout 32 B: `i32` 2개, `i64` 3개), total(C layout: `i128` revenue, offset 16의 overflow byte) | 0·1·64·1024행, 열 길이가 다른 257~300행, 전 범위 bounds의 ±`i64` 끝값 7·9행, `i128` overflow 3행 | 64행 block의 ship date bit → 그 행의 나머지 열, 할인·수량 범위가 곱을 mask(AVX2) |

kernel의 인자 word 수는 binding이 넘기는 register file 폭 `HOST_CALL_WIDTH` 이내이고, 그 폭 안의 kernel이 admission에 오른다. 콜리 하나에 kernel을 `Kernel::ALL` 순서로 맞추고 처음 일치한 kernel이 서빙한다. NPU 힌트의 linear 콜리도 `native::standby`로 같은 admission을 거치고, 승인된 kernel이 호출 배치의 host 쪽이 된다([LINEAR_OFFLOAD.md](LINEAR_OFFLOAD.md)).

## Stage (`StagePlan::derive`)

| port 종류  | 조건                               | 상주                       |
| ---------- | ---------------------------------- | -------------------------- |
| `Constant` | 읽기 전용, 파일 영역               | ReadOnly                   |
| `Input`    | 읽기 전용                          | HostUpdated                |
| `Output`   | 쓰기 전체 덮음, host 내용 읽기 0회 | 접근 시 D2H                |
| `Mutable`  | host 내용 읽고 씀                  | 장치 유지, 쓴 범위만 dirty |

겹치는 주소 word는 한 port와 offset을 공유한다. runtime word가 있는 콜리는 capacity class마다 stage 하나를 갖고 그 word를 runtime port에서 읽으며, port byte는 그 word의 법칙이다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). 그 밖의 콜리는 bucket마다 stage 하나이고 port 용량은 가장 넓은 bucket, 다른 콜리의 `Mutable` port와 guest 시작이 같으면 그 용량 이상이다(`derive_held`). 즉시값 word는 EDF에 컴파일된다. entry는 힌트 호출 순번이다.

## 변형 (`CalleeObserved::variants`)

값으로 경로를 고르는 콜리는 경로마다 다른 값 word·주소 word를 쓴다. trace 하나의 (protocol, word 경로, 값 word, 주소 word)가 변형(`Variant`)이고 bucket key는 `[변형 순번, 값…]`이다(`variant_key`). runtime word는 콜리의 모든 변형에서 값이 갈리는 word이고, 값 하나로만 trace된 변형은 정확 bucket이다. `select`는 trace 순서로 변형을 고른다.

## 실행 (`offload.rs::execute`)

즉시값 word가 key이고 runtime word가 class를 고른다(`Deployed::select`). port byte·쓰기 범위는 `StagePlan::extents`가 준다. port의 주소 word 간 offset이 compile과 다르면 CPU 본문으로 돌아간다(`OFFLOAD_DECLINED`).
