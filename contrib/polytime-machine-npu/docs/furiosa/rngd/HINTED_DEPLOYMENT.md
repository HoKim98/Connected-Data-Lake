# 힌트 기반 Gateway 배치

Gateway는 PolyASM의 NPU 힌트와 warm-up에서 guest가 하는 일만으로 EDF·FXB를 만든다. 경로: `lane.rs::emit` → `offload.rs::open`(binding) → warm-up 관측 → 힌트 호출을 거친 첫 work 응답(`lane.rs::answered` → `OffloadModule::answered`) → `offload.rs::deployment` → `compile.rs::prepare_stage_offloads`.

## 인자 word 분류 (`hinted.rs::Tracer::trace`)

bucket의 첫 호출에서 callee를 PolyASM interpreter로 실제 guest memory 위에 실행한다. guest memory를 가리키는 값의 word `i`는 lane 주소 `(i+1)<<40 + 값`으로 들어가므로 각 접근이 출처 word를 스스로 밝힌다.

| 분류 | 기준 |
|---|---|
| 주소 base | lane 접근이 있는 word, 접근 byte 범위·첫 접근 종류·쓰기 폭 기록 |
| 값 word(extent·scalar) | callee가 값으로 읽는 word(lane 접근 0회), bucket key |
| 로드 여부 | 인자 배열 byte 읽기 |

쓰기는 private overlay에 남고 guest의 CPU 본문은 guest memory 원본에서 실행된다. tensor unit 행렬 leaf(`native_matmul::find_leaves`)는 인자가 정하는 범위로 대신 기록하고 K 폭을 `inner_widths`로 모은다.

## 파일 (`FileRegion`, `file_backing`)

`dispatch.rs::host_call`이 guest `pread`(fd, offset, guest 주소, 길이)를 `offload.rs::observe_host_call`로 넘긴다. 읽기 전용 주소 word의 범위가 파일 영역 안이면 safetensors header의 tensor 전체 범위와 dtype을 port에 준다.

## Stage (`StagePlan::derive`)

| port 종류 | 조건 | 상주 |
|---|---|---|
| `Constant` | 읽기 전용, 파일 영역 | ReadOnly |
| `Input` | 읽기 전용 | HostUpdated |
| `Output` | 쓰기 전체 덮음, host 내용 읽기 0회 | 접근 시 D2H |
| `Mutable` | host 내용 읽고 씀 | 장치 유지, 쓴 범위만 dirty |

겹치는 주소 word는 한 port와 offset을 공유한다. runtime word가 있는 콜리는 capacity class마다 stage 하나를 갖고 그 word를 runtime port에서 읽으며, port byte는 그 word의 법칙이다([RUNTIME_WORDS.md](RUNTIME_WORDS.md)). 그 밖의 콜리는 bucket마다 stage 하나이고 port 용량은 가장 넓은 bucket, 다른 콜리의 `Mutable` port와 guest 시작이 같으면 그 용량 이상이다(`derive_held`). 즉시값 word는 EDF에 컴파일된다. entry는 힌트 호출 순번이다.

## 변형 (`CalleeObserved::masks`)

값으로 경로를 고르는 콜리는 경로마다 다른 값 word·주소 word를 쓴다. (값 word, 주소 word) 쌍 하나가 변형이고 key는 `[값 word, 주소 word, 값…]`이다. 역참조 0회인 guest 주소 word는 64 B 옮겨도 단계 수·쓴 byte가 같으면 key 밖이다(`Tracer::inert_words`). runtime word는 콜리의 모든 변형에서 값이 갈리는 word이고, 값 하나로만 trace된 변형은 정확 bucket이다. `select`는 trace 순서로 변형을 고른다.

## 실행 (`offload.rs::execute`)

즉시값 word가 key이고 runtime word가 class를 고른다(`Deployed::select`). port byte·쓰기 범위는 `StagePlan::extents`가 준다. port의 주소 word 간 offset이 compile과 다르면 CPU 본문으로 돌아간다(`OFFLOAD_DECLINED`).
