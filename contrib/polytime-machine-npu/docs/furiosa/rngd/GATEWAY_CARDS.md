# Gateway 카드 배치

한 칩 stage의 파일 상수가 카드 한 장의 HBM을 넘는 배치는 `wasm-direct-dylib-polytime/src/offload/placed.rs::PlacedResident`가 여러 카드에 펼친다. 카드 수와 상수 배치는 warm-up 관측과 polylogy가 보고하는 빈 함수에서 나온다.

| 단계 | 규칙 |
|---|---|
| 상수 순서 | `offload.rs::note_constants`: warm-up 힌트 호출마다 처음 이름 붙는 파일 상수(host 주소, byte, 호출 순번) |
| claim | `DeviceClaim::acquire_spread(cluster 수, 상수 byte 합, workload)`: 합 ≤ `DriverConfig::hbm_size`이면 카드 1장, 넘으면 polylogy elastic grant `k = min(limit, free)`, `footprint_bytes`가 최소 카드 수 |
| 적재 | 카드마다 `ResidentProgram` 하나(모든 EDF stage, session 하나), 카드별 thread |
| 상수 집 | `placed::homes`: 한 호출이 처음 부르는 상수 묶음은 누적 byte에서 그 묶음 중앙의 위치 × 카드 수 ÷ 전체 byte 번째 카드 |
| 호출 카드 | `ResidentExecution::place`: 상수 byte가 가장 많은 카드, 상수 없는 호출은 장치가 쓴 입력을 가진 카드, 그 밖은 직전 카드 |
| 쓰기 소유 | 호출이 쓴 출력·mutable 입력은 그 카드가 보유(`held`); 다른 카드 사본은 `invalidate`로 세대가 오른다, host가 바꾼 host-updated 입력도 같다 |
| 회수 | `download_*`·`download_pieces`는 보유 카드에서 D2H, 다른 카드의 호출은 host 사본을 올린다 |
| 적재 비교 | `admission::live_constants`: replica 호출의 파일 상수 identity는 live guest 주소, 비교와 서빙이 같은 장치 사본을 쓴다 |
| 첫 업로드 | `resident.rs`: 처음 보는 read-only 입력은 host 사본 없이 통째로 올라간다 |

연속한 layer가 같은 카드에 있고, 카드 경계를 넘는 호출만 활성 행·KV 행을 host로 옮긴다. 각 EDF는 칩 하나에서 돌고, 카드 사이의 값은 host를 거친다.

각 카드의 PE bring-up은 [PE_CLOCK_RELEASE](PE_CLOCK_RELEASE.md)의 500 MHz clock·reset 해제 순서를 따른다.
