# PE 상주 메모리와 캐시

`runtime/pe_bootstrap.rs`의 `main`, `run_program`, `remember_word`, `cached_run`은 PE local SPM의 상태, task image, 명령 프레임을 관리한다. 호스트 `runtime/driver.rs::run_tasks_with_copies`는 같은 프레임의 byte 배열을 캐시 키로 사용한다. 명령 프레임 캐시는 [PE_FRAME_CACHE.md](PE_FRAME_CACHE.md)에 있다.

| SPM 주소                     | 자료                                                          | 작성·소비 지점                       |
| ---------------------------- | ------------------------------------------------------------- | ------------------------------------ |
| `0x100000..0x1fffff`         | 기본 프로그램 캐시                                            | `program_cache_slot`, `copy_program` |
| `0x260000..0x29ffff`         | RUN/RUN_COPIES 프레임 캐시                                    | `remember_word`, `cached_run`        |
| `0x2a0000` / `0x2a0800`      | 입력 프레임 / 응답 프레임                                     | `receive`, `reply`, `publish`        |
| `0x2b0000` / `+0x08`         | 복귀 SP / 작업 활성값                                         | `enter_task`, `task_exit`            |
| `0x2b0080/+0x88/+0x90/+0x98` | SQ head/tail, SQ data, CQ 주소                                | `main`, `receive`, `publish`         |
| `0x2b00a0/+0xb0/+0xb8`       | PE DMA ID, ESR_EL1, FAR_EL1                                   | `peer_dma`, `exception`              |
| `0x2b00c0/+0xc8`             | 프로그램 복사·작업 실행 CNT tick                              | `run_program`, `reply_timing`        |
| `0x2b00d0/+0xd8/+0xe0`       | 프로그램 cursor, cache 선택값, 프레임 끝 주소                 | `run_program`, `remember_run`        |
| `0x2b0100..0x2b0128`         | RUN_BATCH 활성값·개수·다음 항목·copy/작업 tick 합·응답 header | `batch`, `reply`                     |
| `0x2b2000`                   | RUN_BATCH 항목 배열                                           | `batch_copy`, `batch_next`           |
| `0x2c0000+16*task`           | HBM image 주소 u64, 크기 u32, entry offset u32                | `load`, `run_program`                |
| `0x2d0000+4*task`            | task별 SPM 슬롯 u32                                           | `program_ready`                      |
| `0x300000..0x37ffff`         | 추가 프로그램 캐시                                            | `program_extra_bound`                |

프로그램 슬롯은 image 길이를 4096B로 올림해 할당한다. 첫 영역 끝에 걸린 image는 `0x300000`에서 할당하고, 두 영역의 경계를 넘는 image는 실행 주소 0을 사용한다. `CACHED_TASKS`의 u32 슬롯 값은 task ID의 상주 위치를 가리킨다. 그 page-table entry의 속성은 `0x407`이며 `MAIR_EL1=0xff44`의 index 1은 Normal write-back이다. `DC IVAC` → DMA/정렬 scalar 복사 → `program_clean`의 `DC CVAC` → `IC IALLU` → `ISB`가 instruction fetch 경계를 구성한다. 원형 PEOS mapper `0x316d0`은 4096B stride helper `0x338a0`의 `0x407`과 별도 helper `0x35778`의 `0x403`을 사용한다. [PE 프로그램 복사](PE_PROGRAM_DMA.md)는 descriptor와 cache 게시 주소를 연결한다.

소스 좌표: `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::{main,run_program,program_cache_slot,program_ready}`; NPU host 설치 SDK3 PEOS image `llm_native.so` file offset `0x98de0c`, 길이 `0x48000`.
