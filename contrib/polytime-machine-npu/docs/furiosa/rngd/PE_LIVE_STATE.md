# PE 상주 메모리와 캐시

`runtime/pe_bootstrap.rs`의 `main`, `run_program`, `remember_word`, `cached_run`은 PE local SPM의 상태, task image, 명령 프레임을 관리한다. 호스트 `runtime/driver.rs::run_tasks_with_copies`는 같은 프레임의 byte 배열을 캐시 키로 사용한다.

| SPM 주소 | 자료 | 작성·소비 지점 |
|---|---|---|
| `0x100000..0x1fffff` | 기본 프로그램 캐시 | `program_cache_slot`, `copy_program` |
| `0x260000..0x29ffff` | RUN/RUN_COPIES 프레임 캐시 | `remember_word`, `cached_run` |
| `0x2a0000` / `0x2a0800` | 입력 프레임 / 응답 프레임 | `receive`, `reply`, `publish` |
| `0x2b0000` / `+0x08` | 복귀 SP / 작업 활성값 | `enter_task`, `task_exit` |
| `0x2b0080/+0x88/+0x90/+0x98` | SQ head/tail, SQ data, CQ 주소 | `main`, `receive`, `publish` |
| `0x2b00a0/+0xb0/+0xb8` | PE DMA ID, ESR_EL1, FAR_EL1 | `peer_dma`, `exception` |
| `0x2b00c0/+0xc8` | 프로그램 복사·작업 실행 CNT tick | `run_program`, `reply_timing` |
| `0x2b00d0/+0xd8/+0xe0` | 프로그램 cursor, cache 선택값, 프레임 끝 주소 | `run_program`, `remember_run` |
| `0x2c0000+16*task` | HBM image 주소 u64, 크기 u32, entry offset u32 | `load`, `run_program` |
| `0x2d0000+4*task` | task별 SPM 슬롯 u32 | `program_ready` |
| `0x300000..0x37ffff` | 추가 프로그램 캐시 | `program_extra_bound` |

프로그램 슬롯은 image 길이를 4096B로 올림해 할당한다. 첫 영역 끝에 걸린 image는 `0x300000`에서 할당하고, 두 영역의 경계를 넘는 image는 실행 주소 0을 사용한다. `CACHED_TASKS`의 u32 슬롯 값은 task ID의 상주 위치를 가리킨다. 해당 page-table entry의 속성은 `0x407`이며 `MAIR_EL1=0xff44`의 index 1은 Normal write-back이다. `program_invalidate`의 `DC IVAC` → DMA/정렬 scalar 복사 → `program_clean`의 `DC CVAC` → `IC IALLU` → `ISB`가 instruction fetch 경계를 구성한다. 원형 PEOS mapper `0x316d0`은 4096B stride helper `0x338a0`의 `0x407`과 별도 helper `0x35778`의 `0x403`을 사용한다. [PE 프로그램 복사](PE_PROGRAM_DMA.md)는 descriptor와 cache 게시 주소를 연결한다.

명령 프레임의 header byte 6에는 `slot=offset/8+1`인 u16을 둔다. PE `remember_word`는 프레임 전체를 해당 슬롯으로 복사하고 `STATE+0xe0`에 끝 주소를 보관한다. 캐시 호출은 opcode 6, task ID, 슬롯을 가진 24B 프레임이다. `cached_run`은 slot tag·task ID·프레임 크기·끝 주소를 읽어 저장된 RUN 또는 RUN_COPIES 프레임을 `0x2a0000`에 복원한다. 호스트는 task ID, argv, 복사 레코드까지 포함한 byte 배열을 키로 사용한다. 프레임 크기 상한은 1000B다.

`main::clear_peer_rendezvous`는 PE SQ의 마지막 word인 `0x4003f8+1024*i`, `i<64`에 u64 0을 쓰고 DSB로 게시한다. PE local `0xfc800` counter는 별도 영역이다. 컴파일된 peer wait는 u64 counter를 target 값과 비교한다. 원형 PEOS `0x7734..0x775c`도 `0x4003f8`과 64개 SQ 영역을 사용한다. 원형 객체의 `ADR/ADRP`·branch는 image-relative 주소를 유지하며 callback 슬롯 `0xfff80..0xffff8`은 고정 PE 주소를 사용한다.

소스 좌표: `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::{main,run_program,remember_word,cached_run,clear_peer_rendezvous}`; `src/runtime/driver.rs::run_tasks_with_copies`; NPU host 설치 SDK3 PEOS image `llm_native.so` file offset `0x98de0c`, 길이 `0x48000`.
