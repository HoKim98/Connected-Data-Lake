# PE 명령 프레임 캐시와 peer rendezvous

PE 상주 영역의 주소 표는 [PE_LIVE_STATE.md](PE_LIVE_STATE.md)에 있다. 프레임 캐시는 SPM `0x260000..0x29ffff`, 입력 프레임은 `0x2a0000`이다.

명령 프레임의 header byte 6에는 `slot=offset/8+1`인 u16을 둔다. PE `remember_word`는 프레임 전체를 그 슬롯으로 복사하고 `STATE+0xe0`에 끝 주소를 보관한다. 캐시 호출은 opcode 6, task ID, 슬롯을 가진 24B 프레임이다. `cached_run`은 slot tag·task ID·프레임 크기·끝 주소를 읽어 저장된 RUN 또는 RUN_COPIES 프레임을 `0x2a0000`에 복원한다. 호스트 `driver.rs::run_tasks_with_copies`는 task ID, argv, 복사 레코드까지 포함한 byte 배열을 키로 사용한다. 프레임 크기 상한은 1000B다.

## RUN_BATCH (opcode 7)

body는 u32 개수, u32 0, `task | slot<<32` u64 배열이다(최대 `wire::BATCH_LIMIT`=122). PE `batch`는 배열을 `STATE+0x2000`에 옮기고 항목마다 `cached_slot`으로 기억된 RUN 또는 RUN_COPIES 프레임을 복원·실행한다. RUN_COPIES 항목은 HBM 복사 레코드(padding의 영 값 clear)를 task 직전에 수행한다. `reply`는 batch 중이면(`STATE+0x100`) 작업 tick을 `+0x118/+0x120`에 더하고 다음 항목으로 가며, 실패 status나 마지막 항목에서 RUN_BATCH 응답 하나를 낸다. 호스트 `RngdSession::queue_task`는 기억된 프레임의 단일 task를 복사 레코드와 함께 줄에 넣고 PE가 쉬는 동안 줄 전체를 한 요청으로 보낸다. 다른 PE·DMA 명령은 먼저 `flush_runs`로 줄과 진행 중 batch를 끝낸다. Gateway 48→16 요청은 PE 요청 64개를 쓴다(clear 호출을 따로 보내는 구성은 155개).

## PLACE (opcode 8)

body는 u32 개수, u32 0, `task | cache 주소<<32` u64 배열이다. PE `place`는 주소가 바뀌는 task의 `CACHED_TASKS` 항목을 먼저 0으로 두고, 주소를 가진 program을 그 자리에 복사·clean한 뒤 `IC IALLU`를 수행한다. 첫 PLACE부터 첫 실행의 자동 slot 배정(`STATE+0xd0` cursor)이 멈춘다. 호스트 `RngdSession::place_programs`는 응답 work마다 실행 횟수(배정마다 절반)로 program을 순위화해 `pe_bootstrap::PROGRAM_CACHE_REGIONS` 두 영역을 채운다. Gateway 48→16 요청은 program 6개(929 KB)를 cache에 둔다.

`main::clear_peer_rendezvous`는 PE SQ의 마지막 word인 `0x4003f8+1024*i`, `i<64`에 u64 0을 쓰고 DSB로 게시한다. PE local `0xfc800` counter는 별도 영역이다. 컴파일된 peer wait는 u64 counter를 target 값과 비교한다. 원형 PEOS `0x7734..0x775c`도 `0x4003f8`과 64개 SQ 영역을 사용한다. 원형 객체의 `ADR/ADRP`·branch는 image-relative 주소를 유지하며 callback 슬롯 `0xfff80..0xffff8`은 고정 PE 주소를 사용한다.

```sh
rg -n '"(remember_word|remember_run|cached_run|clear_peer_rendezvous)"' contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs
rg -n '"(place|place_copy|place_clear)"' contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs
rg -n 'pub fn (run_tasks_with_copies|queue_task|flush_runs|place_programs)' contrib/polytime-machine-npu/src/runtime/driver.rs
```
