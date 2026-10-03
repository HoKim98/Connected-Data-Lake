# RNGD 함수의 runtime claim

`runtime/claim.rs::DeviceClaim::acquire(ClaimRequest{chips,clusters_per_chip})`가 EDF 배치에 맞는 PCI 함수(`1ed2:0001`)를 고른다. Gateway는 가장 작은 EDF의 `chip_count`·`clusters_per_chip`을 요청으로 쓴다(`offload.rs::claim_sessions`).

| 함수 상태 | claim 동작 |
|---|---|
| 자체 모듈 serve, 빈 cluster 보유 | 재사용; `pe_occupancy`의 빈 cluster로 mask 선택 |
| driver 해제 상태 | sysfs `reset`, PLDA 정지·HOST W1C |
| vfio-pci, group 닫힘 | unbind, `driver_override` 비움, 같은 reset |

Cluster는 물리 PE 4개(`0x0f`, `0xf0`)다. 적재 순서: `drivers_autoprobe=0` → `finit_module`(`ipc_timeout_ms=3600000`) → 값 복원 → `drivers/furiosa_rngd/bind`. 관리 node의 `busname`이 chip 번호, `device_state=0`이 준비 완료다. `management_atu.rs::execute`는 관리 명령 진입 지점에서 남은 CQ completion을 소비한다.

모듈 탐색 순서는 실행 파일 옆 → `/lib/modules/<release>`의 `furiosa_rngd.ko`이고 `.modinfo`의 `author=Connected Data Lake`·`vermagic`이 선택 조건이다. 적재된 `furiosa_rngd`에 `parameters/io_metrics`가 있으면 자체 모듈이다.

`open_sessions`의 각 `RngdSession`은 마지막 field로 claim을 보유한다. 마지막 session이 닫히면 claim이 `refcnt=0`의 자체 모듈을 `delete_module`로 내리고 vfio 함수의 `driver_override`·`drivers_probe`를 되돌린다. 다른 holder가 모듈을 쓰면 모듈과 함수 binding을 유지한다. `/run/polytime-rngd-claim.lock` flock이 claim과 release를 직렬화한다.

## PE bring-up 경로

`driver.rs::upload_bootstrap`은 group마다 TEE ATU → prepare ioctl → `sfr::group_controls` → PE별 raw stage ioctl·`PeWindow::place_image`를 실행하고, `start_pe`가 core release와 TEE run gate를 잇는다. `W=0x2000_0000*p`다.

| 자원 | 경로 |
|---|---|
| SPM image 8.4 KB | 관리 Image SPM record `{physical,mapped_va,length}` mapping, 명령 101 u32 store |
| IPC SQ·boot report | BAR2 `W+0x40_0000..` (`/dev/rngd/npu{N}bar2` UC mmap) |
| PEC SQ tail/head | BAR2 `W+0x80_0800/+0x80_0900` |
| slice-control, slice remap·enable, TUC·tensor-DMA fusion | PE가 EL3 첫 단계에서 `CONFIG+28..+60` 값을 64bit store(`publish_controls`) |
| NEC mode-1 bit | 관리 명령 101 u32 update |
| core reset | `native_boot::prepare`의 `hold`와 core `+4` clear, `start`의 release |

BAR2의 PE 자원 경로는 kmod가 SQ용으로 mmap하는 IPC·PEC 구간이다. 제어 word 값은 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 있다. PE image는 IPC `0x40ffc0`에 ESR·FAR·boot stage(시작 `0x10`, EL3 1, EL1 2, MMU 3, sibling 4, lead 5, event loop 6)·ELR u64를 쓴다. 오류 명령의 reply는 `+32..+56`에 TUC command head·tail, TUC `+0`·`+8`을 남기고, `0x40_f800`(`TUC_RING_REPORT`)에 TUC cell 0x300 B·TUC `+0x50/+0x58`·PEC `0x800c10/30/34/38`을 복사한다. `place_image`가 reset을 넘어 유지되는 report 8 word를 지운다. `RngdSession::boot_report`가 이 값과 마지막 TUC 명령을 해독하고 `run_tasks` 오류가 이를 덧붙인다.

```sh
polytime-npu-claim --chips 1 --clusters 1 --hold-ms 0
```
