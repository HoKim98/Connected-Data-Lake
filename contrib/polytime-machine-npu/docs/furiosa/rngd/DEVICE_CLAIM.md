# RNGD 카드의 runtime claim

`runtime/claim.rs::DeviceClaim::acquire_for(ClaimRequest{chips,clusters_per_chip}, Workload)`가 polylogy lease로 카드를 받는다. Gateway는 가장 작은 EDF의 `chip_count`·`clusters_per_chip`을 요청으로, 모든 EDF stage의 port 바이트를 `Workload`로 쓴다(`offload.rs::claim_sessions`, `claim::program_workload`). 하드웨어 변경은 모두 polylogy host build(`polylogy-control`, blocking eDMA runtime의 별도 thread)가 집행한다. 흐름과 class 필드는 [POLYLOGY_LEASE.md](POLYLOGY_LEASE.md)에 있다.

| 단계 | 집행 주체 |
|---|---|
| 배치 | `polylogy-probe::observe` + `status` 그래프, `polylogy_graph::place`(ring 순서, `<state>/calibration.json`) |
| 함수 상태 판정 | `Ledger::survey`: unbound·vfio-pci 닫힌 group = free, 자체 모듈 serve·`device_state=0`·빈 `pe_occupancy` = serving |
| reset, 적재, bind | `Ledger::acquire`: unbind → `driver_override` 비움 → `reset`(모듈 부재) → `insmod furiosa_rngd.ko ipc_timeout_ms=3600000`(`drivers_autoprobe=0` 구간) → `drivers/furiosa_rngd/bind` → `busname`이 함수를 가리키는 관리 device 대기 |
| PLDA latch | 자체 모듈 `transfer.rs::Bridge::attach`가 bind 시점에 모든 channel 정지를 확인하고 HOST status의 end·error latch를 W1C로 지운다. 실행 중 channel이 있으면 bind가 `-EBUSY`로 끝난다 |
| 반납 | `Ledger::release`: 자체 모듈 unbind → lease가 적재한 모듈의 `refcnt=0` 확인 뒤 `rmmod` → 이전 binding·`driver_override` 복원 |

`DeviceClaim`은 sysfs를 읽기만 한다. lease의 ring 순서대로 각 함수의 관리 device(`rngd!npu{N}mgmt`, `busname`)에서 chip 번호 N을, `pe_occupancy` 줄 수에서 PE 수를, class의 `cluster_width`(물리 PE 4개)로 빈 cluster를 골라 PE mask를 만든다. `open_sessions`가 ring 순서로 session을 열고, gateway의 peer-group ordinal과 EDF chip 번호가 이 순서를 따른다.

모듈 탐색 순서는 실행 파일 옆 → `/lib/modules/<release>`의 `furiosa_rngd.ko`이고 `.modinfo`의 `author=Connected Data Lake`·`vermagic`이 선택 조건이다. 적재된 `furiosa_rngd`에 `parameters/io_metrics`가 있으면 자체 모듈이다. class는 `/run/polytime-rngd-claim.lock` flock을 external lock으로 담아 이 lock을 쓰는 runtime과 직렬화한다.

`open_sessions`의 각 `RngdSession`은 마지막 field로 claim을 보유한다. 마지막 session이 닫히면 claim의 `Drop`이 lease를 반납한다. lease의 holder pid가 사라지고 TTL이 지나면 다음 polylogy 호출이 lease를 회수한다.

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
polytime-npu-claim --class
polytime-npu-claim --chips 1 --clusters 1 --hold-ms 0
```
