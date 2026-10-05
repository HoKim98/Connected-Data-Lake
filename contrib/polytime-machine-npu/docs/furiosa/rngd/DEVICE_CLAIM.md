# RNGD 카드의 runtime claim

`runtime/claim.rs::DeviceClaim::acquire_for(ClaimRequest, Workload)`가 `polylogy::Namespace::local(&[class]).claim_for`로 카드를 받고 `polylogy::Claim`을 쥔다. Gateway는 가장 작은 EDF의 `chip_count`·`clusters_per_chip`과 모든 stage의 port 바이트(`claim::program_workload`)를, `polydoom-rngd`는 `--chip` 생략 시 카드 1장을 요청한다. 하드웨어 변경은 polylogy-control host build가 기본 eDMA(io-uring) runtime thread에서 집행한다([POLYLOGY_LEASE.md](POLYLOGY_LEASE.md)).

| 단계 | 집행 |
|---|---|
| 배치 | namespace 그래프(probe + ledger lease) + `polylogy_graph::place`(ring 순서), 수·기계 고정 demand |
| 획득 | `Ledger::acquire`: unbind → `reset` → `insmod`(`drivers_autoprobe=0`) → bind → 관리 device 대기 |
| PLDA latch | 자체 모듈 `transfer.rs::Bridge::attach`가 bind 때 HOST end·error latch를 W1C, 실행 중 channel은 `-EBUSY` |
| 반납 | `Ledger::release`: unbind → `refcnt=0`이면 `rmmod` → 이전 binding 복원 |

`DeviceClaim`은 config `sysfs`를 읽어 관리 device(`busname`)의 index N, `pe_occupancy` 줄 수, class `cluster_width`로 빈 cluster mask를 고른다. `open_sessions`가 ring 순서로 session을 열고 peer-group ordinal·EDF chip 번호가 그 순서를 따른다. 마지막 session의 `Drop`이 lease를 반납하고, holder pid가 사라진 lease는 TTL 뒤 다음 polylogy 호출이 회수한다. class의 `/run/polytime-rngd-claim.lock` flock이 같은 lock의 runtime과 직렬화한다. 모듈은 실행 파일 옆 → `/lib/modules/<release>` 순서로 `author`·`vermagic`이 맞는 `furiosa_rngd.ko`다.

## PE bring-up 경로

`driver.rs::upload_bootstrap`은 group마다 TEE ATU → prepare ioctl → `sfr::group_controls` → PE별 raw stage ioctl·`PeWindow::place_image`를 실행하고, `start_pe`가 core release와 TEE run gate를 잇는다. `W=0x2000_0000*p`다.

| 자원 | 경로 |
|---|---|
| SPM image 8.4 KB | 관리 Image SPM record mapping, 명령 101 u32 store |
| IPC SQ·boot report | BAR2 `W+0x40_0000..`(`npu{N}bar2` UC mmap) |
| PEC SQ tail/head | BAR2 `W+0x80_0800/+0x80_0900` |
| slice·TUC·tensor-DMA 제어 | PE가 EL3에서 `CONFIG+28..+60`을 64bit store(`publish_controls`) |
| NEC mode-1 bit | 관리 명령 101 u32 update |
| core reset | `native_boot::prepare`의 `hold`·core `+4` clear, `start`의 release |

제어 word는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 있다. PE image는 IPC `0x40ffc0`에 ESR·FAR·boot stage(`0x10`, EL3 1, EL1 2, MMU 3, sibling 4, lead 5, loop 6)·ELR을 쓴다. 오류 reply는 `+32..+56`에 TUC head·tail·`+0`·`+8`을, `0x40_f800`에 TUC cell 0x300 B·PEC `0x800c10/30/34/38`을 남긴다. `place_image`가 reset을 넘어 남는 report 8 word를 지우고 `RngdSession::boot_report`가 이를 해독한다.

```sh
polytime-npu-claim --class > rngd.json    # 단독 플래그: RNGD AcceleratorClass JSON 출력
polylogy-claim --class-file rngd.json --class furiosa.ai/rngd --count 3..=4 --release
polytime-npu-claim --chips 1 --clusters 1 --hold-ms 0
```
