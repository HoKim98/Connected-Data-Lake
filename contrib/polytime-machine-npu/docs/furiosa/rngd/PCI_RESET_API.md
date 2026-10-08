# PCI 함수·관리 firmware·PE reset의 소유 범위

Linux PCI core는 BDF 함수 reset과 `/sys/bus/pci/devices/<BDF>/reset`을 소유한다. 자체 `guest/src/kmod/identity.rs::{bring_up,tear_down}`은 PCI function, BAR, IRQ, DMA mask를 소유한다. PE mask의 실행·종료는 `pe.rs`와 `native_boot.rs`가 소유한다.

| 접점                         | 입력                                  | 작동 범위                                                           |
| ---------------------------- | ------------------------------------- | ------------------------------------------------------------------- |
| PCI sysfs `reset`            | BDF, 값1                              | PCI core가 선택한 function reset 방식                               |
| `runtime/backend.rs::deploy` | 자체 모듈 해제 상태의 plan group 함수 | reset, PLDA HOST W1C, 적재·bind([DEVICE_CLAIM.md](DEVICE_CLAIM.md)) |
| 관리 명령121                 | 관리 SQE                              | 관리 firmware의 device restart                                      |
| 관리 명령102/103             | 정식 PE image·mask                    | 정식 PE group 실행·종료                                             |
| `native_boot::start/stop`    | chip·physical PE mask                 | 자체 image의 core·NEC 제어                                          |
| PLDA HOST W1C                | bit `c/c+8`                           | channel `c` end/error latch                                         |
| root-port DPC W1C            | DPC capability status bit0            | [PCI_DPC.md](PCI_DPC.md)의 downstream containment                   |

관리 ioctl 번호는 x86-64에서 `0xc0f84e02`이고 payload 폭은 248B다. SQE·CQE는 각각 124B이며 `command:u16,status/reserved:u16,count:u32,data:[u32;29]`를 담는다. `admin.rs::exchange_raw`는 BAR 관리 SQ/CQ의 head·tail과 응답 command를 연결한다. 완료 대기는 poll 256회와 10–20 µs sleep의 반복이고 상한은 monotonic 5 s다. 명령 100/101 한 개의 firmware 응답은 약 3.4 ms다.

`/sys/bus/pci/devices/<BDF>/reset_method`는 PCI core가 지원하는 reset 방법 목록을 표시한다. `driver` symlink는 함수의 driver owner, `iommu_group`은 VFIO group을 표시한다. `power/runtime_status=active`는 BAR 접근의 장치 전원 상태이며 `power/control=on`은 runtime PM 활성 정책을 설정한다. VFIO 함수 소유권은 `driver_override=vfio-pci`와 `drivers_probe`의 PCI core 경로를 따른다.

| BAR0 PF 관리 offset | 값·필드                                                 |
| ------------------- | ------------------------------------------------------- |
| `0x100000`          | VF 수                                                   |
| `0x100004`          | physical PE bitmap                                      |
| `0x100008`          | DMA channel bitmap                                      |
| `0x10000c/0x100010` | doorbell index/function ID                              |
| `0x1003fc`          | HW error: bit0 PLL, bit1 HBM training, bit2 power sense |

공식 `npu_pdma_pci.c::npu_read_fn_config`은 PE bitmap population count를 사용한다. `npu_check_boot_failure`는 HW error bit0·bit1을 EIO로 바꾸고 bit2의 power-sense 상태를 진단 접점에 기록한다. 자체 `peer.rs::lease_transfer`는 remote 주소의 `entry=(destination−REMOTE_BASE)>>32`를 골라 `group.entries[entry]+(destination&0xffffffff)`로 변환한다. PLDA parameter는 PCI0·AXI4M0=4 및 translated-memory TLP type5를 사용한다. PCI IOVA·peer BAR·PE ATU는 각 매핑 소유자의 주소 공간에 속한다.

```sh
ssh furiosa-npu-sandbox 'sed -n "615,639p;963,1041p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
rg -n 'fn bring_up|fn tear_down|fn lease_transfer|fn start_with_ats' examples/furiosa-npu-driver-rngd/guest/src/kmod/{identity,peer,transfer}.rs
```
