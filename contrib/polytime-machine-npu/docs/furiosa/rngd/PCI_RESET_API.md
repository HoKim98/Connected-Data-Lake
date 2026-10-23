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

## 관리 firmware 완료 정지와 hot reset

관리 firmware가 관리 SQ record를 받고 CQ를 빈 채로 두는 카드는 doorbell에 아래 값을 보인다. 원형 모듈은 명령마다 `wait_for_admin_cmd_completion`의 2 s 한도에서 `npu_hw_err`로 `dev_error`를 올린다. 그 뒤 `device_state`는 1을, 관리 명령은 `-EIO`(`npu hw state is abnormal`)를 답하고, polylogy survey는 그 함수를 `device_state reads 1`로 held에 둔다. probe는 `dev_error`를 0으로 두고(`npu_pdma_pci.c:931`) probe 안의 관리 명령이 그 값을 다시 올린다.

| doorbell word        | BAR0 offset           | 완료 정지 카드         | hot reset 뒤 |
| -------------------- | --------------------- | ---------------------- | ------------ |
| 관리 SQ tail/head    | `0x100400`/`0x100408` | 같은 값, 명령마다 전진 | 0/0          |
| 관리 CQ tail/head    | `0x100164`/`0x100168` | 같은 값, 고정          | 0/0          |
| reboot reason        | `0x10026c`            | 이전 값                | `0x1`        |
| heartbeat            | `0x100270`            | 계속 전진              | 0부터 전진   |

FLR(`reset_method`의 `flr`)은 관리 firmware의 상태를 그대로 둔다. `reset_method`에 `bus`를 고른 함수 reset은 상위 downstream port의 pciehp slot reset이고, 관리 firmware를 다시 시작한다. pciehp는 link 재훈련 동안 함수를 내리고 다시 열거한다. firmware가 doorbell을 다시 초기화하는 동안 원형 probe는 PE bitmap 0을 읽어 `max pe num is zero`(-5)로 끝나고, 함수는 unbound로 남는다. firmware가 올라온 뒤의 bind는 `rngd is ready`, `device_state` 0, `reboot_reason` `0x00000001`에 닿는다.

| 열거                                  | DevCtl   | DevCtl2  | Max_Read_Request_Size | Completion Timeout |
| ------------------------------------- | -------- | -------- | --------------------- | ------------------ |
| platform firmware의 boot 열거         | `0x595f` | `0x0006` | 4096 B                | 65 ms–210 ms       |
| PCI core의 다시 열거(pciehp hot add)  | `0x2957` | `0x0000` | 512 B                 | 50 µs–50 ms        |

VFIO는 guest의 DevCtl2 쓰기를 물리 함수에 그대로 옮기고, Max_Read_Request_Size 쓰기를 `pcie_set_readrq`로 물리 함수에 옮긴다. guest 모듈이 두 값을 boot 열거의 값(`0x595f`, `0x0006`)으로 다시 게시한 함수에서도 아래 PE 완료 정지는 같은 모습으로 남는다.

## hot reset 뒤의 PE 완료 정지

reboot reason `0x1`(hot reset으로 다시 시작한 관리 firmware)을 보이는 카드는 관리 명령에 답하고 PE group을 lead PE의 loop 단계(boot stage `0x6`)까지 올린다. 그 카드에서 group의 첫 device stage는 아래 모습으로 멈추고, admission은 `no PE completion within 120 s`로 그 stage를 CPU 본문에 둔다. reboot reason `0x0`(BMC chassis power cycle 뒤의 cold boot)을 보이는 카드는 같은 guest·gateway·모듈로 서빙한다.

| 읽기                                   | hot reset 뒤 카드                                 | cold boot 카드            |
| -------------------------------------- | ------------------------------------------------- | ------------------------- |
| lead PE SQ head/tail                   | 같은 값: lead PE가 SQ record를 모두 받음          | 같은 값                   |
| host coherent CQ                       | 빈 상태                                           | stage마다 완료 record     |
| TUC head/tail                          | `0x0`/`0x0`                                       | stage의 명령 수만큼 전진  |
| lead PE tensor-DMA `+0x40..+0x58`      | engine마다 `4`, `+0x310..+0x31c` `0x9c4`/`0x9c5`  | stage의 descriptor 수     |
| 관리 명령 102(NPU_INIT)                | 5 s 한도 `-110`, 이어지는 명령 0은 `-16`(owner)   | 완료                      |
| OATU·IATU·PE-ATU dump                  | cold boot 카드와 같은 값(PE CQ IOVA 차이)         |                           |

같은 카드가 hot reset 전(reboot reason `0x0`)에 서빙한 binary 묶음(runner, 자체 모듈, gateway, guest image)도 hot reset 뒤에는 같은 정지에 닿는다. PE group bring-up 시점의 NEC 값(`+0x10` clock, `+0x14` reset, `+0x2400..` idle)이 cold boot 카드와 같은 카드(`[21f, 3de0, …, f, f, f, 0]`)도 같은 정지를 보인다. 이 상태의 카드는 BMC chassis power cycle이 cold boot으로 되돌린다. 노드의 chassis power cycle은 아래 절의 hardware lock 순서를 따른다.

## BMC chassis power cycle

BMC chassis power cycle(`ipmitool -I lanplus -H <BMC> -U <user> -P <password> chassis power cycle`)은 노드 전원을 내렸다 올리고, 노드의 모든 카드는 cold boot으로 관리 firmware를 시작한다. cycle을 거는 holder는 노드 lock `/mnt/build/npu-hw.lock`과 card 집합 lock 15개(`/mnt/build/npu-hw.lock.<cards>`, `0`부터 `0-1-2-3`까지)를 각 lock이 비는 순간 `mkdir`로 잡고, 각 lock에 runner 형식의 holder 줄 `npu-runner <pid>`를 쓴다. runner는 holder pid가 끝난 lock을 이어받으므로 cycle이 holder를 끝내면 다음 runner가 그 lock을 잡는다. 모든 lock을 잡은 holder는 holder 줄을 `held` 파일에 쓰고 `sync`한 뒤 cycle을 건다. cycle 직전에 page cache에만 있던 파일은 cycle 뒤 빈 파일로 남고, 그때 만든 directory는 사라진다.

| 읽기(`rngd_mgmt` sysfs)                   | cycle 전                          | cycle 뒤                         |
| ----------------------------------------- | --------------------------------- | -------------------------------- |
| card 0 `9d` device_state / reboot_reason  | `1` / `0x2`                       | `0` / `0x0`                      |
| card 1 `9e` driver                        | unbound                           | `furiosa_rngd`, `0` / `0x0`      |
| card 2 `e3` device_state / reboot_reason  | `0` / `0x0`                       | `0` / `0x0`                      |
| card 3 `e4` device_state / reboot_reason  | `0` / `0x1`                       | `0` / `0x0`                      |
| heartbeat(s)                              | 이어서 전진                       | 0부터 전진(169–175에서 읽기)     |
| link                                      | Gen5 x16                          | Gen5 x16                         |
| card 0 power sense(HW error bit2)         | `ERR`                             | `ERR`                            |

노드는 power off 뒤 약 180–190 s에 ssh에 답한다. vendor module은 boot 열거에서 네 카드를 `rngd is ready`로 bind하고, polylogy lease가 각 카드를 `vfio-pci`로 옮긴다. 측정: `benchmarks/rngd-npu-cards-coldboot-*`.

## 관리 명령 121과 SoC reboot

관리 명령 121(`CMD_ID_DEVICE_RESTART`, payload 0)은 ret 0으로 답한다. 관리 kernel의 delayed work(`Image+0x489928`, `Delayed_work:Device Restart by Host`)는 `call_usermodehelper("/sbin/reboot")`로 SoC를 다시 시작한다. pciehp는 slot의 Link Down과 Link Up(약 4 s)을 보고 함수를 다시 열거하고, vendor probe는 `rngd is ready`에 닿는다.

| 읽기                      | 명령 121 뒤                                                      |
| ------------------------- | ---------------------------------------------------------------- |
| reboot reason / heartbeat | `0x2` / 0부터 전진                                               |
| `device_state`            | 0                                                                |
| goal 3 첫 device stage    | hot reset 뒤 카드와 같은 정지: lead PE SQ 60/60, TUC `0x0`/`0x0` |
| lead PE tensor-DMA        | `+0x40..+0x58` `4`, `+0x310..+0x31c` `0x9c4`                     |

reboot reason `0x2` 카드는 `0x1` 카드와 같은 PE 쪽 상태를 유지하고, cold boot(`0x0`)이 PE 쪽 상태를 다시 시작한다.

관리 kernel의 `renegade_npu_deinit`(`Image+0x370130`)은 owner가 남은 PE의 stop이 실패한 명령 103에서 `npu deinit failed with ret %d, reset furiosa top by soc`를 기록하고, 500 jiffies 뒤 top reset work(`Image+0x36f9d0` → `stop_machine` → `Image+0x36fda4`의 SMC `0x82000000`)를 boot마다 한 번 실행한다. 명령 102 `{mask, vid 0, size 0, addr 0}`은 flash PE FW 적재(`pe_sram: Load PE FW from flash`)에서 약 3 s 뒤 ret `-2`로 답하고, 이어지는 103은 4–8 ms에 ret 0으로 답한다. top reset work는 PE stop 실패에서만 대기열에 오른다.

## PEC 읽기와 관리 CPU 정지

명령 100은 관리 CPU의 `LDR W`다. NEC `+0x10`의 clock bit가 0인 PE의 PEC word(`+0xc00..`)를 읽는 명령 100은 관리 CPU를 bus 접근에서 멈춘다. 관리 SQ head는 tail에 닿고 CQ는 그대로 남으며, vendor는 2 s 한도에서 `-110`으로 끝내고 `device_state` 1을 답한다. 그 카드는 `bus` reset, downstream port LnkCtl bit4(Link Disable) 펄스, unbind와 bind 뒤에도 reboot reason과 heartbeat를 그대로 이어 가고, BMC chassis power cycle이 그 카드를 되돌린다. PEC·core·tensor-DMA word 읽기는 NEC `+0x10`의 그 PE clock bit가 1인 PE에 두며, `native_boot::park`와 `hold`가 clock bit를 먼저 읽는 순서와 같다.

```sh
ssh furiosa-npu-sandbox 'sed -n "615,639p;963,1041p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
rg -n 'fn bring_up|fn tear_down|fn lease_transfer|fn start_with_ats' examples/furiosa-npu-driver-rngd/guest/src/kmod/{identity,peer,transfer}.rs
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xffffffc010000000 --start-address=0xffffffc010489928 --stop-address=0xffffffc010489968 /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-arm64-image.bin
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --adjust-vma=0xffffffc010000000 --start-address=0xffffffc01036fda4 --stop-address=0xffffffc01036fec4 /mnt/build/polytime-own-runtime/management-firmware/management-2026.2.2-arm64-image.bin
```
