# BAR0 PDMA mmap·주소·HOST latch 초기 경계

2026-09-28 원형 source, 자체 R7 source, 현재 팀의 MMIO 관측을 연결했다.
원형 A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`.
자체 C=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module`.
공통 D=`examples/furiosa-npu-driver-rngd/guest/src`.
CONTROL/STATUS/HOST 비트는 [PDMA_FIELDS.md](PDMA_FIELDS.md), 완료·모듈 인계는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md)를 따른다.

## PCI resource와 register 주소

PF source A `npu_fn_config.h:29…38`은 bridge offset0x40000000, bridge interrupt offset0을 지정한다.
`npu_pdma_pci.c::npu_pdma_dev_ioremap:588…607`은 pci_resource_start/len(pdev,0)로 BAR0 전체를 ioremap한다.
pdma_base=bar0+0x40000000이며 `plda_readl:110…119`는 bridge 상대 register offset을 더한다.
C `Bridge::attach:843…863`는 pci_iomap(device,0,0), `Bridge::read:1153…1163`은 readl(bar0+absolute_offset)이다.
따라서 PF HOST의 CPU 물리 주소는 BAR0_START+0x4000018c, sysfs resource0 file offset은0x4000018c다.

| 대상 | resource0 file offset | 4KiB page 내부 offset |
|---|---|---|
| PLDA bridge | 0x40000000 | 0 |
| IMASK_LOCAL / ISTATUS_LOCAL | 0x40000180 /184 | 0x180 /184 |
| IMASK_HOST / ISTATUS_HOST | 0x40000188 /18c | 0x188 /18c |
| channel c SRCPARAM / DESTPARAM | 0x40000400 /404+0x40c | 0x400 /404+0x40c |
| channel c SRCADDR / DESTADDR | 0x40000408 /410+0x40c | 0x408 /410+0x40c |
| channel c LENGTH | 0x40000418+0x40c | 0x418+0x40c |
| channel c CONTROL / STATUS | 0x4000041c /420+0x40c | 0x41c /420+0x40c |
| channel c PRC_LENGTH | 0x40000424+0x40c | 0x424+0x40c |

c=0…7이다. 두 항목을 나란히 적은 행의 양쪽 주소에 같은0x40c를 더한다.
예: ch6 CONTROL/STATUS/PRC=0x4000059c/5a0/5a4, ch7=0x400005dc/5e0/5e4다.
모든 PLDA/channel 항목은 resource0의 offset0x40000000에서 시작하는 한4KiB page 안에 들어간다.
현재 주소식은 PF다. A VF compile 분기는 bridge interrupt offset0x3000을 더해 HOST=0x4000318c를 사용한다.
VF channel accessor는 PCIE_DMA_OFFSET0x400을 빼고 logical channel stride를 더한다(`npu_pdma_pci.c:145…158`).

## BAR 선택과 aperture

A `npu_bar_ncdev.c::__npu_bar_ncdev_mmap:64…105`은 선택 BAR의 start+file offset을 PFN으로 내리고 uncached mapping을 게시한다.
`npu_mgmt.c:762…770`의 resource start/end는 pci_resource_start/end 그대로다.
전용 `/dev/rngd/npuXbar0`, bar2, bar4는 node의 BAR 번호를 선택한다.
A management node의 mmap은 high40bit selector와 low40bit offset을 사용한다.
`npu_mgmt_uapi.h:31…34`의 selector는0,2,4이며 `npu_mgmt_ncdev.c:143…160`이 selector를 분리한다.
즉 management mmap byte offset=`(BAR_INDEX<<40)|BAR_OFFSET`이다. BAR0 HOST는0x4000018c, BAR2의 local offset0x1000은 management offset0x20000001000이다.

D `node.rs:284…286,1024…1033`은 전용 window node에 BAR0/2/4를 고정한다.
C `node_mmap:1280…1319`는 vm_pgoff<<PAGE_SHIFT를 byte offset으로 계산한다.
`resource:1822…1837`은 해당 BAR의 start/len을 읽고 `map_window:1761…1796`이 `(start+offset)>>PAGE_SHIFT`를 매핑한다.
PLDA 접근은 BAR0의 기존 PCI aperture를 직접 사용한다. 이 read/write 함수의 추가 ATR/window selector 게시 수는0이다.
BAR2는 PE address space다(A `npu_mgmt.c::__mgmt_bar2_ioremap:609…641`). BAR4는 HBM 공간이다.
PLDA ISTATUS_LOCAL의 bits16…19=a_atr_evt,20…23=p_atr_evt,24…31=pm_msi_int는 translation event 상태다(`plda_regs.h:125…144`).
이 local event bit과 BAR index 선택은 각각 상태값과 주소 선택값으로 연결한다.

## Linux sysfs RO 접근 계약

현재 실행 환경의 BDF를 사용해 `/sys/bus/pci/devices/<BDF>/resource`와 `resource0`를 고른다.
resource 첫행은 BAR0의 host physical start/end/flags, 세 번째 행은 BAR2다.
[Linux PCI sysfs 문서](https://docs.kernel.org/PCI/sysfs-pci.html)는 MEM resourceN을 mmap으로 제공하고 I/O-port resourceN에는 read/write를 제공한다.
[Linux7 pci-sysfs.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/pci/pci-sysfs.c)의 pci_create_attr:1177…1183은 이 분기를 게시한다.
RO mmap은 resource0 O_RDONLY, PROT_READ, MAP_SHARED, length0x1000, file offset0x40000000을 사용한다.
HOST의32bit little-endian 읽기는 mapped_page+0x18c다. 같은 mapping에서 channel CSR 표의 offset을 읽는다.
sysfs resource0의 mapping 함수는 pci_mmap_resource_uc이며 resource0_wc는 prefetchable WC mapping 경계다.
LOCKDOWN_PCI_ACCESS와 exclusive iomem 조건은 sysfs mmap의 Linux 접근 조건이다(`pci-sysfs.c:1037…1057`).

기존 CLI의 대안은 `busybox devmem PHYSICAL_ADDRESS 32`다.
현재 alias의 BusyBox1.36.1은 devmem applet을 제공한다. PHYSICAL_ADDRESS=현재 BAR0_START+원하는 file offset이다.
[BusyBox devmem source](https://raw.githubusercontent.com/mirror/busybox/master/miscutils/devmem.c)는 ADDRESS/WIDTH 두 인자에서 O_RDONLY/PROT_READ와 volatile u32 read를 사용한다.
VALUE 인자는32bit write 경계를 선택한다. 현재 작업은 source·metadata 읽기를 수행했고 실제 MMIO를 root가 소유했다.

## 현재 네 카드 RO→W1C→readback

현재 팀의20:17:50 UTC 관측은 resource0 page의 RO mapping에서 수집했다.
네 카드 HOST+0x18c=0xfc, 모든8channel CONTROL=0x030023a8이었다.
npu0/1의 ch0/1 STATUS는1, npu2/3의 ch1 STATUS는0x40(user stop)이었다.
ch0 PRC_LENGTH=419840, ch4…7 PRC_LENGTH=402176을 관측했다. ch1의 진행 byte 수는 각 카드에서 따로 읽었다.
HOST0xfc는 end bits2…7이다. 같은 page의 CONTROL.START0과 HOST latched end를 함께 관측했다.
이 관측은 앞선 네 카드 PCI FLR 뒤 HOST latch가 유지되는 현재 인계 경계를 닫았다.

## 같은 boot 재설치·function reset 경계

현재 팀은 같은 boot에서 R7 serve 종료와 use count0, HOST0xff→W1C0, 모든 START0을 수집했다.
R7 제거→원형 모듈 설치→같은 SDK3 시작은 engine init−5를 반환했다.
root가 전달한 원형 DMA 종료 값은 ch0/npu3와 ch3/npu2의 STATUS0·START1·CONTROL0x030023a9·해당 HOST END였다.
그 뒤 HOST0, LOCAL0x40000000, 모든 channel CONTROL0x030023a8·STATUS1을 읽었다.
LOCAL0x40000000은 plda_regs.h:126…144의 pm_msi_int 영역 bit6이다. HOST DMA end/error 영역과 별도 필드로 유지한다.

| 경계 | source가 게시하는 상태 | source 위치 |
|---|---|---|
| R7 제거 |peer·admin 해제, transfer refs0, IRQ/BAR 해제, BME0·PCI disable |C identity.rs:1112…1159 |
| R7 Bridge 해제 |free_irq, pci_free_irq_vectors, BAR0 unmap |C transfer.rs:994…1031 |
| 원형 probe |MEM enable, BME1, DMA47bit, BARmap, channel direction, IRQsetup |A npu_pdma_pci.c:663…689,1207…1234 |
| 원형 channel init |각 channel resource와 source/dest direction defaults |A npu_pdma_pci.c:185…235 |
| 원형 IRQ setup |HOSTmask0와 MSI-X channel handler |A npu_pdma_pci.c:872…922 |

R7 teardown과 원형 probe의 channel STATUS/SG engine reset 게시 수는0이다.
R7 attach:901…913은 HOST/LOCALmask0을 쓴다. 원형 IRQ setup은 HOSTmask0을 다시 쓴다.
두 module의 PCI ATS enable/disable 호출 수는0이며 remote TLP의 bits16…18은 각 전송의 ATS 값으로 정한다.
각 DMA start는 source/dest parameter·address·length·CONTROL을 새로 쓴다(A:477…523,C:1060…1130).
이 인계는 소프트웨어 IRQ/BME/주소를 다시 게시하면서 bridge의 완료 latch와 내부 SG 실행 상태를 보존하는 경계다.

guest의 표준 `/sys/bus/pci/devices/<BDF>/reset` 값1은 Linux pci_reset_function을 호출한다.
[pci-sysfs.c:1340…1358](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/pci/pci-sysfs.c), [pci.c:4864…4890](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/pci/pci.c)는 PCI state save/disable→function reset→restore와 device lock을 연결한다.
root는 guest 네 카드의 reset_method=`flr bus`, reset 값1 성공을 수집했다.
같은 원형 module bound 상태에서 HOST0→W1C0·START0 뒤 SDK3를 다시 시작했고20:50:17 UTC READY를 수집했다.
parameter60.8GiB load18.05817s, MemTotal107107116KiB와 같은 boot_id를 유지했다.
이 결과는 boot 메모리 동일 조건과 guest function reset을 함께 연결한다. 같은 boot pair 절차는 [LIVEBOOT_DRIVER_PAIR.md](LIVEBOOT_DRIVER_PAIR.md)를 따른다.

## 재현 source·metadata 읽기

```sh
ssh furiosa-npu-sandbox 'sed -n "29,38p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_fn_config.h'
ssh furiosa-npu-sandbox 'sed -n "110,158p;588,607p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "64,105p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_bar_ncdev.c'
ssh furiosa-npu-sandbox 'sed -n "143,160p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_mgmt_ncdev.c'
sed -n '843,863p;1153,1184p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/transfer.rs
sed -n '1761,1796p;1822,1837p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/node.rs
```
