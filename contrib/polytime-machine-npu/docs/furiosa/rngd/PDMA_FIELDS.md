# PLDA PDMA CONTROL·STATUS·HOST 완료 계약

2026-09-28 설치 원형 드라이버와 자체 Rust의 주소·비트·상태 전이를 직접 읽었다.
원형 A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`이다.
자체 B=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module`이다.
아래 표는 레지스터 ABI와 호출 경계를 기술한다. 원형 함수 본문은 A에서 읽는다.
공개 모델 포트, source word 표, 원형 PE private argv는 [GPT_RUNTIME.md](GPT_RUNTIME.md)의 각 계약을 따른다.
kernel7 원형/R7 descriptor·시작 게시·module parameter의 직접 대조는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md)에 기록했다.

## 주소

A `src/plda_address_map.h:52…99`와 B의 `transfer.rs`가 같은 BAR0 PLDA 배치를 사용한다.
bridge base=0x40000000, channel c의 base=bridge+0x400+0x40c, c=0…7이다.

| register | bridge 기준 offset | 용도 |
|---|---|---|
| IMASK_LOCAL / ISTATUS_LOCAL | 0x180 / 0x184 | local event mask/status |
| IMASK_HOST / ISTATUS_HOST | 0x188 / 0x18c | host event mask/status |
| IMSI_ADDR / ISTATUS_MSI / ISTATUS_PM | 0x190 / 0x194 / 0x19c | MSI·전원 event |
| SRCPARAM / DESTPARAM | channel+0 / +4 | source/destination interface·TLP |
| SRCADDR_LO / HI | channel+8 / +0xc | source 주소 halves |
| DESTADDR_LO / HI | channel+0x10 / +0x14 | destination 주소 halves |
| LENGTH | channel+0x18 | request 전체 byte |
| CONTROL | channel+0x1c | 시작·종료 조건·descriptor mode |
| STATUS | channel+0x20 | 현재 channel 종료·오류 |
| PRC_LENGTH | channel+0x24 | processed length register |

ch4 CONTROL/STATUS/PRC_LENGTH=0x4000051c/520/524, ch5=0x4000055c/560/564다.
HOST event 주소는 0x4000018c이며 channel STATUS 주소와 별개다.

## CONTROL 0x030023a9

A `src/plda_regs.h:205…295`의 필드를 low bit부터 적용한다.
자체 `guest/src/transfer.rs:879…906`의 `COMBINED_START`도 같은 word를 생성한다.

| bit | 필드 | 해당 word 값 | 의미 |
|---|---|---|---|
| 0 | start | 1 | DMA 시작; 정상 종료 시 hardware가 0으로 내림 |
| 1 | pause | 0 | 실행 상태 |
| 2 | reserved | 0 | 예약 |
| 3 | sg_mode | 1 | scatter/gather descriptor 사용 |
| 4…7 | se_cond | 0xa | bit1 LENGTH 도달 + bit3 오류 종료 |
| 8…11 | irq_cond | 3 | bit0 END + bit1 ERROR event |
| 12…13 | irq_interface | 2 | PCI host processor |
| 14…22 | reserved | 0 | 예약 |
| 23 | desc_updt | 0 | descriptor update 표시 |
| 24…25 | sg_type | 3 | descriptor 하나에 source와 destination 함께 지정 |
| 26…28 | sg_id | 0 | 첫 descriptor interface PCI |
| 29…31 | sg2_id | 0 | 둘째 descriptor interface PCI |

SE condition의 상대 bit0=SOP, bit1=LENGTH, bit2=EOP, bit3=ERROR다.
IRQ condition의 상대 bit0=END, bit1=ERROR, bit2=EOP다.
SG type0=양쪽 독립 SG, 1=source SG, 2=destination SG, 3=combined SG다.
따라서 0x030023a9의 START0 word는 0x030023a8이다.
0x020023a9는 sg_type2(destination SG)를 가진 별도 word다.

## channel STATUS

A `src/plda_regs.h:382…418`, 자체 `guest/src/transfer.rs::Status:1049…1135`의 비트다.

| bit | 필드 | 읽는 의미 |
|---|---|---|
| 0 | reach_length | 요청 LENGTH 도달 |
| 1 | eop | packet 종료 관측 |
| 2 | eoc | descriptor chain 종료 |
| 3 | error | DMA 오류 |
| 4 | over_transfer | 4GiB 초과 완료 |
| 5 | reserved | 예약 |
| 6 | stop_by_usr | 사용자 stop 완료 |
| 7 | incorrect_end | buffer/descriptor release 조건이 열린 종료 |
| 8…11 | src_error | source 오류 code |
| 12…15 | reserved | 예약 |
| 16…23 | dest_error | destination 오류 code |
| 24…29 | desc_error | descriptor 오류 code |
| 30…31 | reserved | 예약 |

자체 end=(STATUS bit0 또는 bit2), error mask=0x3fff0f98, cancel=bit6이다.
STATUS0의 자체 `settle` 결과는 pending0이다. STATUS1은 reached length, STATUS4는 end of chain이다.
`settle:1160…1174`의 완료 수는 인자로 받은 submitted descriptor 수다.
레지스터 진행도 수집은 PRC_LENGTH의 별도 읽기를 사용한다.

## ISTATUS_HOST와 W1C

A `src/plda_regs.h:112…124`는 HOST word를 아래 세 영역으로 나눈다.

| bit | 영역 | channel c 선택 |
|---|---|---|
| 0…7 | dma_end | 1<<c |
| 8…15 | dma_error | 1<<(c+8) |
| 16…31 | int_request | local CPU→host CPU event |

DMA polling mask는 0xffff다. channel c의 ack mask는 `(1<<c)|(1<<(c+8))`다.
`npu_dma_process_status:711…765`는 HOST를 읽고 선택 channel의 error를 −EIO, end를 성공1로 해석한다.
error와 end가 함께 오면 −EIO가 우선이다. 관측한 선택 bit만 같은 HOST 주소에 1로 써서 지운다.
예: ch4 end는0x10, error는0x1000; ch5 end는0x20, error는0x2000이다.
`npu_dma_istatus_host_clear:296…337`도 같은 W1C를 사용하고 HOST를 다시 읽는다.
자체 B `transfer.rs::handler:1191…1255`의 write word는 `cleared & observed`다.
HOST W1C는 latched event를 소비한다. CONTROL/STATUS를 읽는 channel 진행 판단은 별도 단계다.

## parameter와 주소 경계

A `plda_regs.h:152…203`의 parameter bits0…3는 interface ID다: PCI0, AXI4M0=4.
bits16…18은 TLP type이며 translated memory request=5다.
B `Bridge::start_with_ats:1061…1135`는 ATS 방향의 host parameter에 `5<<16`을 더한다.
A `npu_address_map.h:43,57…59`는 inward HBM0xc000000000, PF base0x10000000, VF base0을 지정한다.
B `node.rs:706…819,1119…1210`의 local HBM 주소에는 PF base를 더하고 remote peer IOVA는 그대로 전달한다.
ioctl의 사용자 descriptor24B(srcu64,dstu64,sizeu32,flagsu32)는 hardware SG descriptor32B와 각각 포장한다.
hardware list는 32B 정렬과 47bit DMA 주소를 사용한다. combined SG에서 SRCADDR와 DESTADDR는 같은 list IOVA다.
descriptor length는 24bit byte 수이며 field0은 16MiB다(`guest/src/transfer.rs:659…663`). 전체 DMA LENGTH는 4GiB 미만이다.

## probe→start→poll→stop

A `npu_pdma_dev_probe:1194…1238`는 PCI enable→ioremap→boot 확인→function config→channel init→controller init→IRQ→management 순서다.
`npu_pdma_dev_pci_enable:664…690`은 PCI bus master와 47bit DMA mask를 설정한다.
`npu_hw_dma_chan_init:220…234`는 channel id/resource/used 상태를 배치하고 default parameter를 게시한다.
`npu_dma_default_setting:185…204`의 ch0…3은 AXI4M0→PCI, ch4…7은 PCI→AXI4M0이다.
`npu_setup_irqs:877…916`는 vector 최대32개를 받고 IMASK_HOST의 DMA end/error와 int_request를0으로 게시한다.
위 PDMA 초기 함수의 hardware 게시 대상은 parameter와 host mask다. channel CONTROL/STATUS는 후속 transfer 경계에서 읽는다.

`npu_pdma.c::dma_rw_work_async:415…439`는 xfer_lock→start→wait→stop→unlock→request completion 순서다.
`npu_pdma_start_request:407…411`은 combined SG와 같은 coherent list IOVA를 source/destination에 준다.
`npu_dma_transfer_start:477…526`의 게시 순서는 parameter→주소 halves→LENGTH→CONTROL.START1이다.
`npu_dma_completion_poll:768…807`은 HOST process 결과1을 성공0으로 반환한다.
`npu_dma_transfer_stop:378…475`는 해당 성공 뒤 아래 channel 상태를 처리한다.

| poll 결과 | channel 상태 | stop 처리 |
|---|---|---|
| 성공0 | START0 | true 완료 |
| 성공0 | STATUS1/START1 | software START0 게시 뒤 true 완료 |
| 성공0 | STATUS0/START1 | START0 게시→HOST ack→false |
| −ERESTARTSYS | 실행 중 | START0 게시→HOST ack→true |
| 오류/시간 초과 | error code 존재 | CONTROL0 게시→상태 재읽기→HOST ack→false |

`npu_pdma_stop_request:355…360`은 stop false를 요청 결과−EIO로 바꾼다.
기존 자체 소스 `tools/official-2026.3.1-plda-vm.patch`는 HOST end 뒤 START0까지 기다리는 경계를 추가한다.
원형 모듈 비교의 기준 경로는 위 설치 원형 함수와 같은 source다.

## 자체 start·wait와 현재 관측

B `Bridge::start_with_ats:1061…1135`는 이전 CONTROL.START0을 읽고 parameter·주소·LENGTH를 게시한다.
START 게시 직전 SeqCst fence, 게시 뒤 CONTROL read가 posted write 순서를 닫는다.
B `wait_complete_n_spin:291…321`는 STATUS end/error와 CONTROL을 함께 읽는다.
성공은 `CONTROL.START=0 && completed=submitted`다. 짧은 spin 뒤 usleep100…200µs, deadline1s를 사용한다.
이는 HOST latched end, channel end, START 자동 해제 세 시점의 위치를 드러낸다.

## 재현 읽기

프로젝트 루트에서 원형 source와 자체 source를 읽는다.

```sh
ssh furiosa-npu-sandbox 'sed -n "112,295p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_regs.h'
ssh furiosa-npu-sandbox 'sed -n "382,418p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_regs.h'
ssh furiosa-npu-sandbox 'sed -n "52,99p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_address_map.h'
ssh furiosa-npu-sandbox 'sed -n "185,337p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "378,526p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "711,807p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "877,916p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'sed -n "1194,1238p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
sed -n '1049,1174p' examples/furiosa-npu-driver-rngd/guest/src/transfer.rs
sed -n '291,321p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/qwen-host68-v4a-cdev-resched/module/transfer.rs
```
