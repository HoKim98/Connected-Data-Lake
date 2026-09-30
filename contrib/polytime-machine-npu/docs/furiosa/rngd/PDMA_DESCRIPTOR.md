# PDMA descriptor·게시·완료 경계

2026-09-28 현재 설치 원형 source와 자체 R7 source의 hardware 입력을 직접 대조했다.
원형 A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`.
자체 C=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module`.
공통 D=`examples/furiosa-npu-driver-rngd/guest/src/transfer.rs`.
원형 kernel7 ko=`/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
자체 R7 ko=`/mnt/build/polytime-goal2-gpt/own-r-module-7.0.0-30/furiosa_rngd.ko`.
레지스터 주소·CONTROL·STATUS·W1C는 [PDMA_FIELDS.md](PDMA_FIELDS.md), CPU logits 경계는 [SAMPLING_RUNTIME.md](SAMPLING_RUNTIME.md)를 따른다.
이 문서는 각 입력 필드와 전이를 기술한다. 원형 함수 본문은 A에서 읽는다.

## 32B hardware descriptor

A `src/plda_regs.h:46…78`, D `Descriptor::encode:633…681`의 little-endian 배치다.

| offset | 폭 | 필드 |
|---|---|---|
| 0 | u32 | hardware status writeback |
| 4 | u32 | bit0 status_req, bits1…3 type, bits4…7 IRQ, bits8…31 length |
| 8 | u64 | bits0…3 SE, bit4 next_ready, bits5…63 aligned next IOVA |
| 16 | u64 | source DMA 주소 |
| 24 | u64 | destination DMA 주소 |

next 주소는 32B 정렬이며 C bitfield에는 `IOVA>>5`, D packed word에는 정렬 IOVA 자체를 넣는다.
length는 24bit byte 수다. 0은 16MiB를 표현한다. 양쪽 주소는 47bit DMA mask를 따른다.
combined SG에서 channel SRCADDR/DESTADDR는 동일한 descriptor list IOVA다.

## 원형 data+dummy와 R7 terminal

A `npu_pdma.c::__npu_dma_desc_segment_alloc:214…241`는 coherent memory를 GFP_ATOMIC으로 확보한다.
`npu_pdma_iov_setup_desc:522…614`는 각 SG 길이를 최대16MiB로 나누고 data descriptor 수에 dummy 하나를 더한다.
descriptor memory는 PAGE_ALIGN, 큰 allocation은 KMALLOC_MAX_CACHE_SIZE로 분할한다.
data descriptor에 length/next_ready/next_addr/src/dest를 게시한다.
마지막 dummy는 next_ready1과 첫 list 주소를 받아 head로 돌아가는 고리를 만든다.
`npu_pdma_uring_cmd.c::npu_pdma_iov_setup_desc_dmabuf:45…179`와 `npu_pdma_remote.c:185…258`도 이 종료 구조를 사용한다.

Linux7 coherent 할당 초기값은 0이다: [dma-iommu.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/iommu/dma-iommu.c)의 iommu_dma_alloc은 __GFP_ZERO를 더하고, [direct.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/kernel/dma/direct.c)의 dma_direct_alloc은 CPU memory를 0으로 채운다.
따라서 위 원형 builder의 status_req/type/IRQ/SE는 초기0을 유지하고 channel CONTROL이 LENGTH 종료와 IRQ를 설정한다.
dummy의 length/src/dst도 초기0이다. dummy로 넘어가기 전에 request 전체 LENGTH 도달이 channel 종료 조건을 제공한다.

C `Coherent::allocate:87…96`는 GFP_KERNEL/attrs0의 dma_alloc_attrs를 사용한다.
`copy_user_direct:474…579`는 data 수×32B를 확보하고 마지막 next를0으로 선택한다.
각 data를 D `Transfer::descriptor:750…779`로 포장하며 추가 dummy 수는0이다.
각 descriptor는 status_req1/type0을 사용한다. 마지막 IRQ3/SE0xa, 중간 IRQ2/SE8을 명시한다.

| 입력 | 원형 A | 자체 R7 C+D |
|---|---|---|
| data control word | length_field<<8 | 중간 `(length_field<<8)\|0x21`, 마지막 `…\|0x31` |
| data next word | next_IOVA\|0x10 | 중간 next_IOVA\|0x18, 마지막0x0a |
| 최종 구조 | data→dummy→head | 마지막 data→next0 |
| descriptor status writeback 요청 | 0 | 1 |
| request 전체 LENGTH | data byte 합 | data byte 합 |
| channel CONTROL | 0x030023a9 | 0x030023a9 |

단일 descriptor로 1,608,704B를 담으면 length_field=0x188c00이다.
원형 control=0x188c0000, R7 final control=0x188c0031이다.
IRQ/SE의 채널 필드와 descriptor 필드는 각각 자기 word에 들어간다.

## 시작 게시와 event 소비

A `npu_pdma.c::npu_pdma_start_request:407…411`은 combined SG list와 전체 길이를 channel start로 전달한다.
A `npu_pdma_pci.c::npu_dma_transfer_start:477…526` 순서는 direction parameter→주소 halves→LENGTH→CONTROL.START1이다.
마지막 writel 뒤 preempt_enable을 거쳐 호출자에게 돌아간다. 후속 HOST read는 같은 BAR의 read다.
C `Bridge::start_with_ats:1060…1134`는 이전 CONTROL.START0을 먼저 읽는다.
같은 register 게시 순서를 사용하고 CONTROL 게시 직전 SeqCst fence, 게시 직후 CONTROL read를 수행한다.
PCI→AXI4M0는 SRCPARAM0/DESTPARAM4, AXI4M0→PCI는4/0이다.
양쪽 remote ATS 방향은 host parameter의 TLP bits16…18에5를 넣는다.
원형 HOST bit은 `dma_ch_start+hw_chan.id`로 선택한다(`npu_pdma_pci.c:69…72,711…719`).

| 완료 판단 | 원형 A | 자체 R7 |
|---|---|---|
| 첫 종료 입력 | ISTATUS_HOST의 선택 end bit | channel STATUS end와 CONTROL |
| HOST W1C | 선택 end/error를 읽은 뒤 즉시1 게시 | IRQ handler의 observed end/error만1 게시 |
| 성공 기준 | poll positive→0, 후속 stop 판정 | STATUS 종료·오류0·CONTROL.START0 |
| STATUS0/START1 | stop START0→HOST ack→false→request−EIO | pending으로 계속 기다림 |
| STATUS1/START1 | stop START0 뒤 성공 | START0까지 기다림 |
| deadline | Makefile의1000ms | C의 DMA_TIMEOUT_NS=1s |

A `npu_dma_process_status:711…765`, `npu_dma_completion_poll:768…797`, `npu_dma_transfer_stop:378…475`, `npu_pdma_stop_request:355…360`이 이 전이를 연결한다.
C `wait_complete_n_spin:290…321`과 D `settle:1160…1174`가 STATUS0을 pending으로 처리한다.
원형 HOST end0xc0은 ch6+ch7 event다. ch6의 ack는 관측한0x40 및 error0x4000을 고른다.
원형 HOST mask와 R7 HOST/local mask의 초기 DMA mask는0이다.
원형 DMA ISR은 IRQ_NONE을 반환하고 poll이 HOST event를 소비한다. R7은 STATUS polling과 HOST IRQ ack를 각각 수행한다.

## 현재 관측과 연결

## R7 완료 뒤 원형 모듈 인계

C의 성공 `wait_complete_n_spin:290…321`은 CONTROL/STATUS를 읽고 Ok를 반환한다.
`quiesce:817…830`은 CONTROL.START0을 게시·재읽고, `uninstall:997…1027`은 IRQ handler를 해제한다.
`release:1034…1043`은 IRQ vectors/BAR mapping을 해제한다. 이 네 경로의 HOST W1C 게시 수는0이다.
HOST W1C는 IRQ `handler:1197…1256`의1251 한 곳에 있다.
handler는 관측한 각 channel end/error를 모아 `observed & cleared`를 쓴다.
예: observed0xff에서 handler가 실행되면 W1C0xff를 게시하고 end bits0…7을 지운다. upper int_request는 별도 event 경계를 유지한다.
attach는 IMASK_HOST0/local0을 게시한다. polling 성공은 end latch를 소비하는 handler 호출과 별개 경로다.

A `npu_setup_irqs:878…916`와 `npu_dma_transfer_start:477…526`의 HOST W1C 게시 수는0이다.
probe는 IMASK_HOST0과 그 mask readback을 게시한다. start는 CONTROL.START1 뒤 호출자에게 돌아간다.
HOST 첫 W1C는 `npu_dma_process_status:749`의 관측 선택 bit다.
따라서 start 전 HOST0xff를 가진 ch0의 직접 경로는 old end0→새 START1→poll success→STATUS0/START1 stop false→request−EIO다.
W1C0x1 뒤 HOST word는 다른 latched bits0xfe를 유지한다. channel stop은 START0을 게시하고 선택 channel event를 다시 소비한다.
현재 팀은 SDK3+원형kernel7 첫 PE firmware 요청에서 네 카드 모두 ch0 STATUS0/CONTROL0x030023a9/HOST0xff 및 copy_pe_fw EIO를 관측했다.
A `npu_pdma_ioctl.c::npu_pdma_copy_pe_fw:76…136`의 firmware 업로드도 PDMA wait/stop 요청 경로를 사용한다.
이 값은 위 old-latch 경로와 연결되는 현재 관측이다. 시작 전 HOST 수치는 해당 배포의 register 읽기 경계에서 고른다.
자체 종료 후 ack 진입점은 성공 CONTROL0/STATUS end 직후다: 선택 channel observed end/error W1C→HOST readback→return.
이 순서는 완료된 DMA의 latched event를 소비하고 다음 모듈의 첫 poll 경계를 정돈한다.
현재 비교 실행의 공통 초기 조건은 root의 표준 PCI reset이다: active handles0, reset_method=`flr bus`, 네 카드의 `/reset=1` 완료.
root는 이 경계 뒤 원형 kernel7+SDK3의 동일 IRQ split VM을 20:13:29 UTC에 시작했다. 최초 firmware/후속 transfer 결과는 같은 실행 경계에서 수집한다.
kernel7 io_uring callback/완료값/cleanup 순서는 [IO_URING_CMD.md](IO_URING_CMD.md)에 기록했다.
resource0 주소식과 네 카드 RO→HOST W1C→readback의 실제 배포 경계는 [BAR_PDMA_ACCESS.md](BAR_PDMA_ACCESS.md)에 기록했다.

## 원형 module parameter

원형 ko의 `modinfo -p`도 아래5개를 출력한다.

| 이름 | source 기본값 / 권한 | 초기 동작과 source |
|---|---|---|
| aspm_en | false /0644 | true에서 parent/device ASPM L1 게시; false는 현재 link 설정 유지; pdma.c67, pci.c640…686 |
| no_bus_reset | false /0644 | true는 PCI_DEV_FLAGS_NO_BUS_RESET 설정, false는 flag 해제; pdma.c71, pci.c1184…1189 |
| dpc_enable | true /0644 | true에서 pci_dpc_enable 호출; pdma.c75, pci.c1171…1175 |
| acs_dt | −1 /0644 | −1 현재 ACS 유지,0 DirectTrans 해제,1 설정; pdma.c79, pci.c1177…1181 |
| p2pmem_enable | true /0444 | BAR4 HBM p2pmem ncdev 등록 선택; p2pmem_ncdev.c31…33,225…249 |

`npu_set_quirks`는 probe의 management 초기화 뒤 PCI flags를 설정한다(`npu_pdma_pci.c:1244`).
이 옵션들은 PCI link/quirk/BAR4 등록 경계를 고른다. HOST poll/ack와 descriptor builder의 입력식은 위 함수가 유지한다.
`src/Makefile:45`의 CONFIG_NPU_PDMA_DMA_TIMEOUT_MS=1000과 `npu_pdma.h:55`가 poll deadline을 연결한다.
CONFIG_NPU_PDMA_USE_INTERRUPTIBLE_WAIT는 pending signal의 종료를 고르는 compile 조건이다.
로드 시 CLI 형식은 `insmod furiosa_rngd.ko aspm_en=0 no_bus_reset=0 dpc_enable=1 acs_dt=-1 p2pmem_enable=1`이다.
현재 VM/card 배포는 root가 직렬로 소유한다.

## 재현 읽기

프로젝트 루트에서 원형 source와 현재 R7 source를 읽는다.

```sh
ssh furiosa-npu-sandbox 'sed -n "46,78p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_regs.h'
ssh furiosa-npu-sandbox 'sed -n "214,241p;522,614p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
ssh furiosa-npu-sandbox 'sed -n "45,179p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_uring_cmd.c'
ssh furiosa-npu-sandbox 'sed -n "378,526p;711,797p;1171,1190p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
ssh furiosa-npu-sandbox 'grep -n module_param /usr/src/furiosa-driver-rngd-2026.3.1/src/*.c'
ssh furiosa-npu-sandbox 'modinfo -p /mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko'
sed -n '633,681p;750,779p;1160,1174p' examples/furiosa-npu-driver-rngd/guest/src/transfer.rs
sed -n '290,321p;474,579p;1060,1134p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/transfer.rs
```
