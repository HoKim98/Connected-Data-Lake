# 관리 DMAengine의 HBM→SPM 전송

2026.2.2 관리 Image의 NPU_INIT 호출 `0x370698→0x36e150`은 PE별 SPM·IPC 자원을 4KiB coherent zero 페이지로 채운다. SPM record는 `Image+0x836e00+24*p`, IPC record는 `Image+0x836ec0+24*p`이며 각 record의 u64 세 항목은 `{physical,mapped_va,length}`다. SPM physical은 `0x1_00000000+0x20000000*p`, length `0x380000`; IPC physical은 SPM+`0x400000`, length `0x10000`. `0x36e1f0..0x36e218`의 SPM 896회와 `0x36e240..0x36e26c`의 IPC 16회는 `0x36dfd0`에 destination, coherent source, length `0x1000`을 준다.

이미지 경로 `0x370790→0x36e6d0→0x36e524`는 HBM source 범위 `0xC010000000..0xC01FFFFFFF`를 적용한다. `0x35d910`의 secure command 4는 source u64와 요청 길이를 입력받아 DMA 길이 u32를 출력한다. 목적지 인자는 SPM record의 physical u64이다. `0x36df54`는 `DMA_MEMCPY` cap bit 0 마스크를 `0x2d20e4` 채널 요청에 전달하며 `0x36e720→0x2d15d0`이 채널 참조를 반환한다.

`0x36dfd0..0x36e06c`의 전송 인자는 `device_prep_dma_memcpy(channel,destination,source,length,3)`이다. flags `3`은 `DMA_PREP_INTERRUPT|DMA_CTRL_ACK`이다. dma_device의 함수 포인터 offset `+224`가 prep, `+376`이 issue_pending이며 descriptor의 `+24`가 tx_submit, `+40`이 callback, `+56`이 callback_param이다. descriptor는 completion 객체를 callback_param으로 받고 `wait_for_completion_timeout(...,250 jiffies)`에 참여한다. 타임아웃 분기 `0x36e0c8..0x36e114`는 channel terminate 메서드를 호출한다.

자체 경로의 PE image는 SPM record mapping에 관리 명령 101로 놓인다([DEVICE_CLAIM.md](DEVICE_CLAIM.md)).

원형 2026.3.0 관리 Image `0x3685a4→0x2d2164`는 DMA_MEMCPY 채널을 얻는다. `0x368bb0`은 PE SPM record `{physical,mapped_va,length}`의 physical destination과 extent를 읽는다. `0x368620`은 `device_prep_dma_memcpy(channel,destination,source,length,3)`를 호출한다. `0x3687a0..0x3688f0`은 HBM image page의 DMA source mapping, descriptor 제출, issue_pending 및 completion callback을 소유한다.

| DT 노드 | PL330 본체 | 주소 상위비트 보조 자원 |
|---|---:|---:|
| `/soc/dmam@176000` | `0x176000`, 4KiB | `0x177000`, 4KiB |
| `/soc/dmap@172000` | `0x172000`, 4KiB | `0x173000`, 4KiB |

두 노드는 `arm,pl330`, 8개 DMA channel, 32개 request line을 선언한다. Image `0x2d8b70..0x2d8b7c`는 선택 controller의 resource index1을 `dmac+440`에 맵한다. `0x2d8948`은 descriptor `+104` source u64, `+112` destination u64, `+120` length u32를 쓴다.

`0x2d6bf0..0x2d6c04`는 주소 low32를 PL330 microcode의 `DMAMOV SAR=0x2bc`, `DMAMOV DAR=0xbc`에 넣는다. `0x2d7460..0x2d7704`는 선택 channel `c=0..7`의 high16을 보조 MMIO에 게시한다.

| 보조 자원 offset | u32 내용 |
|---:|---|
| `0x4+4*c` | source address bits32..47 |
| `0x24+4*c` | destination address bits32..47 |

`0x2d68f4..0x2d6920`은 PL330 `INTEN+0x20`의 `1<<c`를 세운다. `0x2d693c..0x2d6964`는 `DBGINST0+0xd08 = c<<24|DMAGO<<16`, `DBGINST1+0xd0c = microcode_bus_low32`, `DBGCMD+0xd04 = 0`을 게시한다. `DMAKILL`은 `0x2d5ee0..0x2d5efc`의 같은 debug 창을 사용한다. 완료 IRQ는 `INTCLR+0x2c`에 `1<<c`를 쓴다(`0x2d5f14..0x2d5f24`). `CS(c)=0x100+8*c`, `CPC(c)=0x104+8*c`는 channel 상태·program counter다.

2026.2.2 컨트롤러 `0x2d8870..0x2d88d8`은 descriptor의 `+104` source u64, `+112` destination u64, `+120` length u32를 쓴다. `0x2d8af0..0x2d8b04`는 보조 MMIO를 컨트롤러 구조체 `+440`에 연결한다. `0x2d73e0..0x2d75f4`는 descriptor `+108`의 source high16을 `aux+4+4*c`, `+116`의 destination high16을 `aux+0x24+4*c`에 쓴다. PL330 microcode `0x2d6b64..0x2d6b84`는 source/destination low32를 `DMAMOV SAR=0x2bc`, `DMAMOV DAR=0xbc`에 담는다.

PE `p`의 SPM physical start는 `0x1_00000000+0x20000000*p`다. 이 주소의 DAR low32는 `0x20000000*p`, 목적지 보조 word는 1이다. HBM source `S`는 SAR low32=`S&0xffffffff`, source 보조 word=`(S>>32)&0xffff`로 분리된다. 관리 Image와 DT의 register 주소는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 있다.
