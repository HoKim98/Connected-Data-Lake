# 관리 PL330 DMA controller register

관리 DT의 두 PL330 노드는 HBM→SPM 관리 DMA([MANAGEMENT_DMA.md](MANAGEMENT_DMA.md))의 controller다. 관리 Image는 `management-arm64-image.bin`(아래 Image A)과 `management-2026.2.2-arm64-image.bin`(Image B)이다.

| DT 노드            | PL330 본체       | 주소 상위비트 보조 자원 |
| ------------------ | ---------------: | ----------------------: |
| `/soc/dmam@176000` | `0x176000`, 4KiB | `0x177000`, 4KiB        |
| `/soc/dmap@172000` | `0x172000`, 4KiB | `0x173000`, 4KiB        |

두 노드는 `arm,pl330`, 8개 DMA channel, 32개 request line을 선언한다. Image A `0x2d8b70..0x2d8b7c`는 선택 controller의 resource index1을 `dmac+440`에 맵한다. `0x2d8948`은 descriptor `+104` source u64, `+112` destination u64, `+120` length u32를 쓴다. `0x2d6bf0..0x2d6c04`는 주소 low32를 PL330 microcode의 `DMAMOV SAR=0x2bc`, `DMAMOV DAR=0xbc`에 넣는다. `0x2d7460..0x2d7704`는 선택 channel `c=0..7`의 high16을 보조 MMIO에 게시한다.

| 보조 자원 offset | u32 내용                       |
| ---------------: | ------------------------------ |
| `0x4+4*c`        | source address bits32..47      |
| `0x24+4*c`       | destination address bits32..47 |

`0x2d68f4..0x2d6920`은 PL330 `INTEN+0x20`의 `1<<c`를 세운다. `0x2d693c..0x2d6964`는 `DBGINST0+0xd08 = c<<24|DMAGO<<16`, `DBGINST1+0xd0c = microcode_bus_low32`, `DBGCMD+0xd04 = 0`을 게시한다. `DMAKILL`은 `0x2d5ee0..0x2d5efc`의 같은 debug 창을 사용한다. 완료 IRQ는 `INTCLR+0x2c`에 `1<<c`를 쓴다(`0x2d5f14..0x2d5f24`). `CS(c)=0x100+8*c`, `CPC(c)=0x104+8*c`는 channel 상태·program counter다.

Image B 컨트롤러 `0x2d8870..0x2d88d8`은 descriptor의 `+104` source u64, `+112` destination u64, `+120` length u32를 쓴다. `0x2d8af0..0x2d8b04`는 보조 MMIO를 컨트롤러 구조체 `+440`에 연결한다. `0x2d73e0..0x2d75f4`는 descriptor `+108`의 source high16을 `aux+4+4*c`, `+116`의 destination high16을 `aux+0x24+4*c`에 쓴다. PL330 microcode `0x2d6b64..0x2d6b84`는 source/destination low32를 `DMAMOV SAR=0x2bc`, `DMAMOV DAR=0xbc`에 담는다.

PE `p`의 SPM physical start는 `0x1_00000000+0x20000000*p`다. 이 주소의 DAR low32는 `0x20000000*p`, 목적지 보조 word는 1이다. HBM source `S`는 SAR low32=`S&0xffffffff`, source 보조 word=`(S>>32)&0xffff`로 분리된다. 관리 Image와 DT의 register 주소는 [MANAGEMENT_SFR.md](MANAGEMENT_SFR.md)에 있다.

```sh
FW=/mnt/build/polytime-own-runtime/management-firmware
aarch64-linux-gnu-objdump -D -b binary -m aarch64 --start-address=0x2d6bf0 --stop-address=0x2d6c08 $FW/management-arm64-image.bin
strings -n 6 $FW/management-board.dtb | grep -E '^dma[mp]@17[26]000$|^arm,pl330$'
```
