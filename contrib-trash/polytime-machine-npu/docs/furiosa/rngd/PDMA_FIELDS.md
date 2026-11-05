# PLDA 채널과 인터럽트 레지스터

공식 `src/plda_address_map.h:52–99`, `src/plda_regs.h:112–418` 및 자체 `guest/src/kmod/transfer.rs::Bridge`는 PCI BAR0의 `0x40000000`에서 PLDA 레지스터를 접근한다. 채널 `c=0..7`의 기준 offset은 `0x40000400+0x40*c`다.

| 채널 상대 offset | u32 레지스터            | 입력·출력                                   |
| ---------------: | ----------------------- | ------------------------------------------- |
| `0x00/0x04`      | SOURCE_PARAM/DEST_PARAM | source·destination interface와 PCI TLP 속성 |
| `0x08/0x0c`      | SOURCE_ADDR_LO/HI       | source 또는 SG list의 u64 DMA 주소          |
| `0x10/0x14`      | DEST_ADDR_LO/HI         | destination 또는 SG list의 u64 DMA 주소     |
| `0x18`           | LENGTH                  | 요청 전체 byte 수                           |
| `0x1c`           | CONTROL                 | START, SG, stop·IRQ 조건                    |
| `0x20/0x24`      | STATUS/PRC_LENGTH       | 전송 상태·처리 byte 수                      |

PLDA 공통 offset `0x180/0x184`는 LOCAL IRQ mask/status, `0x188/0x18c`는 HOST IRQ mask/status다. `ISTATUS_HOST` bit `c`는 end, bit `c+8`은 error, bit16..31은 local CPU→host event를 담는다. 소비자는 관측 bit만 `0x4000018c`에 기록하여 W1C 처리한다.

SG CONTROL `0x030023a9`는 bit0 START=1, bit3 SG=1, bits4..7 stop condition=10, bits8..11 IRQ condition=3, bits12..13 IRQ interface=2, bits24..25 SG type=3을 담는다. `0x030023a8`은 START=0이다. PE 요청의 linear CONTROL `0x000023a1`은 `transfer.rs::start_peer_linear`가 게시한다. interface 번호는 PCI=0, AXI4M0=4다. PCI 측 parameter bits16..18의 translated-memory TLP type은 5다.

`STATUS` bit0은 LENGTH 도달, bit2는 descriptor EOC, bit3은 오류, bit6은 user STOP, bit7은 incorrect end다. source 오류 코드는 bits8..11, destination 오류 코드는 bits16..23, descriptor 오류 코드는 bits24..29다. `npu_pdma_pci.c::npu_dma_transfer_start`는 parameter→address→LENGTH→CONTROL을 게시한다. `npu_dma_completion_poll`은 HOST/STATUS를 소비하고 `npu_dma_transfer_stop`은 START와 HOST latch를 정리한다. 자체 `Bridge::start_sg_chain/finish_sg_chain`은 같은 채널 lease 안에서 이 경계를 소유한다. byte 진행 조건은 [PDMA_PRC_LENGTH.md](PDMA_PRC_LENGTH.md)에 있다.

```sh
ssh furiosa-npu-sandbox 'sed -n "112,295p;382,418p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_regs.h'
ssh furiosa-npu-sandbox 'sed -n "378,526p;711,807p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
rg -n 'start_sg_chain|finish_sg_chain|start_peer_linear|ISTATUS_HOST' examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs
```
