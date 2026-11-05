# PLDA scatter descriptor와 chain

공식 `src/plda_regs.h:46–78`과 자체 `guest/src/kmod/transfer.rs::DescriptorPages`는 little-endian 32B record를 사용한다. 채널 CONTROL의 SG mode는 source·destination 양쪽에 공통 list IOVA를 전달한다.

| byte     | 형식 | 의미                                                                     |
| -------: | ---- | ------------------------------------------------------------------------ |
| `0..3`   | u32  | hardware status writeback                                                |
| `4..7`   | u32  | bit0 status request, bits1..3 type, bits4..7 IRQ, bits8..31 length       |
| `8..15`  | u64  | bits0..3 SE, bit4 link ready, bits5..63 연결 대상 record의 32B 정렬 IOVA |
| `16..23` | u64  | source DMA address                                                       |
| `24..31` | u64  | destination DMA address                                                  |

length field의 폭은 24bit이며 field 0은 16MiB를 지정한다. list IOVA는 32B 정렬이며 host DMA mask는 47bit다. 공식 C의 bitfield `next` 값은 `IOVA>>5`이고 packed u64 word는 정렬된 IOVA를 담는다.

공식 `npu_pdma.c::__npu_dma_desc_segment_alloc/npu_pdma_iov_setup_desc`는 coherent descriptor를 만들고 SG segment를 최대 16MiB record로 분할한다. data record의 마지막은 head를 가리키는 dummy record로 이어진다. 채널 LENGTH는 data record 길이의 합이다. 자체 `DescriptorPages::prepare_sg_chain`은 채널 lease가 빌려준 coherent page에 data record를 쓰고 `SgChain{descriptors,count,total}`을 만든다.

| 구성      | data CONTROL                                                     | next u64                              | terminal           |
| --------- | ---------------------------------------------------------------- | ------------------------------------- | ------------------ |
| 공식 C    | `length_field<<8`                                                | `next_IOVA\|0x10`                     | dummy→head         |
| 자체 모듈 | 중간 `(length_field<<8)\|0x21`, 마지막 `(length_field<<8)\|0x31` | 중간 `next_IOVA\|0x18`, 마지막 `0x0a` | 마지막 data record |

공식 coherent record의 status request·type·IRQ·SE 설정값은 0이다. 자체 record는 status request=1과 연결 IRQ2/SE8·terminal IRQ3/SE10을 담는다. 두 경로는 SG 채널 CONTROL `0x030023a9`와 전체 LENGTH를 게시한다. `Bridge::finish_sg_chain`의 STOP은 coherent descriptor page를 채널 reserve로 반환하는 경계이며 사용자 mapping은 [PDMA_USER_LIFETIME.md](PDMA_USER_LIFETIME.md)가 소유한다.

```sh
ssh furiosa-npu-sandbox 'sed -n "46,78p" /usr/src/furiosa-driver-rngd-2026.3.1/src/plda_regs.h'
ssh furiosa-npu-sandbox 'sed -n "214,267p;522,614p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
rg -n 'DescriptorPages|prepare_sg_chain|start_sg_chain|finish_sg_chain' examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs
```
