# 요청 소유 SG chain

채널 io_uring opcode0/1의 입력은 `{count:u64,array_pointer:u64}`이고 각 element는 24B `{source:u64,destination:u64,length:u64}`다. 자체 `node.rs::channel_dma_prepare`는 이 배열을 `ChannelRequest._snapshot`에 고정한다. `SgChain::total`은 모든 유효 element 길이의 합이며 PLDA channel LENGTH로 게시된다. opcode3/4는 DMA-BUF attachment의 SG mapping을 요청에 둔다.

`transfer.rs::acquire_user_region`은 사용자 범위에 요청 소유 pin·SG DMA map을 만든다. 장치→host pin은 쓰기 권한을 사용한다. coherent `DescriptorPages` 한 page는 4096B와 128개 32B record를 담는다. record `i`의 IOVA는 `pages[i/128].bus+(i%128)*32`다. channel reserve가 page를 빌려주고 `release_sg_chain`이 같은 reserve에 돌린다. 공식 C `npu_pdma.c::__npu_dma_desc_segment_alloc`은 별도의 coherent segment chain을 사용한다.

| PLDA BAR0 offset        | 게시·소비 값                                  |
| ----------------------- | --------------------------------------------- |
| `0x40000408/410+0x40*c` | channel `c`의 SG source/destination list IOVA |
| `0x40000418+0x40*c`     | 전체 byte LENGTH                              |
| `0x4000041c+0x40*c`     | SG CONTROL `0x030023a9`                       |
| `0x40000420/424+0x40*c` | STATUS와 PRC_LENGTH                           |
| `0x4000018c`            | channel END/ERROR HOST latch, W1C             |

`start_sg_chain`은 list IOVA·LENGTH·CONTROL을 게시한다. `wait_sg_chain`은 HOST/STATUS와 자체 byte 진행 조건을 읽는다. `finish_sg_chain`의 STOP·HOST W1C가 사용자 IOVA·descriptor IOVA 참조의 종료 조건이다. `release_user_region`은 DMA unmap과 page 반환을 수행한다. Linux `lib/scatterlist.c::sg_alloc_table_from_pages_segment`는 `ALIGN_DOWN(max_segment,PAGE_SIZE)`를 적용하여 `0x00ffffff` 입력을 4KiB page에서 `0x00fff000`으로 낮춘다. metadata 배열은 kernel `KVVec`와 C `kvmalloc_array`가 소유한다.

descriptor bit 구조는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md), CQE 문맥은 [IO_URING_CMD.md](IO_URING_CMD.md)에 있다.

```sh
rg -n 'DescriptorPages|prepare_sg_chain|start_sg_chain|wait_sg_chain|finish_sg_chain|release_sg_chain' examples/furiosa-npu-driver-rngd/guest/src/kmod/transfer.rs
rg -n 'channel_dma_prepare|channel_dma_async|channel_dma_finish' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
```
