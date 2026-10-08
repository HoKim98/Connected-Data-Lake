# 사용자 페이지의 PDMA 요청 소유권

공식 `src/npu_pdma.c:440–505`의 `npu_pdma_iov_get_user_pages`는 24B scatter element의 사용자 VA에 `pin_user_pages_fast`를 적용한다. device→host 방향은 `FOLL_WRITE`, host→device 방향은 flag0을 사용한다. `kvmalloc_array`는 page pointer 배열, `sg_alloc_table_from_pages`는 SG table, `dma_map_sgtable`은 PCI IOVA를 제공한다. 유효 pin 수는 element의 page 수와 일치한다.

공식 `npu_pdma_dma_io`는 길이0 element를 건너뛰고 전체 byte0에 결과0을 준다. 전체 길이는 `PLDA_DMA_LENGTH_MAX` 안에 둔다. `__npu_dma_desc_segment_alloc`은 coherent descriptor 공간을 `KMALLOC_MAX_CACHE_SIZE` 범위의 묶음으로 만들고 할당 폭을 PAGE_SIZE까지 이진 축소한다. `npu_pdma_iov_cleanup_request`는 descriptor, SG DMA mapping, page pin을 소유자에게 돌린다.

자체 `pdma_user.c::furiosa_user_map_create_request`는 요청 범위에 page pin·SG·DMA mapping·mm reference를 생성한다. 장치→host 방향은 `FOLL_WRITE`를 적용한다. 각 mapping은 최대32MiB이며 page 수는 `ceil(((user mod PAGE_SIZE)+length)/PAGE_SIZE)`다. `furiosa_user_map_create`의 재사용 mapping은 `FOLL_LONGTERM`, `mmu_interval_notifier`와 notifier가 세우는 무효화 flag를 사용한다. `furiosa_user_map_matches/sync_for_device`는 notifier 상태와 제출자의 mm을 소비한다.

| 요청 객체         | 입력                          | 장치 주소                                       | 반환                                                              |
| ----------------- | ----------------------------- | ----------------------------------------------- | ----------------------------------------------------------------- |
| `UserRegion`      | user pointer·length·direction | `furiosa_user_map_segment`의 SG IOVA            | `release_user_region`의 CPU cache 동기화, DMA unmap·unpin·mm 반환 |
| `ChannelRequest`  | scatter count·array pointer   | `_snapshot`, `_parts`, `users`, DMA-BUF mapping | `channel_dma_finish`의 chain·mapping·lease 회수                   |
| `DescriptorPages` | `SgPart` 배열                 | 32B record의 coherent IOVA                      | `release_sg_chain`의 channel reserve                              |

`sg_alloc_table_from_pages_segment`의 `max_segment=0x00ffffff`는 4KiB page에서 `0x00fff000` 단위로 정렬된다. `pdma_user.c`는 DMA 합쳐진 entry도 24bit 길이 상한으로 나누고 PCI 주소 끝을 `2^47` 안에 둔다. 장치→host의 page 반환은 `unpin_user_pages_dirty_lock(...,true)`를 사용한다. io-wq 문맥은 요청 pin→START를, module completion work는 STATUS/PRC→STOP→반환을 소유한다. 레지스터는 [PDMA_PRC_LENGTH.md](PDMA_PRC_LENGTH.md), CQE는 [IO_URING_CMD.md](IO_URING_CMD.md)에 있다.

```sh
ssh furiosa-npu-sandbox 'sed -n "214,267p;440,505p;679,706p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
rg -n 'furiosa_user_map_create_request|pin_user_pages_fast|sg_alloc_table_from_pages_segment|furiosa_user_map_destroy' examples/furiosa-npu-driver-rngd/guest/src/kmod/pdma_user.c
rg -n 'acquire_user_region|release_user_region|channel_dma_async|channel_dma_finish' examples/furiosa-npu-driver-rngd/guest/src/kmod/{transfer,node}.rs
```
