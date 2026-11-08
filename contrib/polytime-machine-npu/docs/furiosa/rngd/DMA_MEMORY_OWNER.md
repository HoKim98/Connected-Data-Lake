# DMA 객체의 메모리 소유자

`node.rs::ChannelRequest`는 사용자 scatter 명령의 `_snapshot`, `_parts`, `UserRegion`, DMA-BUF mapping, `SgChain`, channel lease를 묶는다. PLDA STOP·CONTROL.START=0·HOST W1C는 장치 참조를 종료하는 경계다. `transfer.rs::Bridge`는 coherent page와 채널 레지스터를 소유한다.

| 객체                | 생성·주소                                                                                  | 반환 경계                                                 |
| ------------------- | ------------------------------------------------------------------------------------------ | --------------------------------------------------------- |
| 요청 사용자 mapping | `pdma_user.c::furiosa_user_map_create_request`: page pin, SG table, DMA IOVA, mm reference | `release_user_region`: DMA unmap, SG free, unpin, mm 반환 |
| descriptor page     | `transfer.rs::DescriptorPages`: 4096B coherent page, 128×32B record                        | channel reserve 또는 `Coherent::drop`의 `dma_free_attrs`  |
| DMA-BUF attachment  | fd·direction·SG table                                                                      | request의 unmap·detach                                    |
| PE host CQ          | `pe.rs::start`: coherent 4096B, bus IOVA                                                   | PE worker join·core stop·`Running::drop`                  |
| BAR4 P2P page map   | `p2pmem.rs`: PCI resource와 provider                                                       | PCI 함수 withdraw·devres 반환                             |

Linux `lib/scatterlist.c::sg_alloc_table_from_pages_segment`는 SG metadata를 page allocator와 chain에 둔다. `sg_free_table`은 `orig_nents`를 사용한다. `mm/gup.c::gup_put_folio`는 FOLL pin과 folio reference를 감소시킨다. 자체 `identity.rs::probe`는 coherent·streaming DMA mask를 47bit로 맞춘다. PCI P2P page map은 Linux `drivers/pci/p2pdma.c`와 `mm/memremap.c::memunmap_pages`의 PCI 소유권을 따른다. Linux SWIOTLB 전역 pool은 `kernel/dma/swiotlb.c`와 debugfs `io_tlb_nslabs/io_tlb_used`가 관리한다.

SG 입력 형상은 [SG_CHAIN_ADMISSION.md](SG_CHAIN_ADMISSION.md), 사용자 page flags는 [PDMA_USER_LIFETIME.md](PDMA_USER_LIFETIME.md), PE CQ는 [PE_CQE_OWNERSHIP.md](PE_CQE_OWNERSHIP.md)에 있다.

```sh
rg -n 'ChannelRequest|release_user_region|DescriptorPages|Coherent|Running' examples/furiosa-npu-driver-rngd/guest/src/kmod/{node,transfer,pe}.rs
rg -n 'furiosa_user_map_create_request|furiosa_user_map_destroy' examples/furiosa-npu-driver-rngd/guest/src/kmod/pdma_user.c
```
