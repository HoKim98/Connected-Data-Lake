# DMA 메모리 소유권과 부팅별 회수 경계

현재 대상은 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4g-cdev-iowq-chain/module`의 R13이다. 아래 행 번호는 이 디렉터리의 소스와 Linux v7.0 원문을 사용한다. 장치 실행값은 현재 팀 root가 직접 전달한 값이다. R13의 요청 pin, SG, descriptor reserve, PE CQ, P2P page map과 커널 글로벌 DMA 풀을 각각의 소유 객체에 연결한다.

## R13 객체별 할당·종료

| 객체 | 생성 | 종료와 소유 범위 |
|---|---|---|
| 사용자 request map | `pdma_user.c:123..168`: map, mmgrab, page 배열, short-term pin, SG, DMA map | `:54..69`: DMA unmap → SG free → unpin → 두 배열 free → mmdrop → map free |
| 준비 중 request map | `pdma_user.c:114..220`: 단계별 생성 | `:222..235`: 성공한 단계의 반대 순서로 회수; 부분 pin은 `:155..159`에서 먼저 회수 |
| PLDA descriptor pages | `transfer.rs:154..175`: 128개의 32B descriptor마다 coherent 4KiB page 하나 | `:426..429`: STOP 뒤 채널 reserve로 반환; `Bridge::drop :341..355`에서 reserve 회수 |
| request·channel lease | `node.rs:1051..1081`: blocking io-wq가 한 request의 START와 종료를 소유 | `channel_dma_finish :1288..1327`: wait → STOP → descriptor 반환 → user map 해제 → DMA-BUF·lease 해제 → 객체 drop |
| coherent data/descriptor | `transfer.rs:95..107`: DMA allocation | `Coherent::drop :111..116`: 같은 device/size/address/bus로 DMA free |
| PE host CQ | `pe.rs:434`: coherent CQ 생성 | `stop :1026..1050`: worker join → peer DMA drain → NPU_DEINIT → Running drop; `:351..361`에서 BAR unmap과 CQ free |
| P2P BAR4 allocation | `p2pmem.rs:108..162`: 범위 계산, provider 등록, PCI pool allocation | `node.rs:2372` → `p2pmem::detach :170..181`: PCI pool allocation 반환; provider page map은 PCI unbind의 devres가 회수 |

`transfer.rs:384..388`은 CPU sync 결과와 함께 `UserRegion` 소유를 종료한다. 오류 반환에도 Rust drop이 해당 인자의 `MappedUser`를 종료한다. C destroy는 입력 page_count 전체를 unpin한다. [Linux GUP](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/gup.c)의 `gup_put_folio :102..114`는 FOLL release 카운터와 folio reference를 함께 감소시킨다.

## SG의 raw page와 P2P의 vmemmap

[Linux scatterlist](https://raw.githubusercontent.com/torvalds/linux/v7.0/lib/scatterlist.c) `sg_kmalloc :155..171`은 최대 entry chunk에 raw 4KiB page를 사용한다. `sg_kfree :174..180`이 같은 chunk를 free_page로 반환한다. `sg_alloc_table_from_pages_segment :581..596`은 생성 실패 때 append 전체를 회수하고, 성공 때 orig_nents를 완성된 표에 전달한다. `sg_free_table :259..262` → `__sg_free_table :198..237`이 orig_nents와 NEXT chain을 따라 모든 metadata chunk를 회수한다. raw SG page의 사용량은 Slab과 별도인 page allocator 범주이다.

`guest/src/node.rs:78..79,582..593`의 P2P extent는 카드당 `min(BAR4_len,48GiB)-512MiB`이다. BAR4 길이가 48GiB 이상이면 네 카드의 extent는 190GiB이며, page당 struct page 64B 가정에서 vmemmap은 약2.96875GiB이다. 이 계산은 probe 시점의 metadata 비용을 나타낸다.

P2P의 종료 소스는 PCI driver 수명에 연결된다. R13 `identity.rs:707`이 pci_unregister_driver를 실행하고, `remove :1169..1194` → `tear_down :1112..1160` → `node::withdraw` → P2P allocation 반환을 수행한다. [Linux driver core](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/base/dd.c) `:1344..1349`가 remove 뒤 `device_unbind_cleanup :608..610`의 devres_release_all을 실행한다. [P2PDMA](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/pci/p2pdma.c) `:433`의 devm page-map 생성은 [memremap](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/memremap.c) `:374..387`에 종료 action을 등록한다. `memunmap_pages :112..126`은 모든 reference 종료를 기다린 뒤 arch_remove_memory를 호출한다. [Sparse memory](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/sparse.c) `:857..859`는 memmap_pages 감소와 vmemmap_free를 수행한다. 반복 unbind의 정상 경로는 매번 이 page map을 회수한다.

## 글로벌 SWIOTLB와 실제 주소 폭

`guest/src/identity.rs:117,778..779`는 DMA 주소 폭 47을 반환한다. R13 `module/identity.rs:805..813`은 `(1<<47)-1`을 dma_set_mask_and_coherent에 전달한다. 104GiB VM RAM은 이 주소 범위 안에 들어간다.

[Linux SWIOTLB](https://raw.githubusercontent.com/torvalds/linux/v7.0/kernel/dma/swiotlb.c) `:819..825`는 device를 글로벌 io_tlb_default_mem에 연결한다. `swiotlb_find_slots :1219..1242`는 여유 슬롯 소진 때 증가 worker를 예약하고 개별 transient pool도 생성한다. `swiotlb_dyn_alloc :733..746` → `add_mem_pool :305..311`은 글로벌 pool list와 nslabs를 증가시킨다. unmap `:1550..1564`는 transient pool을 회수하거나 일반 pool의 슬롯을 반환한다. 이 소스는 글로벌 pool의 긴 수명을 설명하며, 실제 pool 크기로 해당 부팅의 RAM 비용을 구분한다.

직접 DMA의 bounce 분기는 [direct.h](https://raw.githubusercontent.com/torvalds/linux/v7.0/kernel/dma/direct.h) `:80..105`의 forced bounce, DMA 주소 범위, kmalloc DMA-safe 조건이다. IOMMU SG의 bounce 분기는 [dma-iommu.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/iommu/dma-iommu.c) `dev_use_sg_swiotlb :603..626`의 untrusted PCI device와 DMA-safe alignment 조건이다. 47비트 설정 자체의 의미와 이 분기의 실행 여부를 별도로 기록한다.

다음 RO 필드는 커널이 제공하는 실제 pool 크기와 사용량이다. SLOT_SIZE는 [swiotlb.h](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/swiotlb.h)의 IO_TLB_SHIFT=11, 즉 2048B이다. debugfs 생성은 `swiotlb.c:1729..1749`에 연결된다.

```sh
cat /sys/kernel/debug/swiotlb/io_tlb_nslabs /sys/kernel/debug/swiotlb/io_tlb_used /sys/kernel/debug/swiotlb/io_tlb_used_hiwater
cat /proc/meminfo
rg 'nr_foll_pin_acquired|nr_foll_pin_released|nr_memmap_pages|nr_memmap_boot_pages|nr_free_cma' /proc/vmstat
```

## STOP 실패의 명시 보유 경로

R13 `node.rs:1073..1076,1294..1297`은 STOP 완료를 확보하는 동안 request 전체를 보유한다. 보유 객체는 channel lease를 포함하며 `admin.rs:249..251`의 module 제거 대기와 연결된다. 동기 copy의 STOP 실패 분기는 `transfer.rs:979/988`에서 coherent bounce ≤4MiB를, `:576/585/1063/1072`에서 data ≤1MiB와 descriptor를 보유한다. cached direct-map 분기 `:837/847`은 pin이 들어 있는 객체를 보유한다. 이런 분기의 실제 실행 횟수·bytes와 해당 부팅의 pin/pool 값으로 잔여 owner를 연결한다.

## root 직접 전달한 부팅별 값

이전 부팅의 fresh compiled-clamp 초기 적재는 OOM으로 종료했다. server 종료 뒤 MemTotal=107107116KiB, MemFree=53733332KiB, AnonPages=3644KiB, Cached=23528KiB, Slab=304812KiB였다. module 제거 뒤 MemFree=53815292KiB로 81960KiB를 회수했다. nr_foll_pin_acquired와 nr_foll_pin_released는 각각1810384844였고 nr_memmap_pages=0이었다. 약53GB 잔여의 구체적 owner는 이 부팅에서 추가 연결할 실행값으로 남긴다. OOM의 현재 전달 stack은 SG metadata allocation 단계이다.

새 부팅 cc3a27d4-a13e-42f4-bbc8-82659f0a0fbd의 DMA pin 시작 전 MemTotal=107107128KiB, MemFree=102821484KiB이며 두 FOLL 카운터는0이었다. nr_free_cma=1869824는 이 시점부터 존재한 초기 기준이다. MemTotal은 같은 새 부팅 pair 안에서 사용한다.

현재 새 부팅은 서버 종료의 request/process 회수와 fresh FXB 재적재를 마쳤다. R13 core는 유지하고, [SG_CHAIN_ADMISSION.md](SG_CHAIN_ADMISSION.md), [CQE_PUBLICATION.md](CQE_PUBLICATION.md), [PE_CQE_OWNERSHIP.md](PE_CQE_OWNERSHIP.md)의 소유권 경계를 적용한다.

재현 소스 읽기: `nl -ba "$M/pdma_user.c" | sed -n '54,69p;114,239p'`; `nl -ba "$M/transfer.rs" | sed -n '95,175p;341,388p;426,429p'`; `nl -ba "$M/node.rs" | sed -n '1051,1081p;1288,1327p;2330,2372p'`. M은 이 문서 첫 문단의 R13 module 경로이다. 커널 행 번호는 링크된 v7.0 원문에 `nl -ba`를 적용한다.
