# PDMA 사용자 페이지와 요청 수명

원형 primary source는 NPU host의 `/usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c`다.
자체 source는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/`의 `pdma_user.c`, `transfer.rs`, `node.rs`다.
커널 primary header는 `/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/kbuild-7.0.0-30-generic/include/linux/`다.

## 원형 요청 계약

`npu_pdma_iov_get_user_pages`455행은 scatter 항목마다 source/destination 사용자 범위를 만든다.
write-device의 source를 읽고 read-device의 destination에 쓰며, 후자의 GUP flag는 `FOLL_WRITE`다.
487행의 `pin_user_pages_fast`가 전체 페이지 수를 반환하면 그 요청이 페이지를 소유한다.
원형 flag의 `FOLL_LONGTERM` 비트는0이다.
페이지 배열은 `kvmalloc_array`, SG는 `sg_alloc_table_from_pages`, PCI 주소는 `dma_map_sgtable`에서 얻는다.
DMA가 끝난 뒤 `npu_pdma_iov_cleanup_request`440행이 descriptor→SG unmap→page unpin 순서로 해제한다.

`npu_pdma_dma_io`679행은 길이0 항목을 건너뛴다.
698행에서 전체 길이0 요청은 성공0으로 끝난다.
전체 길이는4GiB보다 작고 `req->desc.size`를 통해 DMA_LENGTH에 들어간다.
원형 descriptor allocator214–267행은 요청 전체 목록을 여러 coherent 영역으로 구성한다.
첫 할당 크기는 `KMALLOC_MAX_CACHE_SIZE`까지이며, 할당 실패 시 절반씩 줄여4096B에 도달한다.
setup555–603행은 각 영역 끝의 NEXT 주소를 다음 영역의 PCI 버스로 연결한다.

## 장기 캐시와 요청 고정

장기 캐시는 같은 `mm_struct`·사용자 시작 주소·길이·방향·유효 구간을 묶는다.
`mmgrab`이 mm 객체 수명을 잡고 notifier가 가상 주소 변경을 표시한다.
단일 요청 고정은 요청이 DMA 완료와 STOP까지 페이지·SG·descriptor·채널 lease를 소유한다.
이 두 수명은 모델 적재의 파일 매핑과 반복 추론의 같은 출력 버퍼를 각각 처리한다.

R10 `acquire_user_region`은 `furiosa_user_map_create_request`로 요청 고정을 만든다.
이 경로의 GUP flag는 방향에 따른 `FOLL_WRITE/0`이며 notifier 등록은 기존 동기 캐시에 둔다.
완료 worker의 `release_user_region`은 `sync_for_cpu` 뒤 해당 요청 고정을 해제한다.
채널 lease는 모든 요청 고정 해제가 끝난 뒤 반환한다.
오류 메시지는 `user_request_pin`, `user_request_box`, `user_request_sync` 준비 단계를 기록한다.

커널 `mm_types.h`1763–1778행은 filesystem 페이지 수명과 장기 pin의 관계를 설명한다.
CMA 페이지의 `FOLL_LONGTERM` 고정은 pin 전에 migration을 수행한다.
`pin_user_pages*`의 소유권은 `unpin_user_page*`로 반환한다.
따라서 준비 단계는 pin 결과와 구간 변경을 각각 다루고, 완료 단계가 DMA 주소 수명을 끝낸다.

## notifier의 sequence 계약

`mmu_notifier.h`317–349행에서 invalidate callback은 사용자 lock 아래 `mmu_interval_set_seq`를 호출한다.
같은 lock 아래 `mmu_interval_read_retry`가 대응하는 `mmu_interval_read_begin`의 sequence를 비교한다.
충돌 시 준비를 다시 시작하며 현재 가상 주소의 페이지와 SG를 새로 만든다.
단순 invalidated flag 경로는 해당 구간의 캐시 재사용을 끝내는 정책이다.
`sync_for_cpu`는 완료 worker에서 DMA cache를 동기화하고 요청의 현재 mm와 독립적으로 동작한다.
다음 제출의 `sync_for_device`와 cache 선택은 제출자의 mm를 사용한다.

커널 [mmu_notifier.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/mmu_notifier.c):973–1010의 remove는 활성 invalidation의 종료 sequence를 기다린다.
종료 함수 `mn_itree_inv_end`:127–154가 deferred 구독 변경과 wakeup을 수행한다.
R10 SG 완료는 요청 고정의 해제를 수행하고, 동기 캐시 notifier 수명은 해당 동기 경로가 관리한다.

## 재현 명령

```sh
ssh furiosa-npu-sandbox 'sed -n "455,505p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
ssh furiosa-npu-sandbox 'sed -n "214,267p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
ssh furiosa-npu-sandbox 'sed -n "675,710p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
h=/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/kbuild-7.0.0-30-generic/include/linux
sed -n '1763,1790p' "$h/mm_types.h"
sed -n '317,349p' "$h/mmu_notifier.h"
m=examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module
rg -n 'FOLL_LONGTERM|pin_user_pages|interval|sync_for' "$m/pdma_user.c"
rg -n 'acquire_user_region|prepare_sg_chain|finish_sg_chain' "$m/transfer.rs"
```

DMA LENGTH·PRC·STATUS 관계는 `PDMA_PRC_LENGTH.md`, 완료 소유권은 `IO_URING_CMD.md`를 따른다.
