# 요청 소유 SG 준비와 페이지 descriptor 체인

원형 기준은 `/usr/src/furiosa-driver-rngd-2026.3.1/src`의 C 소스다. 자체 구현 기준 `D`는 프로젝트의 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module`이다. 이 문서는 channel io_uring opcode 0/1/3/4의 준비·START·STOP·해제를 연결한다.

## 원형 입력과 실행 단위

- `npu_pdma_uring_cmd.c:638,654`: 양수 scatter 개수와 배열 주소를 받고 inline NONBLOCK 제출을 `-EAGAIN`으로 넘긴다.
- `npu_pdma.c:679,695,698,706`: 길이 0인 항목을 건너뛰고 길이 합계를 만든다. 양수 개수의 전 항목 길이 합계가 0이면 완료값 0을 반환한다. 양수 합계는 `req.desc.size`가 된다.
- `npu_pdma.c:455..505`: 사용자 영역마다 page 배열을 준비하고 `pin_user_pages_fast`를 호출한다. device→host는 `FOLL_WRITE`, host→device는 flags 0이다.
- `npu_pdma.c:214..267`: descriptor 저장 영역을 여러 `desc_segment`로 소유한다. 각 coherent 요청 크기를 `KMALLOC_MAX_CACHE_SIZE`로 제한하고 할당 실패 시 PAGE_SIZE까지 절반씩 줄인다.
- `npu_pdma_pci.c:493..521`: SRC/DST에 descriptor 시작 버스 주소, LENGTH에 전체 요청 길이 합계, CONTROL에 길이/오류 종료와 SG 모드를 게시한다. 한 START가 전체 체인을 실행한다.

## PLDA 주소와 완료 필드

BAR0의 PLDA 기준 주소는 `P=0x40000000`, 채널 번호는 `c=0..7`이다. 각 채널 CSR은 `P+0x400+0x40*c`에 놓인다. `plda_address_map.h:68..77`을 읽어 재구성한다.

| 필드 | BAR0 file offset | 원형/자체 연결 |
|---|---:|---|
| SRCADDR | `P+0x408+0x40*c` | SG descriptor 체인 시작 버스 주소 |
| DESTADDR | `P+0x410+0x40*c` | SG BOTH 체인 시작 버스 주소 |
| LENGTH | `P+0x418+0x40*c` | 원형 `req.desc.size`, 자체 `chain.total` |
| CONTROL | `P+0x41c+0x40*c` | SG 시작 `0x030023a9`, START bit0 |
| STATUS | `P+0x420+0x40*c` | bit0 LENGTH 도달, bit2 EOC, bit3 오류, bit6 user STOP |
| PRC_LENGTH | `P+0x424+0x40*c` | 원형 헤더 선언, 자체 완료 byte 비교 |
| ISTATUS_HOST | `P+0x18c` | END bit `c`, ERROR bit `c+8`, W1C |

`plda_regs.h:386..405`가 STATUS 의미를 정의한다. 원형 `npu_pdma_pci.c:710..803`은 HOST END/ERROR를 받고 관측 비트를 W1C로 정리한다. `:391..409`은 정상 결과에서 START0을 받아 완료하고, STATUS.raw1/START1에서는 START를 내려 종료한다. PRC 선언과 사용 범위는 [PDMA_PRC_LENGTH.md](PDMA_PRC_LENGTH.md), BAR 접근식은 [BAR_PDMA_ACCESS.md](BAR_PDMA_ACCESS.md)에 있다.

## 자체 요청 준비

`D/node.rs:193`의 `AdmissionProgress`가 반환 오류의 준비 단계를 소유한다. `channel_dma_async:1043` → `channel_dma_prepare:1090` → `channel_sg_parts:1221` 순서로 실행한다.

1. opcode 0/1은 16B `{count:u64,array:u64}`, opcode 3/4는 `{fd:i32,count:u32,array:u64}`를 SQE+48에서 읽는다. 배열 항목은 24B `{src:u64,dst:u64,len:u64}`이다.
2. 양수 개수·주소·전체 길이 `<2^32`를 처리하고 `KVVec` snapshot에 사용자 배열을 한 번 복사한다. 양수 개수와 total0은 즉시 완료값 0으로 끝난다.
3. Blocking io-wq 요청은 `try_bridge`가 free channel을 줄 때까지 기존 sleep100..200us로 대기한다. PCI 제거가 bridge/BAR null을 게시하면 `NO_DEVICE(-19)`를 받는다. `BridgeLease`는 PCI 제거 장벽과 단일 채널 소유권을 유지한다. DMA의 1초 timeout은 START 뒤 hardware wait에 적용한다.
4. 사용자 영역은 최대 32MiB로 나뉜다. 각 pin/mapping의 DMA 구간은 PLDA의 최대 descriptor 길이 `0x00ffffff` 안에서 다시 나뉜다. DMA-BUF는 attach/mapped SG의 요청 교집합을 같은 `SgPart`로 만든다.
5. host DMA 영역의 끝은 `2^47` 이하, 전체 체인 길이는 `2^32` 미만이다. 각 descriptor의 host/device/length를 담은 parts, user owners, snapshot을 `KVVec`로 소유한다.
6. 요청 KBox와 completion work를 준비한 뒤 전체 SG를 한 번 START한다. 반환값 `-529`가 io_uring command의 완료 소유권을 module worker로 넘긴다.

[Linux7 alloc.rs](https://raw.githubusercontent.com/torvalds/linux/v7.0/rust/kernel/alloc.rs)의 `KVVec` export와 [kvec.rs](https://raw.githubusercontent.com/torvalds/linux/v7.0/rust/kernel/alloc/kvec.rs)의 `Vec<T,KVmalloc>` alias를 사용한다. 작은 메타 배열은 kmalloc, 큰 메타 배열은 vmalloc 경로로 준비한다.

## descriptor 페이지와 pin 수명

`D/transfer.rs:154`의 `DescriptorPages`는 4096B coherent 페이지마다 128개의 32B descriptor를 소유한다. 페이지 메타도 `KVVec`다. descriptor `i`의 주소식은 다음과 같다.

```text
page = i / 128
offset = (i % 128) * 32
cpu_address(i) = pages[page].cpu + offset
dma_address(i) = pages[page].bus + offset
NEXT(i) = dma_address(i+1), 마지막 NEXT = 0
```

`prepare_sg_chain`은 각 NEXT를 실제 다음 페이지의 DMA 주소로 인코딩한다. `start_sg_chain`은 현재 채널의 HOST END/ERROR를 W1C/readback으로 정리하고 첫 descriptor 버스와 total을 게시한다. descriptor 개수는 요청 저장 영역의 크기를 정하며, `rngd_transfer_complete(...,1)`의 1은 논리 채널 작업의 완료 단위다.

`acquire_user_region:350`은 `furiosa_user_map_create_request`의 원형 flags 0/FOLL_WRITE pin을 직접 준비한다. 이 요청 pin은 START부터 STOP까지 살아 있고 완료 뒤 해제된다. 기존 `(mm,user,length,direction)` 장기 cache는 동기 `copy_user_direct`가 소유한다.

`D/pdma_user.c:103,151,249`는 cached/request 두 pin 수명을 분리한다. 동기 cached mapping은 interval notifier와 FOLL_LONGTERM을 갖고, 비동기 request mapping은 요청 종료까지 pinned page와 mm 참조를 소유한다. page 배열과 DMA segment 배열은 `kvmalloc_array`로 준비한다. 세부 notifier/cache 관계는 [PDMA_USER_LIFETIME.md](PDMA_USER_LIFETIME.md)에 있다.

R10 SG admission은 요청 pin의 DMA mapping을 request-wide 페이지 체인으로 연결한다. 기존 동기 `copy_user_direct`는 자신의 descriptor 버퍼를 실제 호출 시 준비한다.

## SG 최대 길이와 페이지 정렬

[Linux7 scatterlist.c:547..562](https://raw.githubusercontent.com/torvalds/linux/v7.0/lib/scatterlist.c)의 `sg_alloc_table_from_pages_segment`는 빈 `sg_append_table`을 만들고 `sg_alloc_append_table_from_pages`에 max_segment를 전달한다. `:438..444`는 `ALIGN_DOWN(max_segment,PAGE_SIZE)`를 적용한 뒤 한 페이지 이상의 값을 받는다.

| 단계 | 최대 길이 | 직접 동작 |
|---|---:|---|
| C helper 입력 | `0x00ffffff` | `pdma_user.c:160..163`, PLDA 24-bit cap |
| Linux SG 구성 | `0x00fff000` | 4KiB VM의 ALIGN_DOWN, 16MiB−4KiB |
| DMA mapped SG | `sg_dma_len` | DMA domain의 병합된 구간 길이 |
| PLDA descriptor | `≤0x00ffffff` | `pdma_user.c:181,209..213` 재분할 |

`:471..493`은 연속 page와 최대 구간 길이로 chunk를 나눈다. `:507..513`은 첫 offset을 빼고 실제 남은 size까지 SG 길이를 게시한 뒤 다음 offset을 0으로 둔다. 따라서 Linux SG의 페이지 단위 상한과 PLDA descriptor의 byte 단위 상한을 각각 적용한다.

SG helper의 `-EINVAL` 경계는 ALIGN_DOWN 뒤 max_segment<PAGE_SIZE(`:443..444`), 기존 append와 첫 offset(`:449..453`)이다. 현재 max_segment는 4KiB보다 크고 fresh append는 빈 구조다. `get_next_sg:378..381`은 메타 chunk 할당 결과에서 `-ENOMEM`을 반환한다. 큰 SG 메타는 `SG_MAX_SINGLE_ALLOC` 단위 연결로 준비한다(`:144..160,365..390`).

## STOP 뒤 완료 게시

`D/transfer.rs`의 `wait_sg_chain`은 STATUS terminal/error와 현재 자체 조건 `PRC_LENGTH==chain.total`을 읽는다. `finish_sg_chain`이 START0과 채널 HOST W1C/readback을 닫는다. 원형 완료는 LENGTH 도달/HOST 완료/START 종료로 구성되고 자체 PRC 비교는 추가 완료 조건으로 유지된다.

`D/node.rs:1235`의 completion worker는 STOP 뒤 descriptor 페이지 → 사용자 mapping sync/request pin 해제 → DMA-BUF detach → channel lease 해제 순으로 처리한다. 그 뒤 PDU+24 결과와 PDU+28 ready를 게시하고 task callback 또는 IOPOLL이 CQE를 만든다. [IO_URING_CMD.md](IO_URING_CMD.md)가 command/PDU와 Linux7 callback ABI를 연결한다.

## 준비 오류의 위치

첫 반환 오류 로그는 `npu,opcode,stage,descriptor,region_bytes,parts,total,result`를 한 줄로 갖는다. 사용자 주소 대신 요청 ordinal과 byte 크기를 기록한다.

| stage | 직접 동작 |
|---|---|
| `snapshot_alloc`, `snapshot_copy` | KVVec와 사용자 배열 복사 |
| `channel_lease` | 채널 admission 및 PCI 수명 |
| `hbm_range`, `user_range`, `dmabuf_range` | 요청 구간 경계 |
| `user_request_pin`, `user_request_sync` | 요청 수명 pin 및 동기화 |
| `user_owner_alloc`, `sg_parts` | 요청 소유 mapping/segment 메타 |
| `sg_page_metadata`, `sg_page_alloc` | 페이지 메타/4096B coherent 준비 |
| `sg_part_bounds`, `sg_describe` | host47bit·길이·NEXT 인코딩 |
| `request_box`, `work_alloc` | 비동기 완료 소유 객체 |

C request pin 오류는 `user_map: request stage=... result=... bytes=... direction=...`을 함께 갖는다. `page_array/pin_pages/sg_table/dma_map/segment_bounds/segment_array`가 GUP와 DMA mapping의 반환 경계를 좁힌다.

## 현재 팀의 직접 실행 관측

Root가 전달한 R10 empty-request candidate 결과: 네 카드가 각 약 291MiB·657..662 SG 요청을 완료했고, 뒤에 npu2가 1,895,027,584B·1138요청을 완료했다. 그 completion 경로는 PRC==total 조건을 통과했다. 모델 적재 과정의 admission 결과는 `-22/-12`였고 마지막 서버 초기화 결과는 `-22`, timed request 수는 0이다. 새 페이지/KVVec/request-pin candidate의 실행 수치는 root의 다음 동일 VM 실행에서 수집한다.

다음 페이지/fallback candidate에서 Root가 읽은 실제 경계: 네 카드 초기 645..654요청·284..299MiB가 완료됐고, 장기 pin 결과 `-14/-12/-22`를 request pin으로 이어갔다. 뒤에 `stage=channel_lease result=-110`이 나타났다. 2026-09-28 22:25:23 UTC MMIO는 네 카드 모든 채널 HOST0/CONTROL `0x030023a8`/STATUS1과 PRC 전체 길이를 보였다. completion worker의 stack은 `mmu_interval_notifier_remove→furiosa_user_map_destroy→channel_dma_complete`에 머물렀다.

[Linux7 mmu_notifier.c:973..1010](https://raw.githubusercontent.com/torvalds/linux/v7.0/mm/mmu_notifier.c)은 활성 invalidate 중 notifier 제거를 deferred list에 넣고 같은 mm의 invalidate_seq 변화까지 wait_event로 대기한다. `mn_itree_inv_end:154`의 wake_up_all이 이 대기를 끝낸다. 현재 R10 core는 비동기 요청을 원형 short-term pin 수명으로 직접 구성하며 완료의 마지막 단계에서 channel lease를 반환한다. 채널 admission 대기는 free channel/PCI 제거로 끝난다. Root는 이전 프로세스 종료·rmmod exit0·같은 VM 부팅 유지 상태를 직접 수집했다.

## 작은 요청의 준비 비용 위치

원형 `npu_pdma.c:55,303..329`는 `vector_cnt≤UIO_FASTIOV` 요청과 inline iovec를 `pdma_req_mempool`에서 빌린다. `:348`이 반환하고 `:1055..1064`가 slab/mempool을 초기화한다. 원형 descriptor 저장소는 `:541..552`에서 PAGE_ALIGN 후 segment로 준비한다. 한 requested SG 합계가 한 hardware LENGTH/START로 이어지는 규약은 현재 자체 경로와 같다.

자체 작은 요청의 직접 준비 지점은 snapshot/users/parts `KVVec`(`node.rs:1111,1141..1142`), region용 `KBox<DirectCache>`(`transfer.rs:367`), descriptor-page 메타와 coherent 페이지(`transfer.rs:164..170`), 요청 KBox(`node.rs:1213`), work kmalloc(`pdma_user.c:316..328`)이다. 요청 pin/map→STOP→unmap/unpin 수명은 원형과 같은 경계를 유지한다.

R11은 이 준비 비용을 채널별 descriptor reserve와 inline pin owner로 연결한다. 실행 중 R10은 request-only core를 유지한다. R11의 PLDA 필드·GUP flags·ABI·완료 timeout은 R10 값을 유지한다.

## R11 descriptor-page reserve

R11 source `E`는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4e-cdev-sg-pool/module`이다. R10의 source/Makefile/stamp.S/wdcshim.sources 16개를 복제하고 `E/transfer.rs`, `E/node.rs`를 편집했다.

`E/transfer.rs:336`의 `Bridge.sg_pages[8]`는 채널별 `Option<DescriptorPages>`를 소유한다. `prepare_sg_chain:399`가 channel lease 아래 reserve를 take하고 `DescriptorPages::prepare:162`가 필요한 페이지까지 늘린다. 현재 요청의 count만 설정하고 기존 페이지를 재사용한다. 모든 NEXT와 descriptor byte는 현재 요청 값으로 다시 작성한다.

`E/node.rs:1250`은 STOP 성공 뒤 `chain.take()`를 `release_sg_chain:426`에 넘긴다. 페이지 reserve 반환→request pin sync/unmap/unpin→DMA-BUF 해제→lease 해제→CQE 순서다. STOP 경계가 오류를 반환하면 기존 request owner가 페이지·mapping·lease를 계속 소유한다. PCI 제거는 기존 `TransferUse` drain 뒤 `Bridge::drop:343`이 reserve를 해제한다.

`E/transfer.rs:190`의 `UserRegion`은 `MappedUser/segments`를 값으로 담는다. `acquire_user_region`이 원형 short-term pin을 준비하고 `release_user_region`이 STOP 뒤 CPU sync와 map drop을 실행한다. 기존 region용 KBox 준비를 하나의 값 소유권으로 합쳤다. 작은 요청이 쓰던 페이지는 다음 같은 채널 요청으로 이어지고, 큰 요청은 동일 4096B/128descriptor 규약으로 reserve를 확장한다.

## 재현 가능한 source 읽기

```sh
rg -n 'DescriptorPages|acquire_user_region|prepare_sg_chain|wait_sg_chain' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/transfer.rs
rg -n 'AdmissionProgress|channel_dma_prepare|channel_dma_complete' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/node.rs
ssh furiosa-npu-sandbox 'sed -n "214,267p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
ssh furiosa-npu-sandbox 'sed -n "455,505p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma.c'
ssh furiosa-npu-sandbox 'sed -n "378,409p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_pci.c'
```
