# Channel DMA 완료 게시와 Linux 7 호출 문맥

## 커널 완료 계약

기준은 Linux `v7.0` 원형 C와 자체 R12 core다. 아래 행 번호는 `curl … | nl -ba` 출력 기준이다. `include/linux/io_uring/cmd.h:55..63`은 `__io_uring_cmd_done`의 소유권을 CQE 게시와 요청 해제로 연결하고, caller가 core에서 받은 `issue_flags`를 전달하도록 정한다. 완료 함수 호출을 command 사용의 마지막 동작으로 둔다. [cmd.h](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/io_uring/cmd.h)

| Core flag | 값 | 호출 문맥 |
|---|---:|---|
| `COMPLETE_DEFER` | 1 | `uring_lock`을 가진 task work의 deferred completion |
| `UNLOCKED` | 2 | ring submit lock 외부에서 완료 |
| `IOWQ` | 8 | core io-wq 입장 |
| `NONBLOCK` | bit31 | inline 입장의 즉시 처리 조건 |
| `IOPOLL` | bit10 | ring polling 완료 |

값의 원형은 `include/linux/io_uring_types.h:19..37`이다. `io_uring/io_uring.c:1460..1464`의 `io_wq_submit_work`는 `UNLOCKED|IOWQ=0xA`를 만든다. R12는 받은 전체 값을 요청 owner에 저장한다. [flags](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/io_uring_types.h), [io-wq](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/io_uring.c)

`io_uring/uring_cmd.c:150..180`은 result를 kernel request에 적재하고 다음 경계를 실행한다. IOPOLL은 `iopoll_completed` Release, COMPLETE_DEFER는 deferred CQE, 일반 외부 완료는 `io_req_task_complete`를 kernel task work에 넣는다. `COMPLETE_DEFER|UNLOCKED` 조합은 `:174`의 경고 경계다. R12의 SDK3 io-wq mask `0xA`는 UNLOCKED 경로를 선택한다. [완료 본문](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/uring_cmd.c)

UNLOCKED 완료는 `uring_cmd.c:26..47`에서 cmd-cache 반환을 ring task에 넘긴다. `io_uring.c:1261..1263`의 kernel callback이 deferred completion을 게시하고, `:1078..1117`의 batch 해제가 `io_clean_op:307..327`을 통해 요청별 cleanup과 async-data 수명을 마친다. CQE를 게시하는 kernel task work 1회가 이 경로에 들어간다.

## 원형 NVMe와 PDMA의 소유권

`drivers/nvme/host/ioctl.c:401..409`의 task callback은 `blk_rq_unmap_user` 뒤 완료한다. `:435..441`은 동일 ring의 polling 문맥에서 즉시 unmap/완료하고, 일반 end-I/O에서 lazy task callback을 게시한다. 자체 PDMA는 sleepable module WQ에서 이미 mapping을 해제한다. [NVMe 본문](https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/nvme/host/ioctl.c)

공급 2026.3.1의 `src/npu_pdma_uring_cmd.c:230..307`은 DMA-BUF 완료 work가 STOP→descriptor 해제→channel mutex 해제→DMA-BUF 해제→result 적재 뒤 `io_uring_cmd_complete_in_task`를 호출한다. Linux 7 callback은 COMPLETE_DEFER를 사용한다. 일반 scatter 0/1의 NONBLOCK 입장은 EAGAIN을 core io-wq로 넘긴다. 이 source의 DMA-BUF callback 계약과 SDK3 scatter 0/1 실행 경계를 각각 유지한다.

## 자체 R12 게시 core

소스 `F`는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4f-cdev-direct-cqe/module`이다. R11 소스 16개를 복제하고 `F/node.rs`의 완료 게시만 연결했다.

1. `node.rs:176..189`의 `ChannelRequest.issue_flags`가 core 입장 값을 소유한다. `channel_dma_async:1045`와 `channel_dma_prepare:1093`이 값을 전달한다.
2. `channel_dma_complete:1238`이 whole-SG 완료→STOP→descriptor reserve 반환→short pin sync/unmap/unpin→DMA-BUF drop→channel lease drop→request drop을 실행한다. STOP 오류는 기존 요청 owner가 DMA 주소와 channel을 계속 소유한다.
3. `channel_dma_publish:1288`이 비IOPOLL/UNLOCKED 요청에 저장된 mask와 result를 `__io_uring_cmd_done`으로 직접 넘긴다. result/ready PDU 쓰기와 자체 callback 재읽기를 kernel result 게시로 합쳤다. 이 호출 뒤 command 수명을 kernel에 넘긴다.
4. IOPOLL은 기존 result PDU `command+24`, ready `+28` Release를 게시한다. `node_uring_iopoll:1027`의 Acquire/CAS가 `1→2`를 소유하고 받은 `poll_flags`로 완료한다. UNLOCKED가 없는 입장은 기존 task callback을 사용한다.

`F/pdma_user.c:292..300`의 `furiosa_pdma_work_run`은 Rust 완료 함수가 반환한 뒤 자신의 C work wrapper를 해제한다. wrapper의 수명은 module WQ가 소유하고, io_uring command의 수명은 완료 함수가 kernel에 넘긴다. `furiosa_pdma_async_stop:308..313`은 workqueue drain을 마친다. HW descriptor, GUP flags, channel timeout, UAPI 필드는 R11 값을 유지한다.

R12의 구현 경계는 자체 callback/PDU 왕복을 kernel 완료 게시로 합친 것이다. kernel task work가 CQE와 ring cache 반환을 이어 수행한다. 실제 요청 시간은 root가 같은 VM의 original SDK3/원형 FXB로 수집한다.

## R13 동일 io-wq 요청 수명

소스 `G`는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4g-cdev-iowq-chain/module`이다. R12 소스 16개를 복제하고 `G/node.rs`를 편집했다. local opcode0/1/3/4의 첫 NONBLOCK 입장은 기존 EAGAIN을 반환한다. 다음 `UNLOCKED|IOWQ` 입장과 IOPOLL0은 `channel_dma_iowq`로 연결한다.

`uring_cmd.c:272..287`은 fops의 실제 반환값을 kernel request에 적재하고 `IOU_COMPLETE`를 반환한다. `io_uring.c:1399..1415`가 core 완료를 게시한다. `io_req_complete_post:900..936`은 ring CQ 문맥에 맞춰 CQE 또는 kernel task work를 선택한다. 이 경로의 command 완료 주체는 core 반환 처리다.

`io_wq_submit_work:1468..1472`가 요청 reference 2개를 준비한다. `io_wq_free_work:1447..1457`이 마지막 worker reference를 반환한다. 자체 요청 owner는 `channel_dma_iowq`의 prepare→single START→기존 STATUS/PRC wait→STOP→descriptor reserve 반환→short pin/DMA-BUF/lease 해제→drop 동안 살아 있고, fops의 실제 result 반환 전에 수명을 마친다.

`channel_dma_finish`가 R13 io-wq와 기존 async 완료의 terminal 해제를 공유한다. node의 DeviceGuard는 같은 fd의 요청 입장을 직렬화한다. BridgeLease는 물리 channel과 BAR의 TransferUse를 STOP과 pin 해제까지 소유한다. STOP 오류는 기존 owned request의 DMA 주소/lease 보유 경계를 유지한다. IOPOLL과 나머지 소비자는 R12 module WQ/완료 게시를 이어 사용한다.

R13 io-wq 경로는 하나의 core 작업 안에서 입장·대기·해제·반환을 완결한다. module WQ work 준비와 queue 이동을 core 반환 완료로 합쳤다. PLDA fields, SG geometry, pin flags, UAPI, timeout은 R12 값을 유지한다. 실행 수치는 root의 같은 VM 측정으로 연결한다.

## source 읽기 명령

```sh
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/uring_cmd.c | nl -ba | sed -n '26,47p;150,180p'
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/io_uring.c | nl -ba | sed -n '307,327p;1078,1117p;1261,1263p;1460,1464p'
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/v7.0/drivers/nvme/host/ioctl.c | nl -ba | sed -n '401,443p'
ssh furiosa-npu-sandbox 'sed -n "230,307p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_uring_cmd.c'
rg -n 'issue_flags|channel_dma_publish|node_uring_iopoll' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4f-cdev-direct-cqe/module/node.rs
rg -n 'channel_dma_iowq|channel_dma_finish|URING_IOWQ' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4g-cdev-iowq-chain/module/node.rs
```
