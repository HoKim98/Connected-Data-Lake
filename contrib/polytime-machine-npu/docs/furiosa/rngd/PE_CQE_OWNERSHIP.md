# PE reply의 사용자 주소 공간과 CQE 소유권

## 원형 PE 경로

기준 source `O`는 VM의 `/usr/src/furiosa-driver-rngd-2026.3.1/src`, 자체 source `G`는 `examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4g-cdev-iowq-chain/module`이다. 현재 SDK3의 SQPOLL/IOPOLL0 입장을 연결한다.

| 단계 | 원형 source | 요청을 소유하는 문맥 |
|---|---|---|
| 입장 | `npu_pe_ncdev.c:641..707` | fops task가 header/input을 읽고 IPC context와 user reply 주소를 고정 |
| SQ 게시 | `:711..741` | context를 pending table에 넣고 kernel cancelable 등록, SQ 게시 뒤 `−EIOCBQUEUED` |
| CQ 수신 | `pe_ipc.c:400..432` | PE handler가 context를 회수하고 reply byte를 context buffer로 옮김 |
| 사용자 복사와 CQE | `pe_ipc.c:325..345` | submitter task callback이 `copy_to_user` 뒤 COMPLETE_DEFER 완료 |
| context 반환 | `:344..345` | context reference를 반환하고 PE outstanding을 줄임 |

`pe_ipc_context_create:234`은 buffer capacity를 포함한 context를 만들고, insert/remove가 pending-table reference를 넘긴다. CQ reply는 `payload_num*8` byte다. `:413..419`의 capacity 경계는 `−EMSGSIZE`, `:302..317`의 deadline 회수는 `−ETIMEDOUT`, 사용자 복사는 `−EFAULT`를 완료 값으로 게시한다. `npu_pe_ncdev.c:661..667`의 cancel은 context를 원자적으로 회수하고 `−ECANCELED`로 완료한다. 원형 fops `:827..828`은 PE URING_CMD를 제공하고 IOPOLL callback은 주석 상태다.

## 자체 PE 경로

| 단계 | 자체 source | 소유권 |
|---|---|---|
| 입장 | `node.rs:981..1023` | input을 local `[u8;1000]`로 읽고 `send_uring_async`에 넘김 |
| 요청 owner | `pe.rs:131..142,924..971` | `Pending`을 만들고 `pending[id%256]`와 command PDU `+24`에 pointer 게시 |
| CQ 수신 | `pe.rs:545..617` | 단일 worker가 IPC gate 아래 reply를 `Pending.output`으로 옮기고 slot 회수 |
| 완료 handoff | `pe.rs:707..715` | result/bytes/`done` Release 뒤 kernel task work 1회 게시 |
| 사용자 복사/CQE | `pe.rs:719..734` | PDU owner를 KBox로 회수, 사용자 복사, COMPLETE_DEFER 완료, owner 반환 |

`MAX_REPLY_BYTES=(255−1)*8=2032`, pending 슬롯 수256이다. capacity 초과는 `−90`, reply copy 실패는 `−14`, deadline은 `TIMEOUT`과 bytes0을 task callback으로 넘긴다. `expire_pending:736..748`과 CQ 수신은 같은 IPC gate 아래 slot을 회수한다. node의 cancel 재입장은 기존 command owner를 worker/기한 경로에 유지한다.

PE-triggered DMA opcode`0x80`은 `poll_one:619..648`이 `PendingPeerDma`를 만들고 `advance_peer_dma:667..690`이 channel START/completion/STOP을 전진시킨다. SQ reply는 `try_peer_reply:650..664`가 소유한다. 이 PE 펌웨어 요청은 사용자 reply의 task callback과 각자 owner를 가진다.

## Linux 7 task 문맥

`include/linux/io_uring_types.h:678..698`은 `io_tw_req.req→io_kiocb.cmd`를 첫 union에 둔다. 자체 callback의 byte0 cast와 PDU `command+24`가 이 C 배치에 연결된다. [request 구조](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/io_uring_types.h)

`io_uring/sqpoll.c:517`의 `create_io_thread`와 `kernel/fork.c:2589..2601`의 CLONE_VM이 SQPOLL task의 사용자 주소 공간을 공유한다. `sqpoll.c:268..283,350`이 그 task에서 reply callback을 수행한다. 일반 PE kthread는 kernel worker 주소 문맥에서 CQ를 소비하고, 사용자 복사는 이 SQPOLL task에 넘긴다. [SQPOLL](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/sqpoll.c), [io-thread](https://raw.githubusercontent.com/torvalds/linux/v7.0/kernel/fork.c)

`tw.h:39..44`가 kernel task list를 선택하고 `tw.c:239..258`이 SQPOLL notify를 게시한다. 같은 task list에 이미 작업이 들어 있으면 기존 notification이 후속 요청을 운반한다. `tw.c:53..83`이 같은 ring callbacks를 `uring_lock` 아래 처리하고 batch 완료를 flush한다. 현재 reply 복사와 COMPLETE_DEFER CQE를 이 한 callback에 유지한다. [task list](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/tw.c), [task lock](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/tw.h)

자체 PE의 정상 흐름은 fops→PE worker→submitter task의 2개 문맥 이동이다. 원형도 같은 흐름을 사용한다. 사용자 reply 복사와 CQE는 이미 마지막 callback에 합쳐져 있다. 직접 worker 복사는 요청 소유 reply page pin을 요구하고, 직접 UNLOCKED 완료는 core의 io-wq 입장 mask를 요구한다. 이 별도 구조는 pin과 io-wq 입장 비용을 함께 가진다.

## 등록된 CQ inbox와 개별 request의 수명

원형 `pe_ipc.c:493..494`는 PE-triggered DMA inbox를 위해 outstanding을1로 시작하고 `:518..519`의 deinit까지 handler를 소유한다. `:444..456`은 그 등록 수명 동안 CQ를 소비한다. `pe_pdma.c:111..112`의 `hash_empty`가 true일 때 기존 `usleep_range(1,5)`를 수행한다.

자체 `pe.rs:615`는 CQ 수신 즉시 request outstanding을 줄인다. task callback이 reply를 복사하는 동안 `poll_pe_tasks:792`가 `pdma_user.c:271..280`의 interruptible idle wait로 들어간다. 다음 `enqueue:970`이 worker를 다시 깨운다. 자체 경로는 PE inbox의 등록 수명과 개별 client request 수명을 각각 값으로 관리한다.

현재 자체 구조는 `Running`의 등록 수명과 개별 request outstanding으로 CQ actor를 소유한다. `stop:1026..1050`의 worker join→peer DMA drain→PE deinit→Running 해제가 coherent CQ 메모리 수명을 마친다. 사용자 reply owner는 kernel request의 task callback까지 이어지고, reply 복사와 CQE는 그 task 문맥에서 완결한다.

## 재현 가능한 source 읽기

```sh
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pe_ncdev.c | sed -n "641,741p;821,829p"'
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_ipc.c | sed -n "302,345p;400,480p;491,519p"'
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_pdma.c | sed -n "55,112p"'
rg -n 'finish_pending|uring_done_in_task|outstanding|furiosa_pe_idle_wait|wake_up_process' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4g-cdev-iowq-chain/module/pe.rs
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/tw.c | nl -ba | sed -n '53,83p;239,264p'
curl -fsSL https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/sqpoll.c | nl -ba | sed -n '268,283p;343,351p;515,524p'
```
