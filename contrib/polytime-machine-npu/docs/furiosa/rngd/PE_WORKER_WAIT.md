# PE CQ polling·wake·task completion 경계

2026-09-28. 원형2026.3.1 C source와 현재 R7 source를 직접 연결했다.
A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1/src`.
C=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module`.
R=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4b-cdev-async-pdma/module`.
S=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4c-cdev-cq-admission/module`.
callback ABI와 CQE 게시 순서는 [IO_URING_CMD.md](IO_URING_CMD.md), BAR latch 인계는 [BAR_PDMA_ACCESS.md](BAR_PDMA_ACCESS.md)를 따른다.

## 원형 worker의 sleep 조건

A `pe_ipc.c::pe_ipc_handler:437…480`은 outstanding IPC가 양수인 동안 CQ를 읽는다.
CQ empty이면1000ms마다 timeout context를 탐색하고 PE-triggered PDMA task를 진행한다.
`pe_pdma.c::npu_pe_pdma_poll_task:55…112`의 반환값은 task table의 empty 여부다.
따라서 `pe_ipc.c:453…454`의1…5µs sleep 조건은 **PE-PDMA task0**이다.
task가 남으면 worker는 다음 CQ/task poll을 즉시 수행한다.
순수 PE 계산 중 CQ empty·PDMA task0인 경우 원형도1…5µs sleep을 수행한다.

`pe_ipc_handler_init:483…509`는 outstanding을1로 시작한다.
이 sentinel은 PE-triggered PDMA를 위해 worker가 CQ를 계속 읽도록 유지한다.
worker는 PCI NUMA node에서 생성하며 유효 node의 CPU mask를 적용한다.
`pe_ipc.h::pe_ipc_handler_start:184…191`의0→1 전이는 wait queue를 깨운다.
request completion의 handler_stop은 outstanding을1씩 줄이며 sentinel을 유지한다.

## R7의 CQ·pending·idle 경계

C `pe.rs::poll_pe_tasks:670…697`은 CQ reader guard를 확보해 poll_one을 실행한다.
timeout 탐색은1ms마다256 pending slots를 읽는다(`PENDING_SLOTS:28`, `expire_pending:652…665`).
guard를 내려놓은 뒤 다음 표의 branch를 수행한다.

| 결과·상태 | R7 다음 동작 | 직접 source |
|---|---|---|
| CQ message 소비 | 즉시 다음 poll | pe.rs:685…686 |
| CQ empty·outstanding>0 |1…5µs TASK_UNINTERRUPTIBLE sleep |687…688 |
| CQ empty·request0·SQ ready | wake 조건을 포함한1jiffy idle wait |690…692 |
| 초기 SQ 준비 구간 |20…50µs sleep |693 |

C `pdma_user.c::furiosa_pe_idle_wait:241…250`은 TASK_INTERRUPTIBLE 게시→outstanding acquire read→schedule_timeout 순서다.
C `pe.rs::enqueue:854…869`는 pending pointer와 outstanding을 게시하고 SQ를 쓴 뒤 wake_up_process를 호출한다.
요청이 idle state 게시 전·후에 도착하는 두 경우를 조건 read와 wake가 함께 처리한다.
같은 request의 pending sleep은 timer 기반이며 idle wake와 각자 조건을 사용한다.
R7 worker는 NUMA node−1로 생성한다(`pe.rs:458…462`).
CQ reader lock의 경쟁 경로는20…50µs sleep이다(`take_lock:204…217`).

## 응답 완료와 CPU task_work

A `pe_ipc_uring_cmd_process:400…432`는 response를 읽고 일반 uring 요청을 submitter task_work로 전달한다.
`pe_ipc_uring_cmd_done:325…345`는 copy_to_user→cmd_done→context release→handler_stop 순서다.
C `poll_one:532…601`은 tail/head와 payload를 읽고 CQ head를 게시한다.
pending slot을 비우고 outstanding을 줄인 뒤 finish_pending을 호출한다.
`finish_pending:623…630`은 result·bytes와 done을 게시하고 submitter task_work를 예약한다.
`uring_done_in_task:635…649`는 copy_to_user 뒤 Linux7 cmd_done을 호출한다.
양쪽의 공개 완료 경계는 submitter task의 response copy와 io_uring CQE다.
R7 outstanding0은 장치 응답 소비 시점이며 원형의 request 감소는 task callback 끝이다.

## PE-triggered DMA의 별도 차이

A `pe_pdma.c:64…108`은 INIT→LOCKED→SUBMITTED→DONE 상태를 task table에 유지한다.
채널 submit·completion poll·stop·PE reply를 worker loop가 단계별로 진행한다.
task가 남은 동안 다음 poll은 즉시 수행하며 CQ 응답도 같은 loop에서 읽는다.
C `pe.rs:608…619`는 opcode0x80 payload를 읽고 peer::transfer를 동기로 실행한다.
`peer.rs:524…570`은 peer gate 아래 channel0의 copy_device를 호출한다.
`transfer.rs:400…459`는 DMA 완료를 기다린 뒤 돌아온다.
`wait_complete_n_spin:290…315`의 spin_ns0 경로는100…200µs sleep을 사용한다.
이 DMA 동안 R7 CQ reader guard와 peer gate의 소유가 이어진다.
따라서 순수 PE 계산의1…5µs branch와 PE-triggered DMA의100…200µs branch는 각자 실행 경계다.

## 직접 polling을 선택할 core 위치

## 비동기 PE-PDMA의 원형 계약과 새 profile core 범위

A `npu_pdma_remote.c:122…132`는8 channel의 xfer_lock을 trylock하며 가용 채널을 선택한다.
`npu_pdma_submit:138…160`은 HBM source·peer IOVA destination·size를 원형 start에 전달한다.
`npu_pdma_remote_start_request:115…119`는 use_sg=false의 선형 전송이다.
`npu_dma_transfer_start:477…523`의 CONTROL은 start1·SE0xa·IRQ3·PCIinterface2·SGmode0·SGtype0이다.
결과 word는0x000023a1이며 주소 CSR은 실제 HBM source와 실제 peer IOVA다.
원형 `npu_pdma_stop:163…169`까지 같은 channel lease가 유지된다.
현재 R7 peer::transfer는 copy_device의 SG Both descriptor 경로와 CONTROL0x030023a9를 사용한다.
선형 PE-PDMA와 FW/weight/DMABUF의 SG 전송은 각각 원형 호출 규약을 따른다.

R8의 새 core는 다음 소유권과 단계를 구현했다. 위 C source는 R7 수집 값의 실행 core다.

| 소유자 | 보존 값·수명 | 단계 |
|---|---|---|
| PE worker task |IPC id, opcode0x80, source/destination/size,deadline,result |CQ payload 소비→terminal reply |
| PeerMapLease |group의 BAR2/BAR4 IOVA와 ATU 변환 값, per-group inflight 참조 |address 해석→DMA stop/terminal |
| BridgeLease |bridge pointer, TransferUse, ChannelGuard,channel |channel admission→hardware finish |
| pending task list |Init/Submitted/Reply 상태와 위 lease |CQloop의 모든 poll 사이 |

admin.rs:216…256의 현재 with_bridge는 closure 동안 TransferUse와 ChannelGuard를 소유한다.
새 owned lease는 이 수명을 task에 옮기고 admin slot lock은 admission 중에만 잡는다.
가용 channel CAS는 try 방식으로 수행하며 Init task가 다음 loop에서 다시 admission을 진행한다.
peer.rs:102…109의 현재 전역 gate는 주소 해석 중에만 잡고 per-group inflight를 게시한 뒤 내려놓는다.
group unset/withdraw는 inflight0과 PE close 경계를 모아 기존 IOVA의 unmap 수명을 정한다.
이 규약은 peer.rs:398…426의 pending_clear/node::held 계약에 task lease 수명을 더한다.

worker는 CQ 응답을 읽고 opcode0x80의 세 u64 payload를 task로 넘긴 뒤 다음 CQ를 읽는다.
Init은 가용 lease 확보→선형 CSR start, Submitted는 CONTROL/STATUS·error·deadline의 한 번 poll을 수행한다.
terminal은 STOP/START0과 완료 필드를 소비한 뒤 channel·BAR·peer lease를 해제한다.
Reply는 같은 IPC id·opcode0x80·signed64 result8B를 SQ에 게시한다.
SQ 공간 대기도 task의 Reply 상태로 유지하며 worker가 CQ를 계속 읽는다.
일반 opcode0/1의 host request outstanding과 PE-DMA pending 상태는 각각 카운터로 유지한다.
pending DMA가 남으면 worker는 task poll을 진행하고 request0·DMA0에서 기존 idle wake를 사용한다.
start failure와 deadline은 channel quiesce 뒤 signed error reply로 연결한다.
STOP 완료 경계를 벗어난 descriptor/IOVA 수명은 PCI reset까지 보존하는 현재 uncertain 계약을 따른다.
PE stop은 worker join→pending DMA quiesce/drain→admin ID103→CQ 반환 순서로 연결한다.

새 profile 편집 범위는 module/admin.rs의 owned lease, transfer.rs의 linear start/poll/finish, peer.rs의 mapping lease, pe.rs의 task dispatch와 별도 peer_pdma.rs core다.
FW/weight/DMABUF 공개 UAPI와 ordinary PE callback은 기존 경로를 유지한다.
R7 실행 profile·model은 같은 source를 유지하며 R8의 실제 속도는 같은 boot counterpart 측정으로 연결한다.

R `admin.rs::try_bridge`는 short slot CAS와8 channel CAS를 수행하고 owned BridgeLease를 반환한다.
BridgeLease의 channel guard와 TransferUse는 terminal까지 channel과 BAR lifetime을 유지한다.
R `peer.rs::lease_transfer`는 IOVA/ATU 주소를 계산하고 per-group inflight를 더한다.
PeerMapLease Drop은 inflight를 줄이며 unset/maybe_clear/withdraw는 inflight0과 PE close를 연결한다.
R `peer_pdma.rs::PendingPeerDma`는 IPC id·payload3u64·1s deadline·mapping·channel·signed result를 소유한다.
`advance`는 admission/start/한 번 completion poll/terminal 중 현재 단계를 진행한다.
R `transfer.rs::start_peer_linear`는 해당 channel의 앞선 HOST bits를 W1C/readback하고 선형 source/destination/length를 게시한다.
CONTROL0x000023a1은 parameter SeqCst barrier 뒤 마지막에 게시하며 같은 CSR의 readback을 수행한다.
`poll_peer_linear`는 해당 HOST error/end와 STATUS end를 읽는다.
STATUS end1·START1도 finish로 진행하며 `finish_peer_linear`가 softstop→START0→selected HOST W1C/readback을 수행한다.
R `pe.rs::poll_one`은 opcode0x80을 pending list에 넣고 `advance_peer_dma`가 각 task를 한 번 진행한다.
`try_peer_reply`는 SQ guard 한 번 admission→head/free2entry 확인→header+signed64result→tail 게시를 수행한다.
active pending과 CQ 소비 뒤 `__cond_resched`를 호출한다. request0·DMA0의 기존 idle wake를 유지한다.
`drain_peer_dma`는 worker join 뒤 DMA cancel/lease release를 마치고 admin ID103과 CQ 반환으로 연결한다.
R `main.rs`는 peer_pdma module을 등록한다. 기존 FW/weight/DMABUF의 SG public entry는 C와 같은 호출 규약이다.

## R9의 CQ read admission과 메모리 수명

A `pe_ipc.c:75…85`는 coherent CQ tail/head를 읽어 크기를 계산한다.
`pe_ipc_cq_read:178…205`는 크기가 read_size에 도달한 뒤 payload를 읽고 head를 쓴다.
빈 CQ의 두 index read와 size 비교는 CQ 소비 잠금의 atomic write0 경로다.
handler `437…480`은 이 결과를 먼저 읽고 empty branch에서 timeout/PE-DMA/wait를 진행한다.

S `pe.rs::poll_pe_tasks:755…798`은 tail/head volatile read→Acquire fence를 먼저 수행한다.
`cq_work`는 index 차이 또는255-entry 범위 경계를, `peer_work`는 PE-DMA count를 읽는다.
`timeout_due`는 기존1ms deadline scan 도래를 계산한다.
세 조건 중 하나가 참이면 IPC guard→poll_one→advance_peer_dma→expire_pending을 실행한다.
poll_one은 guard 안에서 index를 다시 읽으며 payload와 CQ head의 소비 순서를 유지한다.
empty·PE-DMA0·scan 이전 branch는 gate CAS/store0으로 기존 wait branch에 연결한다.
outstanding>0은 __cond_resched, request0·SQ ready는 기존1jiffy idle wake다.
초기 SQ 준비의20…50µs wait와1ms timeout scan 간격은 같은 값을 사용한다.

## 재현 source 읽기

```sh
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_ipc.c | sed -n "325,345p;400,509p"'
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_pdma.c | sed -n "55,112p"'
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_remote.c | sed -n "115,171p"'
sed -n '530,697p;835,870p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/pe.rs
sed -n '241,250p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/pdma_user.c
sed -n '524,570p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/peer.rs
sed -n '290,315p;400,466p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/transfer.rs
rg -n 'BridgeLease|try_bridge|lease_transfer|start_peer_linear|poll_peer_linear|finish_peer_linear|advance_peer_dma|try_peer_reply|__cond_resched' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4b-cdev-async-pdma/module/{admin,peer,transfer,pe}.rs
ssh furiosa-npu-sandbox 'nl -ba /usr/src/furiosa-driver-rngd-2026.3.1/src/pe_ipc.c | sed -n "75,85p;178,205p;437,480p"'
nl -ba examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4c-cdev-cq-admission/module/pe.rs | sed -n '755,798p;1026,1051p'
```
