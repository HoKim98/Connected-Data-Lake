# PE SQ·CQ와 io_uring 응답 소유권

`guest/src/kmod/node.rs::node_uring_cmd`는 `{user_buffer:u64,capacity:u16,input_bytes:u16,reserved:u32}`의 16B 요청을 받는다. `pe.rs::send_uring_async`는 입력을 8B record로 PE SQ에 게시한다. queue ID는 `virtual_npu_id*8+representative_PE`; SQ base는 `0x400000+1024*queue`, tail/head register는 `0x800800/+0x800900+4*queue`이다. SQ의 record 용량은 127이다.

PE는 host coherent CQ에 `tail:u32`(byte 0), `head:u32`(byte 4), 8B record 255개(byte 8)를 기록한다. Header bit 0..31은 request ID, bit 48..55는 payload record 수, bit 56..63은 opcode다. PE `receive`는 SQ head/tail u32 레지스터를 비교하고 wrap 구간에 127을 더해 가용 record 수를 계산한다. `poll_one`은 `(tail+255-head)%255`개의 CQ record를 읽고 `(head+count+1)%255`를 head로 쓴다. Opcode 0은 signed status 한 word, opcode 1은 요청 소유 reply byte, opcode `0x80`은 PE 발행 DMA `{source,destination,length}` 세 word를 운반한다.

| 단계 | 소유자와 접근 |
|---|---|
| 제출 | `node_uring_cmd`가 user 주소·용량을 16B descriptor로 받고 `pe.rs::Pending`이 command pointer·ID·opcode를 소유한다 |
| CQ 소비 | `poll_pe_tasks`가 coherent tail/head·peer DMA count를 읽고 IPC gate를 획득한다; `poll_one`이 ID를 `pending[id%256]`에 결합한다 |
| reply 보관 | `poll_one`이 payload를 `Pending.output[2032]`에 복사하고 head와 pending slot을 갱신한다 |
| task callback | `finish_pending`이 result·byte 수·Release 완료값을 게시하고 `__io_uring_cmd_do_in_task`를 호출한다 |
| user 응답 | `uring_done_in_task`가 제출 태스크에서 `copy_to_user`와 `__io_uring_cmd_done(command,result,0,1,false)`를 호출한다 |

Capacity 초과는 `-90`, user copy 오류는 `-14`, pending 기한 만료는 `-110`을 결과로 쓴다. `command+24`의 PDU word는 task callback에 `Pending` pointer를 전달한다. 원형 C의 대응 객체는 `npu_pe_ncdev.c::npu_pe_ncdev_uring_cmd`의 request context와 `pe_ipc.c::pe_ipc_handler`의 CQ 소비다. Linux 7의 `io_uring/tw.c`는 task-work callback을 제출 태스크 문맥에서 실행한다.

Opcode `0x80`은 `peer_pdma.rs::PendingPeerDma`를 생성하고 `{id,source,destination,length,mapping,channel,submitted,result}`를 보유한다. `peer::lease_transfer`는 IOVA·inflight 참조를, `admin::try_bridge`는 bridge·PLDA channel lease를 공급한다. `transfer::start_peer_linear`는 CONTROL `0x000023a1`을 쓰고, `poll_peer_linear`는 HOST END/ERROR와 STATUS를 읽으며, `finish_peer_linear`는 STOP·START0·HOST W1C를 쓴다. `advance_peer_dma`는 signed 결과를 같은 ID의 opcode `0x80` SQ reply 한 word에 넣는다. 이 reply는 host user buffer를 통과하는 opcode 0/1과 별도의 PE 발행 요청이다.

`poll_pe_tasks`의 gate 접근 조건은 CQ tail/head 차이, index 범위, peer DMA 소유, pending 만료 검사다. CQ 작업은 `__cond_resched`, SQ 대기는 `furiosa_pe_idle_wait`, 빈 소유 상태는 `usleep_range_state`로 양보한다. `pe.rs::stop`은 `kthread_stop` join, pending peer DMA 회수, 관리 명령 103 또는 `native_boot::stop`, coherent CQ 반환을 하나의 소유 경계로 연결한다. [PE callback ABI](PE_CALLBACK_ABI.md)는 opcode framing을, [PE peer HBM](PE_PEER_HBM.md)은 DMA 주소 변환을 정의한다.

소스 좌표: `examples/furiosa-npu-driver-rngd/guest/src/kmod/{node,pe,peer_pdma,peer,transfer}.rs`, 원형 NPU host `/usr/src/furiosa-driver-rngd-2026.3.1/src/{npu_pe_ncdev,pe_ipc}.c`, Linux 7 `io_uring/tw.c`.
