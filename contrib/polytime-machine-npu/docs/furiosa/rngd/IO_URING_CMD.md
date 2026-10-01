# 채널 io_uring wire와 CQE 소유권

Linux 7의 SQE opcode `0x2e`는 `io_uring_cmd`를 호출한다. command body는 64B SQE의 byte48에서 시작한다. 공식 `include/npu_pdma_uapi.h`와 자체 `node.rs::node_uring_cmd`는 file 종류·cmd_op로 payload를 해석한다.

| file·cmd_op | command byte48..63 | element |
|---|---|---|
| channel0/1 | `{count:u64,array_pointer:u64}` | 24B `{source:u64,destination:u64,length:u64}` |
| channel3/4 DMA-BUF | `{fd:i32,count:u32,array_pointer:u64}` | 24B source/destination/length |
| PE element0 | `{buffer:u64,capacity:u16,input_length:u16,reserved:u32}` | PE IPC bytes |

channel0은 device→host, channel1은 host→device, channel2는 local copy, channel3/4는 DMA-BUF 방향0/1이다. 자체 `ChannelRequest`가 element 배열을 요청 소유 공간에 복사한다. channel payload와 SDK submit PC는 [SDK_DMA_OPS.md](SDK_DMA_OPS.md)에 있다.

| Linux issue flag | 값 | 문맥 |
|---|---:|---|
| COMPLETE_DEFER | `0x1` | task-work CQE |
| UNLOCKED / IOWQ | `0x2 / 0x8` | ring lock 밖 / io-wq |
| INLINE / NONBLOCK | `0x10 / 0x80000000` | inline 발행 / nonblocking 입장 |
| SQE128 / CQE32 / IOPOLL | `0x100 / 0x200 / 0x400` | ring 형상·poll 소유권 |

`node_uring_cmd`의 channel0/1/3/4 NONBLOCK 입장은 EAGAIN을 Linux REISSUE로 넘긴다. `UNLOCKED|IOWQ=0x0a`는 `channel_dma_iowq`를 선택하고 한 작업 문맥이 descriptor snapshot, 요청 소유 page pin·DMA-BUF map, SG START·STATUS·STOP, 자원 반환을 수행한다. 이 함수의 signed 반환값이 command CQE result다.

IOPOLL은 `channel_dma_async`의 module work와 `node_uring_iopoll`의 command PDU를 사용한다. PDU byte24는 signed result, byte28은 Release ready=1이다. `channel_dma_publish`는 보관한 issue mask로 `__io_uring_cmd_done(command,result,0,mask,false)`를 호출한다. 장치 참조 반환은 [DMA_MEMORY_OWNER.md](DMA_MEMORY_OWNER.md)에 있다.

```sh
ssh furiosa-npu-sandbox 'sed -n "62,84p" /usr/src/furiosa-driver-rngd-2026.3.1/include/npu_pdma_uapi.h'
ssh furiosa-npu-sandbox 'sed -n "236,307p;555,613p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_uring_cmd.c'
rg -n 'node_uring_cmd|channel_dma_iowq|channel_dma_async|channel_dma_publish|node_uring_iopoll' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
```
