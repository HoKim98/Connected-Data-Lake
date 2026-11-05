# 채널 io_uring wire와 CQE 소유권

Linux 7의 SQE opcode `0x2e`는 `io_uring_cmd`를 호출한다. command body는 64B SQE의 byte48에서 시작한다. 공식 `include/npu_pdma_uapi.h`와 자체 `node.rs::node_uring_cmd`는 file 종류·cmd_op로 payload를 해석한다.

| file·cmd_op        | command byte48..63                                        | element                                       |
| ------------------ | --------------------------------------------------------- | --------------------------------------------- |
| channel0/1         | `{count:u64,array_pointer:u64}`                           | 24B `{source:u64,destination:u64,length:u64}` |
| channel3/4 DMA-BUF | `{fd:i32,count:u32,array_pointer:u64}`                    | 24B source/destination/length                 |
| PE element0        | `{buffer:u64,capacity:u16,input_length:u16,reserved:u32}` | PE IPC bytes                                  |

channel0은 device→host, channel1은 host→device, channel2는 local copy, channel3/4는 DMA-BUF 방향0/1이다. 자체 `ChannelRequest`가 element 배열을 요청 소유 공간에 복사한다. channel payload와 SDK submit PC는 [SDK_DMA_OPS.md](SDK_DMA_OPS.md)에 있다.

| Linux issue flag        | 값                      | 문맥                           |
| ----------------------- | ----------------------: | ------------------------------ |
| COMPLETE_DEFER          | `0x1`                   | task-work CQE                  |
| UNLOCKED / IOWQ         | `0x2 / 0x8`             | ring lock 밖 / io-wq           |
| INLINE / NONBLOCK       | `0x10 / 0x80000000`     | inline 발행 / nonblocking 입장 |
| SQE128 / CQE32 / IOPOLL | `0x100 / 0x200 / 0x400` | ring 형상·poll 소유권          |

`node_uring_cmd`의 channel0/1 NONBLOCK 입장은 합계 `INLINE_BYTES`(1 MiB) 이하 전송을 제출 thread(SQPOLL `iou-sqp`)에서 끝까지 수행한다: node gate `mutex_trylock`, `try_bridge`의 빈 channel, page pin·SG map, START, STATUS poll, STOP·반환 뒤 결과를 돌려주고 core가 그 자리에서 CQE를 게시한다. gate·channel이 모두 차 있거나 더 큰 전송, channel3/4는 EAGAIN을 Linux REISSUE로 넘긴다. io-wq 입장(`UNLOCKED|IOWQ=0x0a`)과 IOPOLL 입장 모두 `channel_dma_async`로 간다. io-wq worker는 descriptor snapshot, 첫 빈 channel lease, 요청 소유 page pin·DMA-BUF map, SG START까지 수행하고 `-EIOCBQUEUED`로 돌아온다. io-wq는 곧바로 ring의 다음 명령을 발행하고, 그 명령은 다음 빈 channel을 lease한다. 합계 `STRIPE_BYTES`(16 MiB) 이상 전송은 입장 시점의 빈 channel을 최대 `STRIPES`(4)개까지 함께 잡고 part를 byte가 고른 연속 구간으로 나눠 channel마다 chain 하나를 START하며, 모든 구간이 끝나면 완료된다(gpt-oss-20b p512 prefill logits D2H, TTFT 공식 대비 0.98배). 원형도 같은 동시성을 얻는다: io-wq worker가 `wait_for_completion_io`에서 잠들고 channel별 work가 STATUS를 poll한다(`npu_pdma.c:414-438,700-720`). worker가 STATUS poll을 직접 돌면 io-wq는 그 worker 하나에 머물고 한 카드의 전송이 channel0 하나에서 차례로 돈다(Qwen3-30B 4-card prefill의 D2H 8개, TTFT 1.03–1.07배; `serve-*`).

module work(`rngd-pdma`)는 STATUS·STOP·자원 반환 뒤 결과를 게시한다. PDU byte24는 signed result, byte28은 Release ready=1이다. `channel_dma_publish`는 io-wq 요청에 보관한 issue mask로 `__io_uring_cmd_done(command,result,0,mask,false)`를 호출하고, IOPOLL 요청에는 PDU ready를 세운다. 장치 참조 반환은 [DMA_MEMORY_OWNER.md](DMA_MEMORY_OWNER.md)에 있다.

```sh
ssh furiosa-npu-sandbox 'sed -n "62,84p" /usr/src/furiosa-driver-rngd-2026.3.1/include/npu_pdma_uapi.h'
ssh furiosa-npu-sandbox 'sed -n "236,307p;555,613p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_uring_cmd.c'
rg -n 'node_uring_cmd|channel_dma_async|channel_dma_publish|node_uring_iopoll' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
```
