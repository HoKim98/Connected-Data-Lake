# SDK 2026.3 DMA 명령·주소·출력 버퍼

SDK3 채널 HAL의 Read/ScatterRead는 cmd_op0, Write/ScatterWrite는 cmd_op1을 발행한다.
각 요청은 사용자 주소와 장치 주소를 담은 24B scatter 배열을 소유한다.
R10은 이 0/1 경로와 DMA-BUF3/4 경로를 같은 요청 완료·버퍼 반환 경계로 연결한다.
아래 수치는 원형 ELF에서 읽은 정적 계약이며 실행 시간은 [GPT_DRIVER_RESULTS.md](GOAL_STATUS_20260930.md)에 기록한다.

## 원형과 주소

`S=/mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so`.
`.text` VA=파일 byte offset+0x1000, `.rodata` VA=파일 offset,
`.data.rel.ro` VA=파일 offset+0x2000이다. GOT는 ELF RELATIVE 항목으로 callee를 읽는다.
Python API는 같은 디렉터리 `api.py:430–447`의 NativeLLMEngine 인자를 사용한다.
원형 모델은 `/mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb`다.

## HAL 이름과 명령 선택

`7e36390` formatter는 첫 u64에서 base `0x8000000000000027`을 빼고 RO9d90bc를 읽는다.
`7e0e970` interpreter도 같은 base와 RO98db7c를 사용한다.

| index/tag suffix | 이름·formatter PC | 실행 branch·최종 호출 |
|---|---|---|
| 0/27 | ScatterRead,7e363da→RO9d9450(len11) | 7e0ea01→7e0ead7→7e1e2e0→read0 |
| 1/28 | ScatterWrite,7e3662d→RO9d945b(len12) | 7e0ee48→7e0ef17→7e1e4e0→write1 |
| 2/29 | CopyScattered,7e3648e→RO9d9467(len13) | 7e0ebbb,별도 copy branch |
| 3/2a | Read,7e36513→RO5821dc(len4) | 7e0ec89→7e0ed59→7e1e2e0→read0 |
| 4/2b | Write,7e363ff→RO9d947a(len5) | 7e0eae1→7e0ebb1→7e1e4e0→write1 |
| 5/2c | Launch,7e3665d→RO9d9322(len6) | 7e0ef21,PE IPC branch |

원형 상위 호출 PC25b7299/25b7319,282a7d9/282a879,29ba810/29ba8b4는
GOTa282120→RELATIVE7e0e970에 HAL 명령과 채널 kind를 넘긴다.
generic executor PC7e0d0b8/7e0d154 및7e4e115/7e4e1b8도 같은 callee를 쓴다.
채널 kind byte는 interpreter 첫 단계의 RO9d73d8을 통해 fd family를 선택한다.

## Scatter read0

`7e1e2e0`의 PC7e1e439→GOTa29a798→80c7700,
PC80c7762 EDX=0→80c7767→80c7400으로 cmd_op을 고정한다.
80c7400의 인자는 RDI=result,ESI=fd,EDX=cmd_op,RCX=16B pair 배열,R8=장치 주소 배열이다.
pair는 `(사용자 주소,len)`이며 descriptor는 다음과 같이 저장한다.

| element24B offset | PC | 값 |
|---|---|---|
| 0 | 80c74cf | 장치 src=r15 |
| 8 | 80c74d3 | 사용자 dst=r14 |
| 16 | 80c74d8 | len:u64=r12 |

## Scatter write1

`7e1e4e0`의 PC7e1e639→GOTa29a7a0→80c7a40은 cmd_op1을 저장한다.
RDX의 pair 배열과 RCX의 장치 주소 배열을 합친다.
PC80c7b10 src=userptr@0,80c7b14 dst=device@8,80c7b19 len:u64@16이다.
host weight·입력의 HtoD HAL은 write1, 장치 결과의 DtoH HAL은 read0 방향을 선택한다.

## SQE64의 바이트 계약

read future의 SQE는 future+70,write future의 SQE는 future+78에서 시작한다.
생성 직후 flags·ioprio·uring_cmd_flags·len·bufindex·personality는0이다.
user_data 초기값0은 제출 단계의 요청 identity 자리다.

| SQE offset | 형상 | read PC / write PC |
|---|---|---|
| 0 | opcode46(0x2e),flags0,ioprio0 | 80c7613 / 80c7c58 |
| 4 | fd:i32 | 80c761e / 80c7c63 |
| 8 | cmd_op:u32 | 80c7625 / 80c7c66(1) |
| 12..27 | zero | 80c75a3 / write 초기 zero image |
| 28 | len:u32=0 | 80c7628 / 80c7c70 |
| 32 | user_data:u64=0 | 80c7632 / 80c7c7a |
| 48 | count:u64 | 80c764b / 80c7c93 |
| 56 | 24B 배열의 사용자 pointer:u64 | 80c7652 / 80c7c9a |

PE element fd의 `80c77d0`은 같은 SQE opcode46/cmd_op0으로 IPC를 발행한다.
그 cmd payload는 `{buf:u64,buf_len:u16,in_len:u16,reserved:u32}`다.
채널 fd의 cmd0 scatter header는 `{count:u64,arrayptr:u64}`다. file role이 두 계약을 구분한다.
DMA-BUF3/4의 header는 `{fd:i32,count:u32,arrayptr:u64}`이며
커널 계약은 [IO_URING_CMD.md](IO_URING_CMD.md)의 원형 UAPI 표를 따른다.

## 출력 주소·I/O lease·생성기

`7e253f0`은 host buffer의 offset/length 배열을 읽고
PC7e25430..43b에서 offset+len과 buffer extent를 비교한다.
PC7e25450..45f는 shared state의 signed count≥0에서 CAS(count+1)을 수행한다.
buffer+18의 사용자 base를 result+60에 보존한다(7e254fb/7e255e3).
`7e2a9a0`은 각 offset에 이 base를 더한다(7e2aaa0..ab39).
`7e2c060`은 이 absolute 주소와 길이를 16B pair로 묶어 HAL buffer를 소유한다.

단일 Read 생성기 PC7e5b0d3→7df8a90→7dfa270은 chip/cluster/core key로
iterator+40과+48의 버퍼를 선택한다. PC7dfa408/7dfa473에서 I/O lease를 획득하고
PC7dfa4f5→7e2c060 뒤PC7dfa558에 Read tag0x800000000000002a를 저장한다.
장치 source base는PC7e0ed45에서 buffer+40과 지역 offset의 합으로 계산한다.

scatter 생성기 PC7e33580/7e33641→7e374c0의 PC7e37879는
GOTa29a7c0→7e253f0으로 host lease와 region 배열을 구성한다.
PC7e37a09→7e2c060 뒤PC7e37a77의 tag0x8000000000000028을 저장한다.
HAL formatter/interpreter 표에서 이 tag는 ScatterWrite다.
따라서 이 생성기군의 인자 방향은 상위 Copy producer의 src/dst binding과 함께 읽는다.

원형 legacy last tw4의 공개 BF16[4,201088] output3342는
Copy3323→3342,is_htod=false,4개chip×402176B=1608704B다.
이 공개 출력 크기와 CPU sampling 연결은 [SAMPLING_RUNTIME.md](SAMPLING_RUNTIME.md)에 있다.
현재 정적 지도는 HAL의 read/write 선택과 SQE 사용자 주소까지 직접 닫았다.
구체 logits Copy가 선택하는 생성기·fd의 마지막 연결은 상위 Copy binding 지점에서 이어 읽는다.

## 완료 선택과 R10 연결

SDK3 ring은 SQPOLL flags2,IOPOLL bit0=0이다.
PC7e0c288은 zero params의 flags에2를 OR하고 PC7e0c290은 SQ idle1000ms를 저장한다.
`7e0c363→80f47e0→80ef910→80f2280→812c6f0`은 syscall425로 같은 params를 전달한다.
CQE가 반환된 뒤 요청의 I/O lease를 해제하고 CPU view가 count0에서 logits를 읽는다.
[GPT_BUFFER_LIFECYCLE.md](GPT_BUFFER_LIFECYCLE.md)는 counter와 소유 객체의 drop 주소를 구분한다.

R10 `gpt-host70-v4d-cdev-async-dmabuf/module/node.rs:948–952`는 채널0/1/3/4를
`channel_dma_async`에 연결하고,같은 owned request에서 START→terminal→mapping반환→CQE를 수행한다.
SQPOLL의 초기 NONBLOCK 발행은−EAGAIN으로 io-wq에 넘겨 pin/attachment를 획득한다.
일반 ring의 CQE는 task callback,IOPOLL은 별도 polling callback으로 게시한다.
R10의 내부 complete flags1과 SDK3 SQE flags0은 각각 커널 완료 단계와 사용자 제출 단계의 필드다.

## fd 플래그와 issue 플래그

SDK3 기본 채널 fd의 open64 flags는 `0x80202`(O_RDWR|O_TRUNC|O_CLOEXEC)다.
`7e11630` config 생성기는 +78 custom flags를0으로 저장한다(7e116d4/7e117fe).
`7e1e7b0`은 RO9d7564의 `NPU_NONBLOCK` 환경 항목을 읽고 성공 variant0을 true로 반환한다.
Lazy a2ae6d8이 true면 PC7e119b9가 config+78에 `0x4800`을 저장한다.
이 선택의 최종 fd flags는 `0x84a02`이며 O_DIRECT0x4000·O_NONBLOCK0x800을 더한다.

| config·open 전달 단계 | 원형 PC·필드 |
|---|---|
| custom flags 선택 | 7e116d4/7e117fe=0,7e119b9=4800 |
| config→장치 arg block | 80c9d2f config+78→rsp288;80c9d81→80cab20 |
| arg block→channel builder | 80cabc0 arg+10→rsp38;80cadd6→80d6ef0 |
| 채널0..3 및4..7 fd 목록 | 80d6f07 flags→rsp6c;80d7220/80d739c→80bea90/80bebc0 |
| 반복 open | 80b8efd EDX=flags→80b8f08→80c7010 |
| OpenOptions | 80c702d read/write=1/1;80c7034 truncate1;80c7039 customflags |
| open64 | GOTa281f98→7bccfa0→7bccdd0;7bcceb0→GOTa299278 |

`7bcce8a..97`은 `(custom & 0xfff7fffc)|2|0x200|0x80000`을 조합한다.
원형 driver는 `/usr/src/furiosa-driver-rngd-2026.3.1/src/`에 있다.
`npu_pdma.c:89–91`은 fd O_NONBLOCK을 읽고 `−EOPNOTSUPP`를 반환한다.
SQE flags0,fd O_NONBLOCK0,issue_flags NONBLOCK은 각각 제출·open·커널 발행 상태다.

## Linux7 SQPOLL→io-wq 계약

SDK3 생성 SQE64의 flags byte0은 IOSQE_ASYNC bit4를0으로 둔다.
Linux7 `sqpoll.c:204–234`의 SQ thread는 `io_submit_sqes(ctx,to_submit)`을 호출한다.
`io_uring.c:1920`은 일반 요청을 INLINE 경로로 넘긴다.
`io_queue_sqe:1630–1641`의 첫 issue flags는 `0x80000011`이다.
이는 NONBLOCK0x80000000|COMPLETE_DEFER1|INLINE0x10의 합이다.
[Linux7 submission source](https://github.com/torvalds/linux/blob/v7.0/io_uring/io_uring.c#L1605-L1662)

| 경계 | 원형 source·동작 |
|---|---|
| 최초 scatter0/1/2 | npu_pdma_uring_cmd.c630/645/659,NONBLOCK→−EAGAIN |
| 최초 DMA-BUF3/4 | 같은 파일398,채널 busy+NONBLOCK→−EAGAIN |
| 요청 재발행 표시 | uring_cmd.c277–279,REISSUE bit31 설정 |
| 요청 SQE 소유 | uring_cmd.c227–236,64B를 async_data에 복사 |
| io-wq 전환 | io_uring.c1605–1620,APOLL_ABORTED→io_queue_iowq |
| poll 선택 | opdef.c421–430 URING_CMD pollin/out0;poll.c701–709→APOLL_ABORTED |
| worker 발행 | io_uring.c1464,UNLOCKED2|IOWQ8=`0xA`,NONBLOCK0 |
| worker 완료 오류 | io_uring.c1519–1553,EAGAIN→task_queue_fail |
| 장치 async 소유 | npu_pdma_uring_cmd.c423–429,module workqueue→−EIOCBQUEUED |

URING_CMD의 opcode poll 설정0과 SDK ring IOPOLL0이 worker EAGAIN의 종료 조건을 정한다.
blocking worker는 요청 admission·pin·descriptor 소유권을 획득한 뒤 장치 완료로 이어진다.
`uring_cmd.c281–287`은 −EIOCBQUEUED 요청을 보존하고 일반 결과를 CQE 경로로 전달한다.
[Linux7 uring_cmd source](https://github.com/torvalds/linux/blob/v7.0/io_uring/uring_cmd.c#L227-L287)
IOSQE_ASYNC=0x10을 선택하면 `io_uring.c1905–1915`가 초기 발행 대신 io-wq fallback을 선택한다.
URING_CMD poll 설정0은 forced-ASYNC worker의 NONBLOCK 추가 조건도0으로 정한다(1509–1515).
R10의 첫 EAGAIN 이후 발행은 `issue_flags=0xA`와 요청 자체 workqueue 소유 경계를 따른다.
Linux7 준비 header는 `/mnt/build/polytime-npu-work/driver-latency-idle-sqcache/toolchain/kbuild-7.0.0-30-generic/`다.
`include/linux/io_uring_types.h:23–37`에 플래그 값,`include/uapi/linux/io_uring.h:141–164`에 SQE bit가 있다.

## 재현 명령

```sh
objdump -d -M intel --start-address=0x7e0e970 --stop-address=0x7e0ef20 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x80c7400 --stop-address=0x80c76d0 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x80c7a40 --stop-address=0x80c7cc5 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x7dfa3a8 --stop-address=0x7dfa586 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x7e117fe --stop-address=0x7e119da /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x80c9d2a --stop-address=0x80c9d86 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
objdump -d -M intel --start-address=0x7bccdd0 --stop-address=0x7bcceb6 /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so
readelf -rW /mnt/build/polytime-goal2-gpt/sdk-2026.3-primary/llm_native.so | rg 'a282120|a29a798|a29a7a0|a29a7c0|a284010'
unzip -l /mnt/build/models/furiosa-ai/gpt-oss-120b-v2026.3/gpt-oss-120b-6317c7f93b-6f1dded303-2606290751.fxb | rg 'last_tokenwise.*tw4.edf|first_tokenwise.*tw4.edf'
```
