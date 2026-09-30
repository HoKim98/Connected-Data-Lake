# kernel7 PDMA io_uring callback·완료값·공개 순서

2026-09-28 설치 원형2026.3.1의 C 분기와 자체 R7의 Rust 요청 구조를 직접 읽었다.
원형 A=`furiosa-npu-sandbox:/usr/src/furiosa-driver-rngd-2026.3.1`.
자체 C=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module`.
원형 kernel7 ko=`/mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko`.
`modinfo -F vermagic`는7.0.0-30-generic을 출력한다. 원형/R7 ko 모두 __io_uring_cmd_done과 __io_uring_cmd_do_in_task를 참조한다.
hardware 입력·HOST 완료 경계는 [PDMA_DESCRIPTOR.md](PDMA_DESCRIPTOR.md), register fields는 [PDMA_FIELDS.md](PDMA_FIELDS.md)를 따른다.

## 요청 byte ABI

A `include/npu_pdma_uapi.h:62…84`, C `node.rs:128…165`의 사용자 입력이다.

| 구조 | byte 배치 | 총폭 |
|---|---|---|
| scatter command | countu64@0, desc_addru64@8 | 16B |
| DMA-BUF command | fdi32@0, countu32@4, desc_addru64@8 | 16B |
| scatter element | srcu64@0, dstu64@8, lenu64@16 | 24B |
| ioctl DMA descriptor | srcu64@0, dstu64@8, sizeu32@16, flagsu32@20 | 24B |

io_uring scatter의 마지막8B는 u64 length다. ioctl의 마지막8B는 두 u32 필드다.
opcode0=read,1=write,2=local copy,3=DMA-BUF read,4=DMA-BUF write다.
SQE cmd 영역은 offset48에서 시작한다. 두16B header는 일반 SQE64의 cmd 영역에 들어간다.
kernel `io_uring_cmd`는 file@0, sqe@8, cmd_opu32@16, flagsu32@20, pdu32B@24, unused8B@56다.
이 배치는 [Linux7 cmd.h](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/io_uring/cmd.h)의 struct와 typed SQE macro에 연결된다.

## 원형 커널 호환 분기

A `src/npu_platform.h:27…32,90…118`, `src/npu_pdma_uring_cmd.c:236…252`의 compile 선택이다.

| 커널 경계 | source 선택 |
|---|---|
| ≥6.8 | linux/io_uring/cmd.h 포함 |
| <6.4 | ioucmd의 cmd pointer |
| 6.4…6.x | io_uring_sqe_cmd(sqe) |
| ≥7.0 | io_uring_sqe_cmd(sqe,type) |
| <6.18 | io_uring_cmd_done(cmd,res,0,flags) |
| ≥6.18 | io_uring_cmd_done(cmd,res,flags) |
| <6.19 callback | (io_uring_cmd pointer,issue_flags) |
| ≥6.19 callback | (io_tw_req,io_tw_token_t)→io_uring_cmd_from_tw |

kernel7의3인자 wrapper는 __io_uring_cmd_done(cmd,res,0,flags,false)를 호출한다.
C `node.rs:1003`은 이5인자 함수를 직접 호출한다. result/res2/flags/CQE32 선택은 같은 ABI다.
원형 새 task callback은 IO_URING_F_COMPLETE_DEFER를 사용한다. kernel의 task-work issue mask도 같은 값1이다.
flags 값은 [Linux7 io_uring_types.h](https://raw.githubusercontent.com/torvalds/linux/v7.0/include/linux/io_uring_types.h)의 enum을 따른다.

| mask | 값 | 소비 경계 |
|---|---|---|
| COMPLETE_DEFER | 1 | task work의 deferred completion |
| UNLOCKED / IOWQ / INLINE | 2 /8 /16 | kernel 실행 context |
| NONBLOCK | 0x80000000 | 원형/R7 scatter는−EAGAIN으로 io-wq 실행 선택 |
| SQE128 / CQE32 | 0x100 /0x200 | ring request 형상 |
| IOPOLL | 0x400 | DMA-BUF callback polling |
| CANCEL / COMPAT | 0x800 /0x1000 | 취소 callback / compat ring |

kernel은 −EAGAIN에서 cmd flags의 REISSUE bit31을 추가하고 재실행한다. C는 이 bit31을 받아들인다.

## 완료값과 cleanup 순서

A `npu_pdma_uring_cmd:622…684`의 scatter0…2는 성공0/실패 음수 errno를 반환한다.
NONBLOCK은−EAGAIN, IOPOLL은−EOPNOTSUPP로 처리한다. DMA-BUF3/4는−EIOCBQUEUED로 요청을 유지한다.
A DMA-BUF는 IOPOLL mask에 따라 async worker 또는 polling callback을 선택한다(`:418…425`).

| 경로 | DMA→완료 공개 순서 | 전달값 |
|---|---|---|
| 원형 async | wait→stop→desc release→unlock→dmabuf unmap/detach/put→PDU result→task callback | stop 이후 req.result |
| 원형 IOPOLL | HOST poll→req.result 저장→stop→cmd_done→unlock→desc release→dmabuf 정리 | stop 이전 local ret |
| R7 DMA-BUF | 채널 DMA wait→DmaBufMap drop→함수 result→PDU result→iopoll done | 실제 동기 처리 result |

A async `npu_pdma_dmabuf_completion:254…281`은 stop 뒤 req.result를 읽고 pdu.result로 옮긴다.
task callback은 PDU의 result만 읽는다. callback 게시 뒤 별도 DMA request 구조를 해제한다.
A IOPOLL `npu_pdma_uring_cmd_iopoll:555…613`은 HOST positive를 local ret0으로 바꾸고 req.result=0을 쓴다.
후속 stop은 req.result를−EIO로 바꾼다. cmd_done의 인자는 local ret0을 유지한다.
같은 STATUS0/START1에서 async는−EIO를 공개하고 IOPOLL은 local0을 공개하는 직접 source 흐름이 있다.

C `DmaBufMap::drop:210…220`, `channel_dmabuf_cmd:1013…1105`, `node_uring_cmd:906…925`는 mapping 정리를 함수 반환 전에 끝낸다.
IOPOLL은 동기 처리 결과를 PDU에 저장하고−529로 반환한다. `node_uring_iopoll:992…1006`이 같은 result를 게시한다.
R7의 completed DMA 판정은 STATUS end와 CONTROL.START0을 함께 기다린다.

kernel [uring_cmd.c](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/uring_cmd.c)의 __io_uring_cmd_done은 result를 저장하고 IOPOLL의 iopoll_completed를 release-store1로 게시한다.
따라서 원형 IOPOLL의 완료 공개는 DMA-BUF cleanup 앞이며 R7의 완료 공개는 cleanup 뒤다.
driver mapping 정리와 SDK host lease의 shared state는 각 소유 계층에서 전이한다. SDK lease/CQE consumer 연결은 runtime 소유 경계다.
kernel의 일반 반환 처리에서 −EIOCBQUEUED는 요청을 유지하고,0은 성공 CQE, 음수 errno는 실패 CQE를 선택한다.

## 현재 범위와 읽기

```sh
ssh furiosa-npu-sandbox 'sed -n "62,84p" /usr/src/furiosa-driver-rngd-2026.3.1/include/npu_pdma_uapi.h'
ssh furiosa-npu-sandbox 'sed -n "90,118p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_platform.h'
ssh furiosa-npu-sandbox 'sed -n "236,281p;553,684p" /usr/src/furiosa-driver-rngd-2026.3.1/src/npu_pdma_uring_cmd.c'
ssh furiosa-npu-sandbox 'nm -u /mnt/build/polytime-goal2-gpt/official-module-7.0.0-30/furiosa_rngd.ko | grep io_uring'
sed -n '128,165p;210,220p;906,925p;992,1105p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4a-cdev-resched/module/node.rs
```

## R10 요청 소유 SG·비동기 완료

R10 core=`examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module`.
`node.rs:176`의 ChannelRequest는 cmd pointer, immutable24B descriptor 배열, 전체 SG parts, user pin regions 또는 DMA-BUF attachment, coherent chain, BridgeLease를 소유한다.
`channel_dma_prepare:1075`은 header를 읽고 사용자 배열을 한 번 bulk-copy한다. opcode0/3은device→host,1/4는host→device다.
모든 HBM 범위·u64 합계·32bit total byte 범위를 먼저 계산하고, 이후 single START를 게시한다.
사용자0/1의 32MiB mapping 단위와8개 channel-local 캐시를 유지하며, 여러 mapping의 SG를 하나의 요청 chain으로 연결한다.
DMA-BUF3/4는 scatter offset과 mapped SG의 교집합을 같은 chain에 연결한다. PLDA descriptor 길이는0x00ffffffB 이하다.
`transfer.rs:357`의 prepare_sg_chain은 coherent32B descriptor 배열을 만들고 next를다음bus주소, 마지막next를0으로 쓴다.
`start_sg_chain:385`는 소유 channel의 HOST end/error만 W1C/readback한 뒤 기존 SG mode/type START를 한 번 게시한다.

| 경계 | R10 직접 source |
|---|---|
| NONBLOCK | snapshot·pin·attachment의GFP_KERNEL 경로를 io-wq로 재발행(−EAGAIN) |
| channel admission | admin.try_bridge가8개 channel 중 lease 하나를 획득; 기존1초/100…200µs 정책 |
| START 이후 | channel_dma_async:1034가module workqueue에 owned request를 게시하고−529 반환 |
| terminal wait | channel_dma_complete:1198→wait_sg_chain:395; STATUS end·PRC_LENGTH==total |
| STOP·latch | finish_sg_chain:422→finish_peer_linear; START clear 후소유HOST bits W1C/readback |
| user output | release_user_region:347의sync_for_cpu 후캐시반환 |
| DMA-BUF output | DmaBufMap drop의unmap→detach→put |
| CQE | chain·mapping 정리→channel lease release→PDU result→ready.release→task callback |
| IOPOLL | PDU+4 AtomicU32를acquire/CAS1→2 후실제signed result로cmd_done |

```sh
rg -n 'ChannelRequest|channel_dma_|node_uring_iopoll' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/node.rs
rg -n 'user_region|sg_chain' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/transfer.rs
sed -n '253,311p' examples/furiosa-npu-driver-rngd/guest/src/kmod-profiles/gpt-host70-v4d-cdev-async-dmabuf/module/pdma_user.c
```

## NONBLOCK·io-wq·사용자 mm 수명

`node.rs:939`의NONBLOCK→−EAGAIN은snapshot KVec와GFP_KERNEL pin/map을sleepable io-wq admission에연결한다.
[uring_cmd.c:258…263](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/uring_cmd.c)은REISSUE flag를추가하고−529에서요청을유지한다.
[io_uring.c:1370…1458](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/io_uring.c)의worker issue flags는UNLOCKED|IOWQ이며queued return은worker의다음요청실행을연다.
[io-wq.c:861](https://raw.githubusercontent.com/torvalds/linux/v7.0/io_uring/io-wq.c)→[fork.c:2437…2448](https://raw.githubusercontent.com/torvalds/linux/v7.0/kernel/fork.c)의create_io_thread는CLONE_VM|CLONE_FILES로생성한다. admission current.mm는submitter mm다.
`pdma_user.c:121…153`은current.mm를mmgrab하고interval notifier를등록한뒤FOLL_LONGTERM으로pin한다. device→host는FOLL_WRITE도선택한다.
주소공간변경은invalidate callback:37…48이invalidated=true로게시한다. cache hit와sync_for_device:73…87은같은mm·invalidated0을요구한다.
완료worker의sync_for_cpu:91…102는저장된device/table/direction을사용한다. STOP 뒤캐시반환은원래mm의구조참조·pin·IOVA를유지한다.
다음사용자admission이동일mm와invalidated0을다시선택한다. 캐시교체/Bridge drop은notifier remove→DMA unmap→page unpin→mmdrop 순서로정리한다.

## request-wide SG 완료와 one-page ring 범위

첫R10 모듈의SDK3 원형FXB 초기화는firmware/PE init 뒤loading_last_tw32에서종료했다.
첫opcode1 1257472B 요청은네카드모두completion−28을반환했고HTTP 요청수는0이었다(현재팀root 관측).
직접원인은freestanding `guest/src/transfer.rs:1160` settle→admit:1017→submitted>MAX_RING_DESCRIPTORS→NoRoom−28이다.
MAX_RING_DESCRIPTORS:115는PAGE4096/descriptor32=128이다. 새pin mapping은이범위를넘는SG 조각을전체owned chain에싣는다.
STATUS는end/error bitset이며settle은end에서인자submitted를그대로반환한다. descriptor완료개수측정은이함수의source 의미와분리된다.
root 종료뒤RO 관측의ch0 STATUS0x40·PRC0x4fd40/16740/29d40/3fd40은earlySTOP에연결된진행바이트다.
갱신`wait_sg_chain:395…420`는complete(channel,status,1)로bitset을decode하고register9=PRC_LENGTH와chain.total을비교한다.
STATUS end=(bit0 reached_length 또는bit2 end_of_chain),error=0x3fff0f98,cancel=bit6이며PRC 주소는channel+0x24다.
terminal·PRC==total에서완료를선택하고후속finish가START0·HOST W1C를소유한다. terminal·shortbyte는−EIO와직접STATUS/PRC/total/descriptor count를게시한다.
원형`npu_pdma_pci.c:378…417`도STATUS1/START1에서softSTOP을게시하고성공을선택한다.
새계약은동적chain geometry와한번의channel operation을각자소유하며one-page ring의128개범위는기존ring경로에유지한다.
재현읽기: `sed -n '1017,1030p;1160,1174p' examples/furiosa-npu-driver-rngd/guest/src/transfer.rs` 및새profile `transfer.rs:395…430`.

## 빈 byte 요청과 admission 완료

원형`npu_pdma_uring_cmd.c:638,654`와R9 `node.rs:1129`는count0에서EINVAL을반환한다.
원형`npu_pdma.c:679…703`은positive count의len0 element를skip하고io_size0에서ret0으로request를정리한다.
R9의2pass scatter도모든len0을skip한뒤0으로반환한다. R10 첫prepare는같은sum0에서OUTSIDE−22를반환했다.
갱신`channel_dma_prepare:1101…1107`은snapshot의u64 합계를계산하고total0을Ok(None)으로선택한다.
`channel_dma_async:1039`는이결과를immediate0으로공개한다. 빈요청은채널lease·mapping·descriptor·START를획득하는앞에서완료된다.
긍정count의len0 element는src/dst0도같은빈요청의정의를따른다. 실제byte 요청은기존HBM·host·4GiB 범위를따른다.
`node.rs:1042`는prepare errno에npu/chip·opcode·result를게시하여SDK 오류와driver admission 경계를연결한다.
현재팀갱신R10 초기화관측은PE enqueue 뒤Unknown−22·서버종료다. 새diagnostic과빈요청완료는후속실행에서소비한다.
원형SG는`npu_pdma.c:695…706`의전체합을LENGTH에게시하고`plda_regs.h:386` STATUSbit0가LENGTH 도달을보고한다.
원형C의PRC_LENGTH 접근수는0이며offset0x424 선언이있다. R10의PRC==total은자체추가조건이고STATUS/LENGTH·STOP은원형직접계약이다.
