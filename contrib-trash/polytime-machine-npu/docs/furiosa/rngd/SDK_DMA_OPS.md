# 설치 SDK의 DMA 제출 ABI

설치 `llm_native.cpython-312-x86_64-linux-gnu.so`의 HAL interpreter VA `0x7e0e970`은 Read 계열을 채널 cmd_op0, Write 계열을 cmd_op1로 내린다. ELF `.text` VA는 file offset에 `0x1000`을 더한 값이다. 자체 `guest/src/kmod/node.rs::node_uring_cmd`는 channel fd와 PE element fd의 역할로 같은 opcode 번호를 해석한다.

| HAL tag suffix | 의미               | SDK ELF 경로                                            |
| -------------: | ------------------ | ------------------------------------------------------- |
| `0x27/0x2a`    | ScatterRead/Read   | `0x7e0ead7/0x7e0ed59 → 0x7e1e2e0 → 0x80c7400`, channel0 |
| `0x28/0x2b`    | ScatterWrite/Write | `0x7e0ef17/0x7e0ebb1 → 0x7e1e4e0 → 0x80c7a40`, channel1 |
| `0x29`         | CopyScattered      | `0x7e0ebbb`, 장치 내부 복사                             |
| `0x2c`         | Launch             | `0x7e0ef21`, PE IPC                                     |

Read element는 `{device_src:u64@0,user_dst:u64@8,len:u64@16}`이며 기록 PC는 `0x80c74cf/d3/d8`이다. Write element는 `{user_src:u64@0,device_dst:u64@8,len:u64@16}`이며 PC는 `0x80c7b10/14/19`다. SDK host-buffer `0x7e253f0`의 lease counter는 CAS로 count+1을 만들고 result+0x60에 사용자 base pointer를 공급한다. `0x7e2a9a0/0x7e2c060`은 region offset과 length를 element에 넣는다.

64B SQE의 opcode `0x2e`, fd byte4, cmd_op byte8, user_data byte32, command byte48을 사용한다. channel0/1의 command는 `{count:u64,array_pointer:u64}`, DMA-BUF3/4는 `{fd:i32,count:u32,array_pointer:u64}`, PE element0은 `{buffer:u64,capacity:u16,input_length:u16,reserved:u32}`다. 자체 수신형은 `PdmaScatterIo/PdmaDmabufIo/PeIpcDesc`다.

SDK channel open 기본 flags `0x80202`는 `O_RDWR|O_TRUNC|O_CLOEXEC`이다(ELF `0x7e116d4/0x7e117fe→0x80c7010`). SDK SQPOLL bit는 1, IOPOLL bit는 0이다(`0x7e0c288/0x7e0c290`). 커널 issue flag `NONBLOCK=0x80000000`의 EAGAIN은 io-wq로 이어지고 `UNLOCKED|IOWQ=0x0a` 입장이 `channel_dma_async`에서 START 뒤 `-EIOCBQUEUED`로 돌아온다. fd의 `O_NONBLOCK` 설정은 공식 `npu_pdma.c::npu_pdma_open`의 EOPNOTSUPP 경로에 연결된다. 명령 소유 수명은 [PDMA_USER_LIFETIME.md](PDMA_USER_LIFETIME.md)에 있다.

```sh
ssh furiosa-npu-sandbox 'sdk=$(find /mnt/build/venvs/furiosa-llm-2026.3.0/lib/python3.12/site-packages/furiosa -maxdepth 1 -name "llm_native*.so" -print -quit); objdump -d -M intel --start-address=0x7e0e970 --stop-address=0x7e0ef30 "$sdk"; objdump -d -M intel --start-address=0x80c74b0 --stop-address=0x80c7b35 "$sdk"'
rg -n 'PdmaScatterIo|PdmaDmabufIo|PeIpcDesc|node_uring_cmd' examples/furiosa-npu-driver-rngd/guest/src/kmod/node.rs
```
