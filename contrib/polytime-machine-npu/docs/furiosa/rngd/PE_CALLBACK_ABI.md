# PE task 진입과 고정 callback 슬롯

`runtime/pe_bootstrap.rs::install_callbacks`는 PE-local `0xfff80..0xffff8`에 runtime pointer와 ID를 쓴다. 원형 SDK3 PEOS의 task object `+32/+40`은 private argv pointer와 `operand_count:u16`을 보관한다. PEOS `0x24df4..0x24f14`는 `X0=[object+32], X1=operand_count, X2=0`을 설정하고 `0x68` stack 전환에 진입한다. 원형 task SP는 `0x360000`이다. 자체 PTN0 Run은 `X0=INPUT+24`, `X1=[INPUT+16]`의 word count, `X2=0`, `X16=entry`로 `BLR X16`을 실행하며 stack도 `0x360000`(`TASK_STACK`)이다. Native task frame은 SCM task window에 놓여 LOADSFR 주소가 SCM을 가리키고, 그 위 `[0x360000,0x380000)`은 program cache 확장이다. `Stream::Launch`의 `operand_count` 명칭은 SDK3 ELF `0x6a30`, u16 reader는 `0x6a58`에 있다.

| PE 주소                   | 자체 image 게시값                        | 원형 task 연결                                                                 |
| ------------------------- | ---------------------------------------- | ------------------------------------------------------------------------------ |
| `0xffed0`                 | 0으로 초기화된 PEOS 상태 word            | PEOS `0x76f8..0x7708`의 `[0xeb000,0xfff80)` u64 clear                          |
| `0xfff80`                 | fused peer 수                            | task header `0x7a280b/0x7a2a85`                                                |
| `0xfff88`                 | `clock_ready`                            | PEOS writer `0x76cc`                                                           |
| `0xfff90`                 | `peer_dma(source,destination,length)`    | PE→host opcode `0x80`                                                          |
| `0xfff98`                 | `profile_event`                          | profile event 함수                                                             |
| `0xfffa0`                 | profile level 0                          | PEOS `0xb3d0..0xb3e0`의 `[X19+757]` 또는 `0xead4..0xeae4`의 context `+72` byte |
| `0xfffb8/0xfffc0`         | task error / `yield_task(code)`          | 0x200 TUC 양보, `code>>8==3` peer 양보                                         |
| `0xfffc8/0xfffd0`         | profile tuple 시작 / event               | 두 callback 모두 task 반환 ABI 사용                                            |
| `0xfffd8/0xfffe0/0xfffe8` | physical NPU / virtual NPU / physical PE | PEOS writer `0x76d8/0x76e8/0x76f4`                                             |
| `0xffff8`                 | TUC completion hook                      | hook 인자 X0=0                                                                 |

`0xffed0`과 `0xfffa0`은 고정 runtime 슬롯이며 task image base를 더하는 PC-relative 참조와 구분된다. Qwen first PE text `0x16b4..0x16f0`은 `0xfffa0`을 profile 분기에 읽는다. `yield_task(0x200)`는 TUC `0x0c000050/+0x58`의 head/tail 차이 `(tail−head)&15`를 소비하고 hook을 X0=0으로 호출한다. Qwen first EDF `0x48e4..0x491c`는 `0xffea0/0xffea4` counter 비교와 `0xfffc0` 호출을 결합한다.

`peer_dma`는 X0/X1/X2 source/destination/length를 64B frame `SP+32/+40/+48`에 보관하고 host coherent CQ에 opcode `0x80`, payload 세 u64, ID 하위 8bit를 보낸다. Host SQ는 같은 ID에 signed result 한 word를 싣는다. `pe.rs::finish_pending`과 `uring_done_in_task`는 host opcode 0/1의 reply byte와 user CQE를 소유한다. SQ/CQ 주소·index와 PE DMA channel lease는 [PE CQ 소유권](PE_CQE_OWNERSHIP.md)에 있다.

소스 좌표: `contrib/polytime-machine-npu/src/runtime/pe_bootstrap.rs::{install_callbacks,enter_task,yield_task,tuc_events,peer_dma}`; SDK3 설치 PEOS `llm_native.so` file offset `0x98de0c`, 길이 `0x48000`; `examples/furiosa-npu-driver-rngd/guest/src/kmod/pe.rs`.
