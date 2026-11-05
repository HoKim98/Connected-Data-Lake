# GPT N카드 EDF 적재와 PLDA 채널 입장

`loading EDF <file>`은 설치 SDK `llm_native`의 EDF 적재 future(`.text` 0x2610310)가 `Npu::execute_all` 오류에 붙이는 문맥이다(형식 조각 `.rodata` 0x4f120b, 호출 0x2612f77). 8개 PE group의 EDF 적재는 병렬로 진행된다.

vendor 드라이버는 노드 채널의 `xfer_lock` mutex와 `async_wq`에서 명령을 끝까지 대기시킨다(`npu_pdma.c:414-438,715`). 자체 kmod는 같은 규칙을 `admin::lease_channel`로 따른다. 채널 명령마다 첫 빈 PLDA 채널을 `try_bridge`와 `usleep_range(100,200)` 폴링으로 잡고, 고정 채널 대기 `take_channel`도 같은 주기로 PCI 제거까지 기다린다. 채널 입장은 카드별이고, peer group 크기는 SET_GROUP 요청의 remote 수(최대 7)에서 온다.

## TP 경로

| SDK 연산(ELF)                                         | 장치 명령       | 자체 kmod                                                                                        | vendor                                          |
| ----------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------ | ----------------------------------------------- |
| 같은 칩 CopyScattered (`0x80d79a1`, edx=2)            | `chN` cmd_op 2  | 원소마다 `lease_channel`, host bounce 2회                                                        | descriptor chain 1개                            |
| 칩 간 CopyScattered (`0x80d7b7e`, edx=0, `chNr` 순환) | `chNr` cmd_op 0 | `node.rs::remote_sg_cmd`: snapshot 1회, `peer::admit_remote` 1회, PLDA chain 1개, START·STOP 1회 | chain 1개 (`npu_pdma_remote.c:271-343`)         |
| PE opcode 0x80                                        | PE PDMA         | PLDA source = PE-view + 256 MiB                                                                  | `NPU_DRAM_BASE + src` (`npu_pdma_remote.c:145`) |

칩 간 연산의 목적 주소는 DMAR SET_GROUP 응답의 peer `dram_addr`에 offset을 더한 값이다(`0x80cbb38`). 전역 peer gate는 peer 주소 입장 구간만 보유하고, 카드별 inflight 수가 DMA 동안 IOVA 매핑을 유지한다. remote chain STOP 실패는 group을 `uncertain`으로 두고 chain page와 IOVA를 보존한다. `io_metrics`는 peer chain byte를 H2D·D2H와 별도 class 2로 센다.

## 4카드 RC5 TP32 적재

| 모듈   | `/v1/models` 200 | 적재 H2D                     | `-16`·`-110` 줄 |
| ------ | ---------------- | ---------------------------- | --------------- |
| 자체   | 82–92 s          | 74,549,877,760 B, 5,700 명령 | 0               |
| vendor | 65–68 s          | —                            | —               |

요청 R(max_tokens 16)의 자체/vendor 기하평균 비는 0.994, 95% CI [0.983, 1.005]이고(블록 6개, 표본 150·150), 자체 응답 165건의 token id·logprob이 vendor 응답과 일치한다.

serve 환경은 `TIKTOKEN_RS_CACHE_DIR`로 openai_harmony `o200k_base` 어휘 cache를 지정한다. 채널 입장 상태는 `dmesg`의 `uring opcode=`·`channel lease returned` 줄과 `/proc/<pid>/task/*/stack`의 첫 `furiosa_rngd` 프레임 분포에 나타난다.

관련 문서: [PE_PEER_HBM](PE_PEER_HBM.md) · [SG_CHAIN_ADMISSION](SG_CHAIN_ADMISSION.md) · [IO_URING_CMD](IO_URING_CMD.md)
