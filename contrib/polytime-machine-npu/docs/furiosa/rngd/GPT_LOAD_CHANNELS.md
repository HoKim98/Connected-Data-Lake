# GPT 4카드 EDF 적재와 PLDA 채널 계약

`loading EDF <file>`은 설치 SDK `llm_native`의 EDF 적재 future(`.text` 0x2610310)가 `Npu::execute_all` 오류에 붙이는 문맥이다(형식 조각 `.rodata` 0x4f120b, 호출 0x2612f77). 8개 PE group의 EDF 적재는 병렬로 진행되고, 문구의 파일은 오류 CQE를 받은 future의 EDF다. 기록된 4카드 실행 세 건은 legacy 묶음의 tw4 선두 EDF 세 개(first, last, mid)를 각각 지목했고, 실패 ioctl 0건과 PERT_HELLO 응답 8건을 남겼다. 채널 CQE를 기록한 실행은 H2D 64건 성공 뒤 `-EBUSY` 약 390건을 보였다. 원인 계열은 채널 입장 계약이다. vendor는 노드 채널의 `xfer_lock` mutex와 `async_wq`에서 명령을 대기시켜 끝까지 수행한다(`npu_pdma.c:414-438,715`).

## 4카드 TP32 경로

| SDK 연산(ELF) | 장치 명령 | 자체 kmod | vendor |
|---|---|---|---|
| 같은 칩 CopyScattered (`0x80d79a1`, edx=2) | `chN` cmd_op 2 | 원소마다 고정 채널 `with_bridge`, host bounce 2회 | descriptor chain 1개 |
| 칩 간 CopyScattered (`0x80d7b7e`, edx=0, `ch0r`–`ch3r` 순환) | `chNr` cmd_op 0 | 원소마다 고정 채널, 전역 peer gate를 DMA 구간 내내 보유 | chain 1개, 노드 채널 lock (`npu_pdma_remote.c:271-343`) |
| PE opcode 0x80 | PE PDMA | PLDA source = PE-view 주소 | `NPU_DRAM_BASE + src` (`npu_pdma_remote.c:145`) |

칩 간 연산의 목적 주소는 DMAR SET_GROUP 응답의 peer `dram_addr`에 offset을 더한 값이다(`0x80cbb38`). 고정 채널 대기 `admin::take_channel`은 `msleep(1)` 폴링 `TIMEOUT_MS*120`회 뒤 `-EBUSY`를 CQE로 돌려준다. H2D·D2H 입장 `try_bridge`는 `usleep_range(100,200)` 폴링으로 번호가 가장 낮은 빈 채널을 잡으므로, remote 명령이 고정한 채널 0–3의 인계를 H2D가 가져간다. 전역 peer gate는 4카드 16개 remote 노드의 요청을 한 줄로 세우고, 그 구간의 PE PDMA `lease_transfer`는 `-EBUSY` 재시도 끝에 `DMA_WAIT_NS` 기한의 `-110`을 받는다.

## 수정 (`/mnt/build/gpt-prep/kmod.patch`, kmod 4파일)

- `admin::lease_channel`: 모든 채널 명령이 같은 폴링으로 첫 빈 채널을 받는다.
- `node::remote_sg_cmd`: remote 요청 하나를 descriptor chain 하나와 START·STOP 한 번으로 수행하고 ATS를 유지한다.
- `peer::admit_remote`: gate는 BAR4 map 조회만 덮고, inflight 수가 DMA 구간의 IOVA를 유지한다.
- `peer::lease_transfer`: PLDA source에 `HBM_OFFSET`(256 MiB)을 더한다.
- cmd_op 2는 첫 빈 채널에서 원소별 host bounce로 수행한다.

## 하드웨어 순서

1. 고정 VM(`benchmarks/rngd-gpt-*` 구성, 4카드 vfio)에서 원본 모듈로 GPT를 띄우고 `dmesg`의 `uring opcode=` 64줄, `channel lease returned -16`, `/proc/<pid>/task/*/stack`의 첫 `furiosa_rngd` 프레임 분포를 모은다.
2. 패치 모듈로 같은 순서를 반복한다. 판정 기준은 `/v1/models` HTTP 200, `-16` 줄 0건, official 팔과의 token 일치다.

관련 문서: [PE_PEER_HBM](PE_PEER_HBM.md) · [SG_CHAIN_ADMISSION](SG_CHAIN_ADMISSION.md) · [IO_URING_CMD](IO_URING_CMD.md)
