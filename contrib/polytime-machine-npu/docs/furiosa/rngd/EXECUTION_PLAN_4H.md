# RNGD 4시간 수락 실행 계약 — 2026-09-24 07:00–11:00 UTC

## 판정 원칙

11:00 UTC에 하나의 고정된 코드·checkpoint·장치·VM 실행 manifest로 판정한다. [TODO.md](TODO.md)의 **T01–T20 전부**, 실제 checkpoint를 쓰는 2026년 9월 Ollama 목록 **240개 모델 전부**, 공식 GPT-OSS-120B의 전체 토큰 생성, 공개 성능의 동일 조건 재현, NPU 기반 HTTP 응답, 자체 드라이버의 4카드 VM 실행이 모두 통과해야만 최종 수락은 100%다. T01은 128개 opcode의 유효 입력·효과·오류까지, T16은 15개 하드웨어 요구의 7개 field까지 검증해야 한다. 부분 probe, 합성 모델 fixture, 서로 다른 실행의 성공 행을 합쳐 완주로 세지 않는다. **어느 항목이든 누락·실패·근거 부족이면 최종 수락은 0%**이며, 통과한 하위 검사는 별도 관측치로만 남긴다.

범위는 T01 opcode, T02 indirect DMA, T03 PCI/복구, T04 TRF/VRF, T05 fetch, T06 contraction, T07 accumulator, T08 vector, T09 특수값, T10 sparse, T11 학습, T12 FFT, T13 multi-PE/card, T14 모델, T15 성능, T16 semantic ledger, T17 firmware 수명, T18 VM 통합, T19 독립 lowering, T20 아키텍처 확장이다.

## 10:15 UTC 현재까지의 기록

| 시각 UTC | 확인된 활동과 결과 | 고정 근거 |
| --- | --- | --- |
| 07:00–08:15 | VFIO DMA·복구와 자체 드라이버의 빌드/VM 실험을 진행했다. BF16 물리 타일과 GPT-OSS key-projection 타일의 범위까지 도달했다. | `/mnt/build/polytime-npu-work/vfio-vm-dma-attempt/`의 시간별 로그; [상태표](EVIDENCE_STATUS.md) |
| 08:15–09:35 | 자체 드라이버, PolyASM 타일, guest fixture를 반복 빌드·검사했다. 공식 GPT-OSS 서버의 긴 요청 루프를 기록했고, 2 GiB initrd 실패 뒤 8 GiB KVM 구성을 준비했다. 09:35 하드웨어 coverage 집계는 **14/105 field, 0/15 완성 요구**였다. | `/mnt/build/polytime-npu-work/official-gpt-oss-baseline-2026-09-24/official-baseline-long-loop/report.json`; `rngd-linux-vm-2g-initrd-failure.json`; [coverage JSON](../../../tests/reference/rngd-hardware-coverage-2026-09-24.json) |
| 09:35–10:15 | 공식 GPT-OSS token-ID HTTP 루프는 20/20을 보고했고 엄격 TPOT는 null이다. Polytime endpoint는 0/20이었다. 보조 KVM suite는 91 harness 중 89 실행·2 skip, 1,529/1,529 case였다. 자체 드라이버 8 GiB VM transcript는 11/11 명령, record 7810 타일의 32 byte 비교와 host restore를 기록했다. 직결 record 7810 guest serial도 32 byte와 exit 0을 기록하지만, 그 파일만으로 command binding과 host restore는 증명되지 않는다. | [token-ID 비교](../../../tests/reference/hf-baseline/gpt-oss-120b-2026-09-24-token-ids-vm.json), [KVM 결과](../../../tests/reference/rngd-linux-vm.json), [자체 드라이버 로그](../../../tests/reference/physical-vm/custom-driver-marker-record7810-2026-09-24.log), [직결 로그](../../../tests/reference/physical-vm/marker-record7810-2026-09-24.log), [무결성 보고서](../../../tests/reference/rngd-evidence-integrity-2026-09-24.json) |
| 10:15–10:46 | 자체 드라이버가 네 카드 전체를 결속하고 설치된 `furiosa-smi info`의 네 행을 제공했다. 104 GiB VM의 공식 GPT-OSS FXB 서버는 TP32 초기화에 도달했다. 첫 syscall 진단은 200바이트 DMAR 그룹 요청을 확인했고, 다음 VM은 네 카드의 첫 그룹을 성립시킨 뒤 동일 그룹 재요청에서 `EBUSY`를 확인했다. 공급사 드라이버의 기존 매핑 재사용 계약을 반영한 모듈을 빌드했고, 세 번째 104 GiB VM에서 15개 shard를 로딩 중이다. | [VM 원시 결과와 SHA-256](EVIDENCE_STATUS.md), [ABI 역공학 절차](../../../REVERSE_ENGINEERING.md) |
| 10:46–10:54 | 동일 DMAR 그룹 재사용과 요청 PE mask별 ATU를 공급사 ABI에 맞춰 차례로 확인했다. 네 번째 VM은 두 PE 그룹 열기, 능력 조회, 공유 매핑, `io_uring` 제출까지 통과했고 첫 EDF 로딩에서 중단됐다. 최종 자체 드라이버 로컬 검사 133/133과 노드 검사 23/23을 통과했다. PE 완료 큐를 직접 기록하는 다섯 번째 VM이 10:54에 시작됐다. | [각 VM의 원시 로그와 SHA-256](EVIDENCE_STATUS.md), [PE 진단 근거](../../../REVERSE_ENGINEERING.md) |
| 10:54–11:00 | 다섯 번째 VM은 네 카드의 8개 PE IPC가 각각 222바이트 요청과 32바이트 CQ 응답을 완료함을 확인했다. 공식 서버는 마지막 EDF 로딩에서 종료되어 HTTP 준비 단계에 도달하지 못했다. 원시 로그와 trace를 고정하고 네 카드의 host 드라이버 복원을 확인했다. 10:58 사전 점검은 4개 필수 관문 중 0개를 통과했다. | [최종 사전 점검](../../../tests/reference/rngd-final-preflight-2026-09-24.json), [원시 증거](EVIDENCE_STATUS.md) |

[사전 점검](ACCEPTANCE_PREFLIGHT.md)은 현재 4개 필수 게이트 중 0개 완료, 최종 **0%**로 판정한다. 현재 기록에는 240개 실제 모델의 전체 추론, Polytime gateway의 성공한 NPU HTTP 응답, 동일 조건의 엄격 TPOT, 128개 opcode 전체의 하드웨어 의미 검증이 없다.

시간당 VM 추론 실행량, 드라이버 없는 실행량, 병렬 작업 수와 남은 시간은
[`stat.csv`](../../../stat.csv)에 기록한다. 10:00–11:00 행은 11:00 UTC의
원시 실행 결과를 대조한 뒤 확정한다.

## 10:15–11:00 UTC 실행 순서와 중단 조건

| 마감 시각 UTC | 수행·증거 | 다음 단계로 넘기는 조건 |
| --- | --- | --- |
| 10:30 | 예약된 9d/9e/e3/e4 네 카드만 쓰는 자체 드라이버 Linux VM을 실행한다. 4개 PCI identity, firmware/PE 소유권, 명령 종료 코드, card별 상태와 원시 guest/host 로그를 보존한다. | 네 카드 모두 실제 자체 드라이버에 결속되고 VM이 정상 종료해야 한다. 한 카드라도 실패하면 전체 모델/벤치마크 수락 주장은 중단하고 실패 로그를 보존한다. |
| 10:42 | 위 VM에서 고정된 공식 checkpoint의 전체 추론을 실행한다. Polytime gateway는 [실행 경계](../../../../../examples/ai-inference/gpt-oss-120b/INTEGRATION.md)에 기록한 RNGD machine 인스턴스화 관문을 먼저 판정한다. 관문이 열린 경우에만 같은 checkpoint로 NPU HTTP 토큰 응답을 실행한다. 모델 revision·파일 SHA-256·입력 토큰·출력 토큰·실제 NPU 실행 경로를 같은 실행 manifest에 기록한다. | checkpoint tile이나 synthetic fixture가 아닌 전체 모델의 재현 가능한 토큰 결과와 성공한 NPU HTTP 응답이 있어야 한다. 실패하면 성능 수치는 수락 근거가 될 수 없다. |
| 10:52 | 기능 게이트가 선 경우에만 공식 경로와 Polytime 경로를 동일한 checkpoint, 카드 수, batch, prompt, 생성 길이, warmup, timing 경계로 반복 측정한다. 원시 HTTP status·SSE token ID·토큰별 시각과 요청별 실패를 보존한다. 공개 Qwen3-32B 4카드 batch 32 조건 및 GPT-OSS 목표는 각각 원문 조건이 확정된 경우에만 비교한다. | 양쪽 endpoint 성공과 엄격 TPOT 계산 입력이 모두 있어야 비교 verdict를 낸다. 조건이 다르거나 시간이 부족하면 `unmeasured`로 둔다. |
| 10:58 | 네 카드의 host driver 복원을 확인하고 원시 로그·VM 구성·binary·checkpoint·결과 JSON을 SHA-256 manifest로 고정한다. [무결성 verifier](../../../../../hack/polytime/furiosa-npu/verify-rngd-evidence-integrity.py), [coverage](../../../tests/reference/rngd-hardware-coverage-2026-09-24.json), 사전 점검을 새 입력에 대해 다시 평가한다. 기존 pin과 새 실행을 구별한다. | 원시 증거·pin·복원 상태가 확인되어야 새 행을 근거로 사용한다. 재실행 없이 결손은 결손으로 기록한다. |
| 11:00 | 단일 수락 manifest에서 T01–T20, 240개 모델, HTTP, 공개 성능, 자체 드라이버 4카드 VM의 모든 조건을 대조한다. | 하나라도 열린 항목이면 **0%**, 각 열린 항목의 증거 경로와 후속 작업을 남긴다. |

시간 제한은 증거 기준을 낮추지 않는다. 11:00까지 완료되지 않은 128-opcode 의미, 나머지 하드웨어 field, 240개 실제 모델, 전체 checkpoint binder, 동일 조건 성능은 **보류**로 기록한다. 예상 성공이나 계획된 실행을 완료 결과로 쓰지 않는다.

## 11:00 UTC 수락 판정

단일 최종 수락 결과는 **0%**다. 128개 opcode의 전체 효과, 15개 하드웨어 요구, 240개 실제 모델의 Polytime 추론, `wasm-direct gateway` NPU HTTP, GPT-OSS-120B의 동일 조건 성능 재현이 완주 조건에 남았다. 공식 모델의 자체 드라이버 경로는 마지막 EDF 로딩에서 중단됐다. 보조 성공 결과와 시간당 실행량은 각각 [상태표](EVIDENCE_STATUS.md)와 [`stat.csv`](../../../stat.csv)에 고정했다.
