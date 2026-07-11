# HANDOFF — 재부팅 후 실 Device-DAX(pmem) 캠페인 절차 (2026-07-13)

사용자 지시("재부팅을 할 거면 하고, pmem을 만들거면 만들고, 묻지 말라")에 따라 GRUB에 `memmap=8G!16G`를 설정하고 재부팅했다(백업: `/etc/default/grub.bak-pre-pmem`). ndctl/daxctl 설치 완료. 이 문서는 재부팅 직후 세션이 이어서 실행할 절차다.

## 목적

논문의 최상위 [INHERENT] 공격선 — "통계 leg가 page-cache 파일 스탠드인이라 VM1(pinning)이 어떤 실험에서도 실현되지 않는다" — 를 **실제 /dev/dax**(커널이 실제로 pinning을 보장하는 Device-DAX)로 제거한다. CXL 실리콘 없이 memmap 예약 pmem으로 진짜 Device-DAX 의미론을 획득한다(R126 패널 A-F1이 지적한 바로 그 경로).

## 재부팅 후 절차 (순서대로)

1. **pmem 확인**: `cat /proc/cmdline`에 memmap 존재 확인, `ls /dev/pmem*` → `/dev/pmem0`(8GiB) 기대. 실패 시(부팅은 되었으나 pmem 없음) `/etc/default/grub.bak-pre-pmem` 복원 후 재부팅해 원상복구하고 MILESTONES에 기록.
2. **devdax 변환**: `sudo ndctl create-namespace -f -e namespace0.0 --mode=devdax` → `/dev/dax0.0` 기대. `ndctl list -N`으로 mode=devdax 확인. 접근 권한: `sudo chmod 666 /dev/dax0.0`(또는 chown h).
3. **스모크**: 러너가 devdax 캐릭터 디바이스를 직접 mmap할 수 있는지 확인 — `cxl-guest-runner init --path /dev/dax0.0 ...`가 파일 크기 조작(ftruncate)을 시도하면 실패할 수 있음. 러너의 `--size` 인자와 mmap 경로를 점검하고, ftruncate가 문제면 devdax 전용 분기(문자 디바이스면 truncate 생략)를 러너에 추가(성의 있게, 하드코딩 없이 — st_mode 검사로).
4. **정량 캠페인(실 DAX leg)**: 기존 스크립트를 EXP 경로만 devdax로 바꿔 재실행 — 최소: fold-cost/fold-choice(V5/V12 형식), RTT 분해(V18), 스케일링(pinned 포함), byte-flip 컨트롤. 모든 세션 단일 커널(재부팅 후 커널 기록: `uname -r`), 표V 전면 갱신(단일 커널로 통일 가능 — 기존 -19/-35 각주 제거 기회).
5. **2-VM leg 승격(선택)**: QEMU memory-backend-file을 `/dev/dax0.0`으로 백킹(`align` 옵션 필요 시 2M). 성공 시 게스트 leg도 실 pinning 백킹.
6. **논문 반영**: §VI-C 기판 서술 재작성(파일 스탠드인 → 실 Device-DAX; page-cache 관련 서술 제거·갱신 — 요구17/18 스타일: 긍정형 서술만), 표III VM1 discharge를 "exercised"로 승격, §VII-B RSS 논증 재검(devdax는 demand-paging 서술이 달라짐 — RSS 실험 재실행 필수), 모든 수치 교체는 재실행 데이터로만. NOMENCLATURE·제안서 동기화.
7. **패널 재개**: 워크플로 스크립트 `/home/h/.claude/projects/-home-h-Library-Connected-Data-Lake-paper/0f287d07-3366-4389-88ad-67817fb4c584/workflows/scripts/r124-panel-and-milestones-wf_81a18493-459.js` (meta.name 라운드 번호 갱신 후 Workflow 호출). 패널 프롬프트는 PDF-only·힌트 금지(규칙44) 유지, 쪽수 갱신.

## 현재 상태(재부팅 직전)

- 논문: md5 `3b777a45…`(R136 반영본), 18쪽, abstract 300, 요구17/18 체제(실 CXL 자백·자백형 limitation 제거됨), E10–E16 번호 체계.
- loom 19/19; MILESTONES는 R136까지 + R137(이번 패널) 기록 예정.
- 마지막 패널(wq7l2zg89, "R136" 스크립트명)은 재부팅 전 처리 완료 또는 중단 — MILESTONES 최신 항목 참조.
- GRUB 원복 방법: `sudo cp /etc/default/grub.bak-pre-pmem /etc/default/grub && sudo update-grub && sudo reboot`.
