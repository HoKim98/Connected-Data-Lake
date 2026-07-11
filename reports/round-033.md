# Round 033 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 동결본 **v15**(심사 대상). 판정: **PASS (v15 기준 4/8)** — 단, 아래 §6에 따라 진짜 fixable 2건 수정으로 **v16 전환·카운트 리셋**.

## 1. 코딩 시간 원장
코드 작업 없음: **0 s / 3600 s**. v16 수정은 원고 편집(비계상).

## 2. 동결 (심사 시점)
- main.pdf SHA-256: `95353220661cd44eeda83418ee0105f7e6e925e88553ce99f933e884c13376d2` (12쪽, overfull 0). 동결 030→033 byte-identical.

## 3. 독립 심사 (무메모리 3인 + 운영 검증자)
- 운영 검증자: **8/8 준수, 실질 결함 0** (git 미사용).
- Reviewer A(systems): **5 Major**(이례적) + ~18 Minor. Major는 "두 결합 결함의 네 관점": Iso "measured" 과장, CXL 미실행 framing, home-node.
- Reviewer B(theory): **Major/Reject 0**. Minor(Thm2 §7 인용·비함의 배치·eq3 rider·Iso 과장·경구). "no theorem/predicate/numerical claim broke."
- Reviewer C(methodology): **Major/Reject 0**. Minor 1(절대처리량 산문). 전 확증 수치 추적·null 정확.
- 심사표 원본: reports/round-033-reviews.md.

## 4. 판정 (독립 판정관 — A의 5 Major 바이트 재검증)
- **M-1 Core=idealization → INVALID** (core=coordination domains(Def1 L305), 2 OS proc가 실현; Iso clause1은 embedding by-construction; 무장치 disclaimer L341).
- **M-2/M-5 CXL 미실행·overbroad → INVALID** (L176 "never to a device"; 측정 CXL 주장 없음; "distance amplifies"는 cross-socket window control에 scoped).
- **M-4 home-node 미제어 → INVALID** (write-once-then-read L386/L466로 producer(core10/sock0) 선-touch → Q on producer node → cross-socket UPI 결정론 통과; C도 controls Accept).
- **M-3 Iso "measured" 과장 → VALID-Minor** (surface census=clause2, residency=replica; clause1 미측정·embedding 강제. 비-load-bearing(주장 L183은 clause2 의존), L339와 화해 가능 → Minor scope 과장, 허위/Major 아님).
- 용어 same-socket/adjacent → **VALID-Minor**. eq(3) rider → INVALID(심볼 c,A만). 수치 probe 전부 정합.

**VALID_MAJOR_OR_REJECT_COUNT: 0 / LOWEST_VALID_LEVEL: Minor / PRINTED_FALSEHOOD_PRESENT: no / ROUND_PASS: yes.**

## 5. 판정관 명시 GENUINE_FIXABLES
1. **L346 Iso 문장**: "Iso is not assumed but measured"를 guest-observable 결과로 scope(clause1은 embedding 강제, L339와 조화).
2. **초록 용어**: L98 "same-socket" → "adjacent"(정의어·본문 통일).
- NON-FIXABLE(rubric-misread, 수정 시 U계열 위반): M-1, M-2/M-5, M-4. eq(3) 불필요.

## 6. 조치 결정 (v16)
라운드 033은 v15 기준 PASS(4/8)이나, 판정관이 명시한 두 **진짜 결함**(Iso scope 과장·용어 불일치)은 환각·framing이 아니라 **수렴 지적된 실질 정밀성 결함**(A r031·r033, B r033; systems 리뷰어가 Major로 escalate)이다. 사용자 최우선 지시("외부 리뷰어가 찾은 실질 문제를 고치고 8회 다시 통과")에 따라 v16으로 수정하고 카운트를 리셋한다. 가독성 등 권장-tail은 [[review-hold-policy]]대로 보류(무한 회귀 방지). M27 제목 "Study"→"Manuscript"도 동반 통일(A r031·r033 반복 지적, trivial 일관성).
