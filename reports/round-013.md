# Round 013 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트 목표: 이 동결본(v10)으로 1/8 재시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결

- main.pdf SHA-256: `53bae83f97d8fc13016aa36505bf2ec53085687395ec903d58b2257dd1632d64` (12페이지, overfull 0, 초록 296단어)
- 라운드 12 판정: PASS(C valid Minor 1, B 환각 무효) — 정책 발동 v10. 상세: reports/round-012.md §5.
- 보류 Minor 잔량: 0 (전량 청산됨).

## 2.1 운영 검증자 지적 즉시 조치

- 운영 검증자 10항목 중 9 준수 + **1 불충족(U4)**: 제안서 §7에 줄바꿈에 걸친 잔재 "exact two-sided probability"(구 널 지칭 포함) 발견 — 동결 PDF는 무결(전 항목 clean). 즉시 정정·커밋(095f245): "under the declared sharp null each cell carries two-sided probability at most $2^{-11}$". 저장소 측 U4 의무 수정으로 동결 PDF 무변경 — 카운트 영향 없음.

## 3. 독립 심사

- Reviewer A(systems): Minor 1(M27 — 정리 3 별칭 3종 미인쇄 명칭). / Reviewer B(theory): **전 66요소 Accept(B 최초 만점).** / Reviewer C(methodology): Minor 1(슬로프 선언의 피차분 양·spread 미정의 — 완결성).
- 심사표: reports/round-013-reviews.md.

## 4. 판정 (독립 판정관)

- 유효 2건 전부 **Minor**(정리 제목 전수 대조로 별칭 3종의 미인쇄 확정; 슬로프 통계는 인쇄만으로 유일 재현 불가하나 여유 ~78–116배의 완결성 사안). 무효 0.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 카운트

**연속 무수정 통과 1/8** (v10, SHA 53bae83f…2d64). 정책 발동 사유 없음(인쇄 허위·반례어·확률 지지 간극 아님) — Minor 2건 기록-보류, 동결본 유지.
