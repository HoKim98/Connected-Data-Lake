# Round 020 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **2/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `ac8c9d86c13d746c5c4d4bdcc55fd4dd079f4beae44d89068ce7806ac6454bbe` — v12와 byte-identical.
- 보류 Minor 1건: 제목 표현-취향(U20 지시 명명, 방어문 인쇄) — 판정관 Minor-상한.

## 3. 독립 심사

- 운영 검증자: 7/7 준수. / A: 전 66요소 Accept. / B: 1행(seal 인자 — 환각). / C: 3사안 5행(제목, §6.2 접속항, T3 셀 환각 3행).
- 심사표: reports/round-020-reviews.md.

## 4. 판정 (독립 판정관)

- 유효 2건 Minor: 제목 취향(기결 보류), **§6.2 "identical … and process structure" — 창(단일 도메인 인쇄)과 한 문단 차 모순 확인(1-접속항 과잉주장, 확증 셀 무영향)**. 무효 4행: B seal(식(5) 1-인자 확정 — publish 혼동), C T3 A1 셀(실인쇄 "[1.1151, 1.2212]" 정순 — 인접 A0와 자릿수 혼합; M14·M23의 Major 청구 포함 전부 환각).
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes** → v12 2/8.

## 5. 정책 발동 (v13 리셋)

§6.2 접속항은 인쇄 허위(v11의 정직한 창 문장이 가시화한 기존 결함) — 수정 의무. **v13**: "Five conditions run under identical inputs, chunking, credits, folds, and core budgets." (접속항 제거, 문단 수 불변). 제안서 동기화. 12쪽·overfull 0. v12 2/8 폐기 감수. 제목 Minor는 U20 지시 명명으로 계속 보류.
