# Round 022 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **2/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `956880e7f76abe63284e6f71806b3f610151b309b16b98985e98fd127ed48674` — v13과 byte-identical.
- 보류 Minor 2건: 제목 취향(U20), falsifier 실행 기하(완결성) — 판정관 Minor-상한.

## 3. 독립 심사

- 운영 검증자: 7/7 준수. / A·B: 전 66요소 Accept. / C: 단일 주장 2행(P6 "and").
- 심사표: reports/round-022-reviews.md.

## 4. 판정 (독립 판정관)

- C의 2행 전부 **invalid — hex 확정 환각**(P6 쌍 연결사 바이트 `20 6f 72 20` "or"; "guestGraph and guestPayload"는 전 12쪽에 0회; Thm 1(vi)와 완전 일치). 유효 결함 0.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Accept** / **ROUND_PASS: yes**.

## 5. 카운트

**연속 무수정 통과 2/8** (v13, SHA 956880e7…8674). 동결본 유지.
