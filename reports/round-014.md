# Round 014 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **2/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `53bae83f97d8fc13016aa36505bf2ec53085687395ec903d58b2257dd1632d64` — v10과 byte-identical.
- 보류 Minor: 정리 3 별칭 통일(M27), 슬로프 통계 완결성(요소 5) — 둘 다 판정관 Minor-상한 확정.

## 3. 독립 심사

- 운영 검증자: 8/8 준수, 실질 결함 0.
- Reviewer A(systems): 전 66요소 Accept. / Reviewer C(methodology): 전 66요소 Accept. / Reviewer B(theory): 3행(사안 2건 환각 + 1건 실질).
- 심사표: reports/round-014-reviews.md.

## 4. 판정 (독립 판정관)

- B 컴포넌트 1(초록 "1-GiB faster")·2(식 (2) "]") **invalid — hexdump 환각 확정**(0x73 74 72 65 61 6d 73 "streams" 존재; 종결 바이트 0x29 ")").
- B 컴포넌트 3 **valid Minor**: Eligible(Ĉ,G,𝒢) 정의가 Rep_T(t_s+T)를 참조하나 t_s는 capture 이벤트 매개변수로 인쇄 인자 목록에 부재 — P1("one C, one Ĉ, one t_s")·P2 문맥이 유일 결속하나 정의에 명기되지 않음. 추가-수정형, 중심 주장 무영향.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 카운트

**연속 무수정 통과 2/8** (v10, SHA 53bae83f…2d64). 정책 발동 없음 — 보류 Minor 3건(정리 별칭, 슬로프 완결성, Eligible t_s), 동결본 유지.
