# Round 012 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **3/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `4b15aa9fa692513a1c21efec368b7abe566ca30a7fb94f5c032640a6fc9d406c` — v9와 byte-identical (backups/round-010/ 복사, paper/ 무변경).

## 3. 독립 심사


## 3. 독립 심사

- 운영 검증자: 7/7 준수, 실질 결함 0 (v9 동결 010→011→012 삼중 사슬 무결).
- Reviewer A(systems): 전 66요소 Accept. / Reviewer B(theory): Minor 1 주장 — 식 (2) 폐구간 "]" (환각). / Reviewer C(methodology): Minor 1 — 동률-반영 규칙 하에서 "exact 2^-11"은 미지지(엔테일은 ≤ 2^-11).
- 심사표: 본 문서와 판정문에 보존.

## 4. 판정 (독립 판정관)

- B-6 **invalid**(환각): pdftotext 바이트 덤프 "L)." — ASCII 닫는 소괄호, 렌더 페이지 동일 확인. C-9 **valid Minor**: 무동률 가정 미인쇄, P(sign-complete)=2·((1−t)/2)^12 ≤ 2^-11 — "exact"는 과잉.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 정책 발동 (v10 리셋)

C-9는 유일 추론 확률의 인쇄 과잉 진술(허위 클래스) — 수정 의무. **v10**: (1) §6.2/§7.1 "exact two-sided probability 2^-11" → "two-sided probability at most 2^-11"(상계는 더 보수적인 p-값 진술 — 논문에 유리한 방향); (2) 리셋 비용을 치르는 김에 보류 Minor 2건 청산 — 정리 1(i)을 P1 어휘로 재작성("u captures at most one immutable plan --- one C, one Ĉ, one t_s --- ..."), §6.2 "the diagnostic is reported descriptively" 선언 + §7.1 "The decisive check is direct:" → "Directly," 기술 재구성. 제안서 동기화. 12쪽·overfull 0·초록 296. 카운트 리셋(2/8 폐기) 감수.
