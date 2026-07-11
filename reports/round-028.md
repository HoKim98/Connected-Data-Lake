# Round 028 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 연속 무수정 카운트: 목표 **8/8 (종료 조건 완성)** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지 · 최종)

- main.pdf SHA-256: `956880e7f76abe63284e6f71806b3f610151b309b16b98985e98fd127ed48674` — 라운드 21–28 동일 동결.
- 보류 Minor(전부 Minor-상한, 종료 조건 위배 아님): 제목 취향, 절대치/시드 추적성, P7·정리1 밀도, 정리1 증명 취향, M27 기호 A 표면 중복.

## 3. 독립 심사

- 운영 검증자: 8/8 준수 + **라운드 021–028 8라운드 바이트-동일 사슬 확정**. / A: Minor 다수(제목·가독성) + 환각 4건(초록 수일치·Fig3 blocks·식4 닫힘·T3 캡션). / B: Minor 2(식4 닫힘·T3 "0.9855" — 환각). / C: **element-10 Major**(host 블록 0.886 무출처).
- 심사표: reports/round-028-reviews.md.

## 4. 판정 (독립 판정관, od 바이트 검증)

- **C-10 Major invalid**: F1/CRC32C host 셀 `0.9852 [0.8855, 1.0750]` — 0.8855(→0.886) 정확 출처; §7.1은 "individual host-control **blocks**"(Fig.3 도시)이고 블록 극값은 셀-요약 끝점과 무관. C가 F1 셀 간과·셀/블록 혼동. 인쇄 반증.
- 환각 6행 전부 invalid: B-6(식4 종결 `)` 반개), B-10(`0.8855`≠`0.9855`, 평균 구간 내부), A-2(초록 "an empty **blocking-transition set**", replicas는 앞 절), A-10(Fig3 "**cells**"), A-M14(캡션은 캠페인 수식 — §6.1과 정합).
- 유효 2건 Minor: 제목/기판(기결), 정리1/가독성(권장).
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes** / **TERMINATION_8_OF_8: yes**.

## 5. 종료 조건 완성

**8회 연속 무수정(동일 SHA-256 956880e7…8674) 달성 (라운드 21–28).** 매 라운드 valid Major/Reject = 0, 전 valid 요소 최저 판정 = Minor Revision(≥ Minor). PAPER-GUIDELINE 종료 조건 충족.

## 6. 잔여 보류 Minor (종료 조건 위배 아님 · 향후 개선 후보)

- 제목 "ePipe over CXL" 설계-타깃 명명(U20 지시; §1·§4.1·초록 disclaimer 인쇄로 중심 주장 유지).
- 절대 처리량·스윕 시드 산문-전용(S2 아카이브 추적 가능).
- P7·정리 1 다절 단문 밀도(A·B 다회 독립 수렴 — 최우선 개선 후보).
- 정리 1 증명의 절→술어 사상 서술("Each clause holds by its conjunct").
- M27 기호 A(구간)와 A0/A1(캠페인) 표면 중복(문맥·첨자 구분됨).
