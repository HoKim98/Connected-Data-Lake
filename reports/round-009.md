# Round 009 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트 목표: 이 동결본(v8)으로 1/8 재시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결

- main.pdf SHA-256: `256195dfc431aed0efb95b73b5429d48354c6130eb955343ece030eff8b39d43` (12페이지, overfull 0, 초록 296단어)
- 라운드 8 판정: PASS(유효 Minor 2) — 그러나 ρ5 주석 허위(인쇄 단어 대비)로 정책 발동, v8 최소 수정(ρ5 release 삽입 + 균등 추출 절) 후 리셋. 상세: reports/round-008.md §5.
- 유지 정책 지속.

## 3. 독립 심사

- 운영 검증자: 12/12 준수, 실질 결함 0 (v8 델타 최소성 두 헝크 인용, ρ5 접두어 합법성, Fisher–Yates 균등성·스케줄 순열 다양성 실측, sharp-null 사슬 완결).
- Reviewer A(systems): Major 0, Minor 5행(단일 사안: 초록·§1·§9 "CXL이 네 공리 공표" 대 §4.1 "Iso is enforced by the embedding" — 9라운드 생존 인쇄 모순).
- Reviewer B(theory): Major 0, Minor 2 — (6) 드레인-0 단어(π1≺seal≺publish≺exhaust≺success)가 P7 "every drain"을 공허 충족해 L_ctr에 들며 정리 1(vii) "after every publication's drain" 소유격 독해 반증; (M27) 'exhaust' 3중 의미(크레딧/세대[미정의]/태그 이벤트).
- Reviewer C(methodology): Major 0 — Minor 3행 중 2행(Table 3 "1.1449") 환각, 1행(§4.3 9문장 M13) 유효.

## 4. 판정 (독립 판정관)

- 유효 8건 전부 **Minor**, 무효 2건(C의 Table 3 셀 — pdftotext 바이트 덤프 "1.1469 [1.1453, 1.1480]", "1.1449" 전문 0회, 평균이 구간 내부).
- B-6 유지 근거: P5는 접두어 언어라 publish에서 정지 합법, P4는 터미널-이후만 관장, §4.2 "the sink drains every publication in order"는 산문이지 계약 절 아님 — (vii) 핵심(바이트·폴드)은 P7이 강제하나 말미 수식어가 과잉.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 정책 발동 (v9 리셋)

A의 Iso 모순은 인쇄 모순(허위 클래스), B의 드레인 간극은 정리-지지 클래스 — 유지 정책 수정 사유. v9 반영: (1) P7 "with every publication of $u$ drained before it" 존재 절(ρ 전체 보존 확인); (2) 용어 분리 — 크레딧 "at zero credit"(§4.3·Thm 4 증명), 세대 "recycled generation"(P5·Table 1·Thm 1(v); 이벤트 어휘로 정의 완결), 'exhaustion'은 태그 이벤트 전용; (3) 초록·§1·§9를 §4.1 스코프("사양은 셋 공표, isolation은 임베딩 의무")에 정렬, 초록 트림으로 296단어 유지; (4) §4.3 9문장 → 5+5 분할("The domains share names, never addresses." 보강). 제안서 4개소 동기화. 12쪽·overfull 0. 카운트 리셋 감수.
