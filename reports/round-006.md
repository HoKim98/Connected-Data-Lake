# Round 006 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트 목표: 이 동결본(v6)으로 1/8 시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s** (원고·제안서·서지 편집과 재조판만; contrib/·crates/ 무변경).

## 2. 동결

- main.pdf SHA-256: `f602ac33789a50f09ca4164f2ee7e998eecbdb398f1db10d0151b8906d4b09b5` (12페이지, overfull 0, 초록 296단어)
- 라운드 5 판정: **FAIL** (B-6 Major 유지 — 소진 후 발행 금지 절 부재로 정리 1(vii)/prefix-closure 미지지). 상세: reports/round-005.md §4–5.
- v6 변경 요지: Major 봉쇄 3건(P7 발행-종결성 부정형 절, P4 재작성, prefix-closure 방출문) + 라운드 5 valid Minor 9건 전량 + 조판(\\balance 제거 자연 채움, arraystretch 0.94, URL 2건 정리) + 제안서 동기화(구버전 스윕·그리드 기준 잔재 정정 포함).

## 3. 유지 정책 (이 라운드부터)

v6부터는 **valid Major/Reject 또는 인쇄 허위 진술**만 수정 사유로 삼는다. "더 자세히 인쇄할 수 있다" 류의 valid Minor는 기록하고 동결본을 유지한다(종료 조건은 valid Major/Reject 0 + 최저 Minor 이상이므로 Minor 잔존은 카운트를 깨지 않는다).

## 4. 독립 심사

- 운영 검증자: 15항목 중 14 준수 + 1 경미(원장 미커밋 → 직후 커밋 해소). 실질 결함 0. P7/P4 봉쇄 인쇄 확인, 슬로프 추정량·메모리 환산 재계산 일치, U4 구기준 잔재 소멸 확인.
- Reviewer A(systems): Major 0, Minor 2행(단일 사안: T6 캡션 H3 재정의 누락, M35).
- Reviewer B(theory): Major 0, Minor 1행(P3 말미 절 파스 모호 — 외연 모호성; 양 독해에서 정리 전부 생존).
- Reviewer C(methodology): Major 0, Minor 1행("reuse-identity model" 명칭 단발 사용, M27).
- 심사표 원본: reports/round-006-reviews.md.

## 5. 판정 (독립 판정관)

- 유효 4건 전부 **Minor** (환각·반박·오적용 0). H3 캡션(자족성), P3 외연 모호성(비실현 단어에서만 갈림, Thm 1(iii)·ρ3·Thm 2–4 양 독해 생존 확인), reuse-identity 명칭(과소 지칭일 뿐 오귀속 없음).
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 6. 카운트

**연속 무수정 통과 1/8** (SHA f602ac33…09b5). 유지 정책(§3)에 따라 위 Minor 3건(사안 기준)은 기록만 하고 동결본을 유지한다.
