# Round 003 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트: 0/8 (신규 동결 v3).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s** (라운드 2 조치의 원고·증거 반영과 재조판만).

## 2. 동결

- main.pdf SHA-256: `0bf3e1537aa9b3d27b1a8d0cf71cc3ccb7eecdf7216cd276540ecf85c0a2e921` (12페이지, overfull 0, 초록 299단어)
- 변경 요지(대 v2): 라운드 2 valid 39건 전량 반영 — Major 2건 봉쇄(무크레딧 진단 실측 인쇄 + 제목·공리 결부 방어 인쇄), Eligible 술어·반례어 목록·정리 항목화·판정 규칙 완결화·그리드 36평균 표·시드 인쇄·용어 통일(grid point) 등.
- 신규 증거: epipe-primary-tpds-v4-uncredited-diag-adjacent-pair0-20260718-v3 (INTEGRITY_ELIGIBLE, 721 트라이얼) — S2 갱신(신규 다이제스트 abc0a9af…f4ca).

## 3. 독립 심사

- 리뷰어 3인(시스템/이론/방법론, 무기억, 동결 PDF만) + 운영 검증자(저장소 읽기 전용) 완료. 심사표 원본: `reports/round-003-reviews.md`.
- Reviewer A(systems): Major 0, Minor 12 — 단 Table 3 FNV/TCP A1 "1.5106" 주장 포함(요소 10, M14).
- Reviewer B(theory): Major 0, Minor 5 — 핵심: "closed label" 미정의, M13 문장수, §7.4 M28, 13건 미열거.
- Reviewer C(methodology): Major 0, Minor 4 — 13건 미열거·모델 한도 미인쇄·주입 크기 미기재, M13, M15.
- 운영 검증자: 9/9 준수, 실질 결함 0.

## 4. 판정 (독립 판정관)

- 총 비-Accept 20건 중 **valid 18건(전부 Minor), invalid 2건**.
- invalid: Reviewer A 요소 10·M14 — 동결 PDF 9쪽 Table 3 실제 인쇄는 "1.1506 [1.1151, 1.2212]" (평균이 구간 내부); "1.5106"은 자릿수 전치 환각으로 판명.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor Revision** / **ROUND_PASS: yes**.

## 5. 전략 결정

라운드 3은 통과이나, valid Minor 18건이 3인 공통으로 재발(문장수·미정의어·재구성성). 8라운드 유지 중 리뷰어 분산으로 Major 격상될 위험을 낮추기 위해 **v4 1회 수정을 단행**(카운트 리셋 감수)하고, v4를 8라운드 유지 대상으로 삼는다. 반영 목록: closed label 정의, fold 주해, Eligible 문장화, §5.1 문단 분할, M13 전 지적 문단(§4.2 종결/§6.2¶1/§7.1¶1·2/§7.4¶1), §6.3 13건 열거+주입 크기+거주성 문장 분할, 모델 한도 인쇄, Table 2 pipe 용량, Fig 4 캡션 배치·전송클래스, 초록·결론 크로스오버 배치 한정어, §7.4 M28 재작성.
