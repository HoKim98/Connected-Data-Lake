# Round 031 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 동결본 **v15**. 연속 무수정 카운트: **2/8**.

## 1. 코딩 시간 원장
코드 작업 없음: **0 s / 3600 s** (원고 무변경; 유지 라운드).

## 2. 동결 (무수정 유지)
- main.pdf SHA-256: `95353220661cd44eeda83418ee0105f7e6e925e88553ce99f933e884c13376d2` (12쪽, overfull 0, 초록 ~296단어).
- 동결 사슬: paper/ = backups/round-031/ = backups/round-030/ byte-identical(운영 검증자 cmp 확인). 백업 = **파일 복사만**(git 미사용).

## 3. 독립 심사 (무메모리 3인 + 운영 검증자)
- 운영 검증자: **8/8 준수, 실질 결함 0** (git 미사용; 무장치 disclaimer L341, 코드 리스팅 0, 키워드/제목/U4 동기화 확인).
- Reviewer A(systems): **Major/Reject 0**, ~20 Minor(framing·가독성·window·재현성·정리깊이·결론·M27·M51).
- Reviewer B(theory): **Major/Reject 0**, Minor 4(CXL 명명, 초록 밀집, Thm1/2 proof-prose, formal core 가독성). "적대적 이론 공격에도 견딤; 내부모순 없음; M3·M5 exemplary."
- Reviewer C(methodology): **Major/Reject 0**, Minor 1(절대처리량 산문). "방법론적으로 모범; 모든 판정-관련 값 완전 소싱."
- 심사표 원본: reports/round-031-reviews.md.

## 4. 판정 (독립 판정관 — 바이트 재검증)
- **A "between hosts"(L299) 모순/escalation → 무효**(rubric-misread; 설계+증명 서술, L341 "claims nothing about any device"와 정합).
- **A 결론 "need not move bytes"(L1480) 과일반화 → 무효**(refuted-by-text; L1476 "regime-bound and its boundaries are printed" + "Within that … regime" 명시 한정).
- **A "Thm 4 spin 미노출" → 무효**(L833-835 "by bounded re-inspection of one coordination word and never by suspension" 명시).
- **A "22 distinct atomic transitions prose-only" → 무효**(Table 5 L1353에 인쇄).
- **framing bundle(A-El1/2/7/M5, B-El1) → 무효/최대-Minor**(선언된 스코프; 물리 CXL 배치·성능 허위 주장 없음).
- **유효-Minor(보류)**: window same-socket 동률(정직 인쇄, 확증은 pipe/TCP 대상), CPU 공정성(기제 노출), M27 제목/본문 명사 불일치(trivial), B의 Thm1/2 proof-prose(증명 자체 해소, 무파괴), 절대처리량 산문(아카이브추적·비판정), 가독성/명명.
- 판정관 자체 escalation probe: "every measured block"(초록) = "every scheduled block is retained"(본문 L975) 정합 — 허위 없음.

**VALID_MAJOR_OR_REJECT_COUNT: 0 / LOWEST_VALID_LEVEL: Minor / PRINTED_FALSEHOOD_PRESENT: no / ROUND_PASS: yes.**

## 5. 카운트
**연속 무수정 통과 2/8** (SHA 95353220…76d2). 유효 Minor는 전량 권장/방어가능/아카이브추적/비파괴 — [[review-hold-policy]]에 따라 기록만 하고 v15 byte-identical 유지.
