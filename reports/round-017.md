# Round 017 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **5/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `53bae83f97d8fc13016aa36505bf2ec53085687395ec903d58b2257dd1632d64` — v10과 byte-identical.
- 보류 Minor 4건: 정리 3 별칭(M27), 슬로프 완결성(요소 5), Eligible t_s(요소 6), Fig.3 캡션(M35) — 전부 판정관 Minor-상한 확정.


## 3. 독립 심사

- 운영 검증자: 7/7 준수. / A: Minor 1(창 인과문 추적성). / B: Minor 1(식 (2) 괄호 — 3차 환각). / C: Minor 2(거주성 크기별 보고, 슬로프 완결성 재발).
- 심사표: reports/round-017-reviews.md.

## 4. 판정 (독립 판정관)

- 유효 3건 Minor(A-10: "twice more" 인쇄 전제로 도출 불가 + **구현 대조로 §6.2 "two copies in the consumer domain"이 평가 시스템(단일 프로세스, producer 넣고 consumer 꺼냄, Union 피닝)과 모순임을 공식 확인**; C-5: 크기별 선언 대 요약 보고; C-9: spread·피차분 양 미정의), 무효 1건(B 괄호 — U+0029 바이트 확인, 3차 재발).
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes** → v10 5/8 도달.

## 5. 정책 발동 (v11 리셋)

§6.2 창-조건 서술은 평가 시스템에 대한 **인쇄 허위**(판정관 확인) — 수정 의무. 거주성 크기별 0.1N 문자 선언도 기계 게이트(쌍별 슬로프+최대-스트림 비)와 불일치(1 MiB 절대 RSS/N≈11.6 상충)로 함께 정정. **v11**: (1) §6.2 "stages every chunk twice through a bounded shared window, its producer and consumer actors sharing one domain"; (2) §7.1 "because every staged byte…twice more" 인과절 삭제(관찰 서술만 유지); (3) 거주성 선언을 기계 게이트 형식으로 — "for … high-water marks and … peaks alike, the peaks' conservative pairwise growth per added stream byte and the largest-stream peak ratio must each stay under a declared 0.1 bound"(T5 보고형과 1:1 정합, C-5 동시 해소); (4) 보류 4건 청산 — 정리 3 별칭 통일(§3/§8/T6), 슬로프 통계 "range of their per-size medians of the paired elapsed-time differences"(C-9 해소), Eligible t_s 결속절, Fig.3 캡션 주해 2종. 제안서 동기화. 12쪽·overfull 0·초록 296. v10 5/8 폐기 감수 — 허위 위에 쌓는 카운트는 무의미.
