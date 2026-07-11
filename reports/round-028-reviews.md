# Round 028 — 심사표 아카이브 (동결 PDF 956880e7…8674, 12p; v13 최종 · 중립 프롬프트)

운영 검증자: 8/8 준수, 실질 결함 0. **라운드 021–028 8라운드 바이트-동일 사슬 확정.**

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1/7 | Minor | p.1; T2 | 기판 현실성 | 제목 CXL 미측정(기결 보류). |
| 2/M15 | Minor | p.1 초록 | 수 일치 | "certify an empty resident replicas" 주장 — **사전 검증: 107–108행 "certify an empty **blocking-transition set**"; "resident replicas"는 앞 절 "bound resident replicas". A가 절 혼합 날조. 환각.** |
| 10/M27 | Minor | p.9 Fig3 캡션 | 용어 | 캡션 "sixteen confirmatory **blocks**" 주장 — **사전 검증: PDF·1204행 "sixteen confirmatory **cells**". 오독 환각.** |
| M14 | Minor | p.9 T3 캡션 | 정합성 | "one seeded schedule per placement" vs §6.1 "two campaigns" 주장 — **사전 검증: 1077행 "one seeded schedule at one placement" = 캠페인 1개 정의(A0/A1 별개 캠페인). 정합, 무효.** |

## Reviewer B (theory) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | p.4 식(4); T1 | disjoint | 식(4) 닫힘구간 주장 — **사전 검증: 반개 ")" (라운드 26 반증 동일 환각)**. |
| 10 Results | Minor | p.9 T3 F1 CRC32C host | 평균<최소 | "0.9852 [**0.9855**, 1.0750]" 주장 — **사전 검증: 43행·PDF 모두 "0.9852 [**0.8855**, 1.0750]"; 0.8855<0.9852<1.0750 정합. 0.8855→0.9855 자릿수 오독 환각.** |

## Reviewer C (methodology) — **Major 1 (host 블록/셀 혼동 재발·격상)**
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Major | p.9 §7.1; T3 host | 출처 | "host blocks 0.886–1.075"의 0.886이 host 셀 최소(0.9431)보다 낮음 → 무출처 주장 — **사전 검증: §7.1은 "individual host-control **blocks**"; 실측 host 블록 min=0.8855(→0.886, F1 CRC32C blk3)·max=1.0750. C가 셀-gm 요약 구간과 블록-범위 혼동(라운드 27 동일, 이번엔 Major 격상). 판정관에 실측 제공.** |
