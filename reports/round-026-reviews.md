# Round 026 — 심사표 아카이브 (동결 PDF 956880e7…8674, 12p; v13 유지 · 중립 프롬프트 복귀 후 첫 라운드)

운영 검증자: 7/7 준수, 실질 결함 0.
심사 절차 정정: 리뷰어 프롬프트에서 누적 "검증된 사실"·스코프 힌트 제거 → 사용자 "힌트 금지" 원칙 회복. 리뷰어는 PDF+루브릭만, 판정관이 환각 필터.

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Minor | p.3 §4.1; T2 | 기판 현실성 | 단일-호스트 에뮬레이션, 명명 CXL 미행사(기결 보류; disclaimer 인쇄). |
| 10/M14 | Minor | p.8 §6.3 | 정합성 | "**two** geometric-mean ratios … 36 means"의 two가 four여야 산술 정합 주장 — **사전 검증: 1006행·PDF 모두 "summarized by **four** geometric-mean ratios"; 산술 정확(9×4=36, 24게이트). 오인용 환각.** |

## Reviewer B (theory) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | p.4 식(4); T1 Geometry injection | 정의 완결성 | 식(4) 닫힘구간 "]" 주장 → ℓ=S에서 인접 슬롯 끝점 공유, pairwise disjoint(정리 3 전제) 거짓 — **사전 검증: 456행·PDF 모두 "[u_0+kS, u_0+kS+ℓ)" 반개구간; 반개에선 공유 없음 → disjoint 성립. 괄호 오독 환각.** |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | p.9 §7.1 절대치; §7.2 | 추적성 | 절대 처리량(0.54–0.57/2.37–3.14 GiB/s)·슬로프·엔드포인트가 표 미기재, 산문에만 — PDF-단독 대조 불가(S2 아카이브 추적 가능; 추가-수정형). |
