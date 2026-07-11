# Round 027 — 심사표 아카이브 (동결 PDF 956880e7…8674, 12p; v13 유지 · 중립 프롬프트)

운영 검증자: 7/7 준수, 실질 결함 0.

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1/7 Title·Design | Minor | p.1; T2 | 기판 현실성 | 제목 CXL 미측정·크로스소켓 프록시(기결 보류). |
| 6 Theorems | Minor | p.6 Prop1/Thm1 | 증명 취향 | "Direct inspection … satisfied" 미전시·"Each clause holds by its conjunct" 정의 재진술. |
| 10 Results | Minor | p.8 §6.3 | 정합성 | "**two** geometric-mean ratios" 주장 — 사전 검증: 1006행 "**four**" (라운드 26 반증 동일 환각 재발). |
| 15/M4/M15/M28 | Minor | §5.2 P7·ρ; §4.4 | 가독성 | P7·ρ 밀도, §4.4 3규칙 단문(누적 보류). |
| M27 | Minor | p.3 §4.2; T3 | 용어 | 구간 기호 A(=[a,a+L))와 캠페인 A0/A1 기호족 중복. |

## Reviewer B (theory) — **Major 1 (사전 검증: 인쇄 반증)**
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Major | p.6 Thm1 (vi); p.5 P6 | 전제 방출 | P6를 "**the only completion that follows an admission is** guestGraph or guestPayload"로 인용 → (vi)와 모순 주장 — **사전 검증: 673–674행·PDF 모두 P6 = "**no event** that follows an admission is guestGraph or guestPayload" (부정문). B가 부정→긍정 날조. (vi) "no post-admission guest graph or payload event occurs"와 완전 동치. 인쇄 반증 환각.** |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | p.9 §7.1; T3 host | 출처 | "host blocks 0.886–1.075"의 0.886이 T3 host 셀 최소(0.9431)보다 낮음 주장 — **사전 검증: 1119행은 "individual host-control **blocks** ranging from 0.886 to 1.075" — 개별 블록 범위. 실측 host 블록 min=0.8855(F1 CRC32C blk3)→0.886, max=1.0750 정확 일치. C가 셀-gm 구간(0.9431)과 블록-범위 혼동. 무효 소지(아카이브 대조 필요, 판정관에 실측 제공).** |
