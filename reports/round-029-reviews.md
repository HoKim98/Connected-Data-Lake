# Round 029 — 심사표 아카이브 (동결 PDF f953d294…abaa, 12p; v14 · 진단 라운드)

운영 검증자: 10/10 준수, 실질 결함 0 (git 미사용). v14 개선(가독성·증명·시드) 인쇄 확인, 수치 무변경.

## Reviewer A (systems)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Major | p.3 §3/§4.1; T2 | 기판 현실성 | 다중-호스트 CXL 미실증(반복 무효 후보; disclaimer 인쇄). |
| 8 Controls | Minor | p.10 T3 window A1 | 대조 강도 | window(공유메모리)가 A1에서 <1 (FNV 0.9965, CRC32C 0.9984), gated 안 됨 → 채널 대비만 우위 (**논문은 window를 기술 진단으로 명시; 미제기 주장 요구 소지**). |

## Reviewer B (theory)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Major | p.4 식(4) | disjoint | 닫힘구간 주장 — **사전 검증: 456행 반개 ")"; 환각.** |
| 10 Results | Minor | p.10 T4 (256,16) | † 누락 | (256,16)에 † 없음 주장 — **사전 검증: 1254행 "256 & 16$^{\dagger}$" — † 존재. 환각.** |
| M27 | Minor | p.12 [4]; 본문 | 용어 | 서지 [4] "Companion manuscript" vs 본문 "predecessor" — **사전 검증: refs.bib note "Companion", 본문 다수 "predecessor". 진짜 불일치. VALID.** |

## Reviewer C (methodology)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | p.9 §7.1 절대치 | 출처 | 절대 처리량(0.54–0.57 등)이 표에 없음 — PDF-단독 검증 불가(**반복 지적, 실질 traceability**). |
| M13 | Minor | p.1 초록 | M13 | 초록 13문장 — 초록 전용 "2문단 이내" 조항과 충돌(오적용 소지). |
