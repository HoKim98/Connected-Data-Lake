# Round 030 — 심사표 아카이브 (동결 PDF 95353220…76d2, 12p; v15 · 유지 1/8)

운영 검증자: 10/10 준수, 실질 결함 0 (git 미사용).

## Reviewer A (systems)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Major | p.1/§4.1/T2 | 기판 현실성 | 다중-호스트 CXL 미실증(반복 무효 후보; disclaimer 인쇄). |
| 10 Results | Minor | p.9 §7.1; T3 F1 host | 추적성 | host 상한 1.075가 T3 "[0.8855, **1.0730**]"과 불일치 주장 — **사전 검증: 실제 [0.8855, **1.0750**]; 1.0750→1.075 추적. 자릿수 환각.** |
| M13 | Minor | p.8 §6.3 falsifier 문단 | M13 | "Four falsifiers…" 문단 ~10문장(권장-상한, 보류 가능). |

## Reviewer B (theory)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | Table 4 vs p.8 | directional-gate 정합 | Table 4가 256/4†·256/64†만 dagger, 256/16 미표기(평균 0.991·0.947)라 범례 오표기 주장 — **사전 검증: 라인 1252 `256 & 16$^\dagger$` — 256/16도 dagger. 세 256-KiB 행 전부 dagger, 산문과 정합. 표 오독.** |
| M9 | Minor | Table 4 | 표 자족성 | 동일 dagger 주장(256/16 미표기) — **무효(위와 동일 오독).** |
| M14 | Minor | 초록 | 250–300단어 권장 | 초록 "~305–310단어, 300 초과" 주장 — **사전 검증: 실제 294단어/13문장 ≤300. 오계수.** |

## Reviewer C (methodology)
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10/M14 Results | Minor | p.9 §7.1; T3 F1 host | 추적성/정합 | host 상한 1.075가 T3 "[0.8855, **1.0573**]"과 불일치 주장 — **사전 검증: 실제 [0.8855, **1.0750**]; 산문 "0.886–1.075" = F1 CRC32C host 셀 [0.8855,1.0750] 정확 일치. 자릿수 환각.** |
| 15/M15 Readability | Minor | p.1 초록 종결문 | M15 | 초록 종결문 37단어 다절 — 문장 분리 권장(권장-상한, 보류 가능). |
