# Round 018 — 심사표 아카이브 (동결 PDF 1b95a135…61a2, 12p; v11)

운영 검증자: 11/11 준수, 실질 결함 0 (v11 델타 9헝크=선언 7그룹, 창 문장-구현 일치, 거주성 기계-게이트 정합, 퇴역 별칭 0회).

## Reviewer A (systems) — 전 66요소 Accept (만점)

## Reviewer B (theory) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | p.5 §5.2 P3/P4; p.4 §4.4 | 정의 완결성/양화 범위 | (a) P4가 §4.4의 "same-pair reservation and acknowledgement" 순서 미승격 — 고아 retryAdmit 단어(originate≺fetch≺capture≺retryAdmit, t<D_u)가 전 술어 통과(정리 (iv)는 생존 — 완결성 사안); (b) P3 "the word's sole resolution"의 '단어' 지칭이 전-트레이스/호출-프로젝션 간 모호 — 다중-호출 단어 과잉 배제 가능(허위 아님). |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 9 Stats | Minor | p.7–8 §6.2 | 확률 지지 | "uniformly over the condition orders"의 지지집합이 주어 "a seeded rotation"에 걸려 순환-시프트(5개, ordinal 균형 충족) 독해 허용 — 그 독해에선 단조 슬롯 효과 시 P(sign-complete)≈0.069 > 2^-11로 "at most" 진술이 거짓. 지지집합 무모호 인쇄 요구. |
