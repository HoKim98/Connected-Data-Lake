# Round 007 — 심사표 아카이브 (동결 PDF f602ac33…09b5, 12p; v6와 동일)

운영 검증자: 8/8 준수(동결 사슬·무드리프트·아카이브 무결성·보류 Minor 원형), 실질 결함 0.

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 14 Format | Minor | p.11 T6; p.4 Fig.2(a) | M35 | T6 행 "H3 page stability" 캡션 미정의(보류 중 사안) + Fig.2(a) 간선 라벨 "ack" 캡션 주해 부재(신규). |
| M35 | Minor | p.11 T6 | M35 | H3 동일 사슬. |

## Reviewer B (theory) — Major 1
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | **Major** | p.6 §5.3 Thm 2 증명 2문; p.5 §5.1–5.2 | 전제 방출 | P2가 요구하는 Eligible(Ĉ,G,𝒢)의 "The grant G(c) is available"는 단어-외부 사실(G·𝒢를 운반하는 이벤트 없음): originate≺fetch≺capture≺reserve≺admit 단어는 설치 상태(a+L≤|J| 여부)에 따라 소속이 갈리는데 관측은 동일 — 인쇄 증명 스텝 "Membership in L_ctr is a property of the observed word alone, so any two realizations with the same observation have the same membership"이 반박됨(Prop 1도 'with Ĉ eligible'을 단어-외로 규정하는 점이 방증). |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 9 Stats | Minor | p.7 §6.2 말미–p.8 | M2/정확 확률 전제 | 인쇄된 널 "the randomization null that the seeded within-block rotation is exchangeable"은 설계상 자명 참("each block drawing its own arm order independently")이며, 그 문자적 널만으로는 조건 효과 존재 시 2^-11이 성립하지 않음 — 정확 2^-11은 조건 재라벨 불변의 sharp no-effect 널을 요구하므로 널의 지칭 재진술 필요. |
