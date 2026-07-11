# Round 005 — 심사표 아카이브 (동결 PDF 9868dc4a…8c50, 12p)

운영 검증자: 15/15 준수, 실질 결함 0 (반올림 관례 참고만).

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Minor | p.7 T2; p.8 §6.3 | M25/M43 | T2 "auxiliary … extent as declared in Section 6.3" 약속 대비 그리드 선언에 extent 부재. |
| 14 Format | Minor | p.3 Fig.1 | M26 | Fig.1 본문 인용 0회(고아). Fig.2–4는 인용됨. |
| M25 | Minor | p.7 T2 Memory행 | M25/M14 | "57,259,236 kB total"(≈57.3 GB) > 노드 합 "23.7+32.2 GB"=55.9 GB — 노드가 GiB일 때만 정합, 단위 표기 모순. |

## Reviewer B (theory) — Major 1, Minor 3
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | **Major** | p.5 §5.2(P4,P7,전문); p.6 Prop1 ρ7; p.4 §4.4 | 전제 방출/prefix-closure | exhaustion 이후 publication 금지 절 부재: π1≺seal,publish,adopt,read,release(d0)≺exhaust≺seal,publish,adopt,read,release(d1)≺success — at-event 독해: P1–P7 충족·(vii) 위반(F(b0)≠F_χ(B_u(ρ))); whole-word 독해: exhaust-prefix가 L_ctr 이탈 → "seven prefix-closed predicates" 위반. 부수: P4 "after which only adoption, read, release, or recycle of earlier publications may follow" 문자 독해가 §4.4 "no retry admission or second terminal follows" 및 ρ7의 success 후 complete_u와 모순 → "Direct inspection of the remaining six … satisfied" 반박. |
| M1 | Minor | §5.2–5.3 | M1 | row-6 단어를 인쇄 알파벳·술어로 직접 재구성 가능. |
| M3 | Minor | §5.2 P7 | M3 | 예상 공격(합법 단어 구성)이 성립 — 봉쇄 절 부재. |
| M5 | Minor | p.2; §5.2 전문 | M5 | "prefix-closed safety language"/"seven prefix-closed predicates" 주장 미증명·whole-word 독해에서 거짓. |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 5 Rules | Minor | p.10 T5 캡션; p.8 §6.3 | 사전 약정 | T5 "each against its declared 0.1 bound" 중 슬로프 형태 선언이 §6.3에 부재(선언은 0.1N 피크 한도 형태뿐). |
| 7 Design | Minor | p.8 §6.3 | 재구성성 | 거주성 3개 크기 미인쇄; 경합 대조 구성 미인쇄; 그리드 extent 미인쇄. |
| 9 Stats | Minor | p.8 §6.3; p.9 §7.2 | 추정량 정밀성 | 슬로프 추정량 집계 방식·0.02 밴드의 로그 밑 미인쇄. |
