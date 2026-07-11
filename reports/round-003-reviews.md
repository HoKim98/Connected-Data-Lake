# Round 003 — 심사표 아카이브 (동결 PDF 0bf3e153…e921, 12p)

운영 검증자: 9/9 준수, 실질 결함 0 (보수 반올림 방향성 메모만).

## Reviewer A (systems) — Major 0

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1 Title | Minor | p.1;§4.1;T2 | M14 | 제목 기판이 사양 수준으로만 존재. |
| 8 Controls | Minor | T2;§6.2 | 공정성/M25 | pipe 커널 용량 미기재(TCP만 버퍼 명시) → pipe 조건 재구성 불가. |
| 10 Results | Minor | T3 FNV/TCP A1 | 정합성 | "1.5106 [1.1151,1.2212]" 평균>최대 불가능(주장). |
| 15 Readability | Minor | §5.1;§6.3 | M13/M15 | 관찰맵 문단 9문장; Eligible 7세미콜론; 거주성 문장 ~60단어. |
| M9 | Minor | Fig4 캡션 | M9 | 스윕 배치/전송클래스 캡션 미기재 → 단독 판독 불가. |
| M13 | Minor | §5.1 | M13 | 관찰맵 9문장. |
| M14 | Minor | T3 | 위 10과 동일(1.5106 주장). |
| M15 | Minor | §5.1;§6.3 | M15 | 동일. |
| M25 | Minor | T2 | M25 | pipe 용량 부재. |
| M34 | Minor | §4.2 | M34 | "fold" 명사 첫 등장 무정의. |
| M39 | Minor | Abs;§9 vs §6.3 | M39 | 크로스오버 주장에 배치(adjacent) 한정 누락. |

## Reviewer B (theory) — Major 0

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | §5.1 Eligible;P2;Thm1(ii);§6.3 | 정의 완결성 | "closed label" 미정의 — Eligible의 'both closed labels are installed' 진리조건 미결정; §6.3 'label' 범주도 동일. ρ1–ρ7 및 Thm2–4는 적정. |
| M13 | Minor | §7.1¶1(4문장);§7.4¶1(3문장);§5.1(9문장) | M13 | 문장 수 명시 카운트. |
| M28 | Minor | §7.4 2문 | M28 | "each of the twelve ceilings reduced by one failing closed" — 정형동사 누락(§6.3의 'with' 생략) garden-path. |
| M34 | Minor | §5.1 | M34 | "closed label" 첫 등장 무정의. |
| M43 | Minor | §6.3;T5 | M43 | 13건 미열거(6범주만), 'label' 범주 미정의 → 13/13 재구성 불가. |

## Reviewer C (methodology) — Major 0

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Minor | §6.3;§7.4;T5 | 재구성성(M43) | (a) 13건 미열거 (b) 모델 한도값 미인쇄(결과 수치만) (c) 주입 크기 미기재 — S2 의존. |
| M13 | Minor | §4.2 종결¶(8문장);§6.2¶1(4문장);§7.1¶2(2문장) | M13 | 명시 카운트. |
| M15 | Minor | §5.1 Eligible | M15 | 6세미콜론 run-on. |
| M43 | Minor | 동일 | M43 | 동일 사슬. |
