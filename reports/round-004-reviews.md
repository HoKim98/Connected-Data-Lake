# Round 004 — 심사표 아카이브 (동결 PDF 93e3ebfd…fdb1, 12p)

운영 검증자: 15/15 준수, 실질 결함 0 (인쇄 주장 대 아카이브 모순 0건; 서드파티 서브모듈 dirty 1건은 원고 무관 소음).

## Reviewer A (systems) — Major 0

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 3 Core claim | Minor | p.2 §1 | M5/M14 | "faster in every measured block of every campaign at both placements" — §6.3이 스윕을 campaign으로 명명, §7.2의 1-MiB 블록<1과 충돌; 초록·결론에만 1-GiB 한정어. |
| 11 Related work | Minor | p.10 §8, T6 | 커버리지 | 호스트 매개 메모리-그랜트 계보(Xen grant tables) 행·인용 부재([1]–[38] 전수 확인). |
| 15 Readability | Minor | p.10 §8 2¶ | M14 | "Four boundaries deserve emphasis" 후 무번호 항목+First/Second/Third — 서수와 개수 불일치. |
| M1 | Minor | §6.2, §7, T3–5, F3–4 | M1 | 전 성능 수치가 비율/%/ns/B/log — 절대 처리량 앵커 0개, 기판 현실성 검산 불가. |
| M5 | Minor | p.2 §1 | M5 | 요소 3과 동일 사슬. |
| M14 | Minor | p.2 §1 vs p.9 §7.2; 부차 T2 Streams | M14 | 동일 사슬 + T2 Streams 행이 스윕 extent(64-MiB)·그리드 chunk/credit 변주를 무한정 서술. |

## Reviewer B (theory) — Major 0 (1차 출력 토큰 초과로 압축 재출력)

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | p.5–6 §5.2 P7 / Thm 1(vii) | 전제 방출 | 인쇄된 P7은 exhaustion 값만 구속("exhaustion carries |B_u(ρ)|=N_χ and h=F_χ(B_u(ρ)); success follows exhaustion and every drain")하고 success 이벤트 자체의 스칼라를 미구속 — (vii) "any success carries exactly N_χ bytes and the fold"가 인쇄 술어로는 도출 불가. 반례: success 스칼라를 (success, N_χ+1, F_χ)로 바꾼 단어가 인쇄 P1–P7 충족·(vii) 위반. |
| M5 | Minor | 동일 | M5 | 동일 사슬(증명 초과 주장). |
| M24 | Minor | p.3 §3 말미 | M24 | "The two studies can be read independently and neither subsumes the other" — 본 논문을 'study'로 지칭, 자기지칭 이원화. |


## Reviewer C (methodology) — Major 0

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Minor | p.7 §6.1–6.2, p.8 §6.3, p.10 §7.4 | 재구성성 | 시드→암 순서/페이로드 전개 규칙 미인쇄; 모델 행위자·상태 한도 미인쇄 → 비트-정확 재구성은 S2 경유만 가능. |
| 8 Controls | Minor | p.7 §6.2; p.8–9 §7.1; T3 | 공정성 | 무크레딧 진단이 A0에만 짝지어짐; 최대 단일블록 효과 +5.8% > A1 최약 블록 마진 5.68%(1.0568); §7.1 "explains no part of the measured direction"은 16셀 보편이라 A0 단독 진단으로 지지 불가. |
| 10 Results | Minor | p.2 §1 vs §6.3+§7.2 | 정합성 | 요소 3(A)와 동일 사슬; 부차: "Table 3 reports the complete finite schedules"는 내용(gm[min,max] 비율) 오기술. |
| M14 | Minor | 동일 | M14 | 동일 사슬(초록 단어 수 자체는 적합 ~296). |
