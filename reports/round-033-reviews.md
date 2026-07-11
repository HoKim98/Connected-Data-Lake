# Round 033 — 심사표 아카이브 (동결 PDF 95353220…76d2, 12p; v15 · 유지 4/8)

운영 검증자: 8/8 준수, 실질 결함 0 (git 미사용). 동결 030==031==032==033 byte-identical.

## Reviewer A (systems)  aabf6bd8
**5 Major, ~18 Minor, no Reject** (이전 A와 달리 Major 제기). A 자평: "두 결합 결함의 네 관점". 모든 헤드라인 수치는 추적·정합 확인.
| El/M | Verdict | 사안 | 판정 메모(사전 검증) |
|---|---|---|---|
| 3 Core / 8 / M5 | **Major** | Iso "not assumed but measured"(L346) 과장 — surface/residency는 clause2(guest-reach)만, clause1(no other channel)은 by-construction·미측정 | **진짜 결함 후보**: L339 "Iso is enforced by the embedding"와 내부 긴장. A r031·B r033 수렴(3 인스턴스). → 판정관 escalation. |
| 7 Design / M48 | **Major** | CXL 하드웨어/fabric 미실행, UPI만 distance, "over CXL" 제목·"distance amplifies" 일반화 | **rubric-misread**: L341 "claims nothing about any device", L342 기판 공개, coordination domains(2 OS proc) 실현. 수정 금지(U계열). |
| 8 Controls (b) | Major | cross-socket가 Q home node 의존, Table 2 "no page binding" first-touch(L922) 미제어 | first-touch 결정론(producer 선-touch=producer node=cross-socket UPI 통과)로 방어가능; C는 controls Accept. → 판정관. |
| 2 Abstract / M27 | Minor | 초록 "same-socket"(L98) vs "adjacent"(L104+본문) 용어 불일치 | **진짜 결함**: 초록 내부 혼용. 저렴 수정가능. |
| 6 Theorems | Minor | Thm1 near-tautological; 비함의 empirical 배치 | presentational; B와 유사. held. |
| 13/15/M3/M4/M7/M11/M13/M15/M17/M28/M30/M39/M43 | Minor | 경구·밀집·절대처리량·framing 재발 | 권장/아카이브추적/framing → held. |

## Reviewer B (theory)  a91277ba
**Major/Reject 0** ("no theorem/predicate/numerical claim broke under adversarial reconstruction"). Minor:
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 6 Theorems | Minor | Thm2 증명이 §7/§7.4 측정 인용(non-load-bearing); 비함의 empirical 배치; Thm3 결론이 Table1 premise 재진술; eq(3) "executing in the producer domain" rider(심볼은 c,A만 → resolves) | presentational; eq(3) rider recast 권장. held/후보. |
| M5 | Minor | "Iso is measured" 과장(clause1 by-construction) | **A와 수렴** → 판정관. |
| 15/M17 | Minor | 경구 문장("The transport moves them." 등) | held. |
**B 검증**: Prop 1 sound(ρ1–ρ7), Thm3/4 counter-trace 배제, 1.0568/2⁻¹¹/16=4×2×2/192=16×12/84/169 정합, notation 구분. "No Major, no Reject."

## Reviewer C (methodology)  a7a77668
**Major/Reject 0**, Minor 1건(2행 동일).
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 10 / M43 Results | Minor | 절대처리량(0.54–0.57/2.37–3.14/0.44–0.51/1.23–1.92 GiB/s)·무크레딧(−1.4/+8.5%, −19.0/+11.3%, min 1.0745)·sweep 극단(0.661@1MiB, 1.094@1GiB) 산문 전용 | **비차단**: 확증 수치 전부 float 추적; 이들은 §6.1 아카이브. held(031·032·033 재발). |

**독립 확인(C)**: 1.0568, 0.9852=1.48%, [0.8855,1.0750], grid [1.037,2.249]/0.494/0.947, 13/13, 0/0/0, 2/2/1, 84=40+11+14+19/169=142+4+4+19, 36=24+12†, null 2·2⁻¹²=2⁻¹¹, 메모리 54.6GiB=23.1+31.5 전부 정합. 사전등록 규칙 전부 충족·무모순. 초록 300단어/13문장(compliant, densest allowable). dynstat borderline(환경 예외 허용).
