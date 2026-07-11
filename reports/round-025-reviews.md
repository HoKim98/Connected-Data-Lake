# Round 025 — 심사표 아카이브 (동결 PDF 956880e7…8674, 12p; v13 유지)

운영 검증자: 7/7 준수, 실질 결함 0.

## Reviewer A (systems) — **Major 1 (element-7)**
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1 Title | Minor | p.1; T2 | 기판 현실성 | 제목 CXL 미측정(기결 보류). |
| 6 Theorems | Minor | p.6 Thm 1 증명 | 증명 사소성 | "Each clause holds by its conjunct" — P1–P7의 정의적 전개(파생 아님). Prop 1·Thm 2–4가 비자명 내용 보유. |
| 7 Design | **Major** | p.3 §4.1; T2 | 타깃 설정 미실증 | 위트니스가 단일 캐시-코히런트 호스트의 2 프로세스; 다중-호스트 CXL 패브릭 미행사. **[판정 부치: 논문은 §4.1 "claims nothing about any device"·초록 "named for the fabric class it targets"로 실증 범위를 공리-충족 기판으로 명시 축소 — 인쇄된 중심 주장이 다중-호스트 CXL 실증을 주장하지 않음(U7/U8). A가 요소 3 Accept.]** |
| 8 Controls | Minor | T2; §7.1 | 대조 강도 | window(공유메모리)가 adjacent에서 guest의 2% 이내 — 공유메모리 기준 이득 미미(단, 논문은 channel 대비 우위만 주장; window는 기술 진단). |
| 15/M15/M28 | Minor | p.5 P7; Thm 1 | 가독성 | P7 5절 단문·정리 1 7절 단문(라운드 24 A·B 수렴 재확인). |

## Reviewer B (theory) — **Major 1 (사전 검증: 자기모순 반증)**
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Major | p.6 Prop1; p.5 P2 | ⋀_{k≠j}P_k | ρ3–ρ7이 π1의 admit을 통해 H⁺를 상속해 ¬P2 주장 — **사전 검증: 739행 π1 = …admit_u(ι,H_Ĉ)… (정확 H_Ĉ); H⁺는 ρ2에서만 admit 인자. B가 π1 admit을 'H_Ĉ'로 올바로 인용하고도 반대 결론 — 자기모순, 인쇄로 반증. 무효 후보.** |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 7 Design | Minor | p.7 §6.1/§6.3 | 재구성성 | 스윕·그리드 시드 미인쇄 — PDF-only 독자가 Fig.4 스케줄 재생성 불가(S2 의존). |
