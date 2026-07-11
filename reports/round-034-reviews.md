# Round 034 — 심사표 아카이브 (동결 PDF v16 3532acb2…85c, 12p; 유지 1/8)

운영 검증자: 9/9 준수, 실질 결함 0 (git 미사용). v16 3 수정 확인, 동결 무결.

## Reviewer A (systems)  abfe7255
**Major/Reject 0**, 전부 Minor (라운드 033의 5-Major와 대조; "no Major-level defect survives"). 헤드라인 수치 전부 정합 확인.
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 13 / M5 / M39 | Minor | **결론 "activation within 1.5 percent" 무한정**(L1474); 초록·§7.1은 "in geometric mean"; §7.1 개별 블록 0.886–1.075(11.4% 편차)와 긴장 | **genuine fixable(객관적 scope-drop)**: "in geometric mean" 복원. → v17. |
| 2 / M27 | Minor | 넷째 공리 "isolation"(초록 L93·결론 L1472) vs "Iso (domain closure)"(§4.1) 명명 | borderline(Iso=isolation 투명). held/후보. |
| 1/7/M42/M48 | Minor | CXL-realism(단일호스트·UPI proxy); sweep 64-MiB vs primary 16-MiB extent | U계열 rubric-misread/held. |
| 6/M2 | Minor | Thm2 증명 §7 인용·modest depth | held(B와 유사). |
| 10/M43, 15/M15/M17/M28/M30 | Minor | 절대처리량 산문·가독성 | held. |

## Reviewer B (theory)  ac6844ab
**Major/Reject 0** ("formal core withstood adversarial attack; no pair of contradictory printed statements"). Minor 1건(El2/3/M5 반복).
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 2/3/M5 | Minor | **"payload bytes are written once"가 무 술어 강제**(P5=write*, seal 전 다중쓰기 허용; Thm3는 "never move"만); 초록 "contract with stationarity guarantees"는 7-술어에 과귀속(Thm3=axiom, Thm4=protocol) | 의도 독해 생존·**중심 은유**·판정관 r032 기허용 압축 → held(논쟁적). B 제안: "produced once, not re-copied across the boundary". |

**B 검증**: ρ1–ρ7 각 정확히 1술어 파괴; 정리 premise-scoped·counter-trace 불가; 1.0568/13/84/169/[1.037,2.249] 정합; notation 구분. RPC 비배타성 candid.

## Reviewer C (methodology)  a010c8f2
**Major/Reject 0**, Minor 3건.
| El/M | Verdict | 사안 | 판정 메모(사전 검증) |
|---|---|---|---|
| 10 / M43 Results | Minor | 절대처리량·무크레딧 진단 산문 전용(float 없음) | 재발-보류(031·032·033·034). 아카이브추적·비판정. |
| M14 | Minor | §7.1 "window geomean rises to between 1.06 and **1.22**"; T3 최대 cross-socket window = fCrcWin **1.2144**(→nearest 1.21) | **진짜 수치 부정확 후보**: 1.2144<1.215→1.21, "1.22"는 올림. containing-range로는 참(비-falsehood)이나 rounding convention 불일치(cf 0.8855→0.886). **v17 fix 후보**: "1.22"→"1.21". |

**C 확인**: 1.0568=T3 A1 FNV/pipe min; 1.5%=0.9852(1.48%); "0.886-1.075"=[0.8855,1.0750]; 1.81/1.71→1.98/1.94; grid [1.037,2.249]/0.494; null 2·2⁻¹²=2⁻¹¹; 13=4+1+4+3+1; 84/169. "no Major, no Reject." (window 최소 bFnvWin 0.9965; cross-socket window 셀 1.0640/1.2144/1.0689/1.0971 → 범위 [1.06,1.21].)
