# Round 032 — 심사표 아카이브 (동결 PDF 95353220…76d2, 12p; v15 · 유지 3/8)

운영 검증자: 8/8 준수, 실질 결함 0 (git 미사용). 동결 030==031==032 byte-identical.

## Reviewer A (systems)  ad94bd1c
**Major/Reject 0**, 전부 Minor(재발-보류). "traced every headline number, no contradiction; irredundancy counterwords each break exactly one predicate; control suite unusually complete." 초록 296단어(범위 내, M14 Accept).
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 1 Title / 7 Design / M48 | Minor | CXL-realism: "over CXL"·multi-host 동기 vs 단일호스트·2프로세스·loopback·UPI proxy | 공개됨(초록·§4.1); 형식 객체 "coordination domains"; 인쇄 결론 무모순 → U계열 제약·rubric-misread/held. |
| 15 / M28 / M13 / M17 Readability | Minor | §4.3 KS containment·§5.1-5.2 predicate 밀집; §4.2 ~10문장; intro 경구 | 권장-Minor(M13 권장); 전문독자 파스가능. held. |
| M51 | Minor | "dynstat" 계측기·"fat LTO" 빌드 명명 | M25 재현성 공개로 방어가능(borderline). held. |

## Reviewer B (theory)  a5daf300
**Major/Reject 0** ("attacked hard on formal core, largely holds; no Major and no Reject on honest assessment"). Minor 다수(비-Accept):
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| M5 | Minor | 초록/intro가 stationarity를 7-술어 계약에 귀속; Thm 3는 Table 1 trusted-binding premise(무 Pⱼ 강제)+Ext/Vis/Atm 추가 필요 | **본문 공개+Thm 3 명시 가설**; 초록은 압축. 허위 아님 → presentational Minor. |
| M15 / Thm 4 | Minor | "bounded re-inspection" 모호(횟수 유계 vs 검사당 작업 유계); liveness엔 eventual visibility(Vis 미공리화) | 정리는 spin-termination 미주장(blocking-구조: spin/no-suspension만); charitable reading 생존 → 문구 Minor. |
| M13 | Minor(권장) | §4.2/TCB/observation-map 문단 ~8문장 | 권장 상한; 초록 단일 문단(≤2) 충족. held. |
| M27 | Minor | g(grant)/G(grant table)/𝒢(geometry) 근사 기호 Eligible 내 공존 | 타이포 구분(italic/calligraphic), 양 독해 생존; 파싱세. held. |
| M28 / 15 | Minor | observation-map·V_G(ρ) 비함의 정의 밀집 nested 문장 | 전문 파스가능. held. |
| M51 | Minor | "dynstat" 계측기 명명(A와 동일) | M25 재현성; 실험절 latitude. held. |

**B 검증**: Prop 1 sound(ρ1–ρ7 각 정확히 1술어 파괴, 나머지 6 충족); 무 정리 증명초과(Thm1 per-call projection, Thm2 conditional "whenever observations coincide", Thm3 Table1+axiom entail, Thm4 "once enabled"+reservation RMW scoped); prefix-closed safety(liveness 미밀수); 수치 무모순(1.0568, 192=16×12, 13=4+1+4+3+1, 84, 169, 0.9852≈1.48%).
**B 편집자 제안(선택)**: Thm 4/axiom 근처에 "end-to-end liveness는 eventual store propagation 추가 의존(Vis 미제공)" 명시 1문장 — "theory referee가 탐침할 유일한 seam" 봉쇄용. (정리 무파괴이므로 Minor·보류 대상; 향후 검토.)

## Reviewer C (methodology)  abd82ff2
**Major/Reject 0**, Minor 1건.
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 10 / M9 Results | Minor | 절대처리량(0.54–0.57/2.37–3.14 vs 0.44–0.51/1.23–1.92 GiB/s)·무크레딧(−1.4/+8.5%, −19.0/+11.3%, min 1.0745) 산문 전용, float 없음 | **비차단**: 판정-관련 값 전부 추적; §6.1 아카이브(a23da3a4…). held(재발). |

**독립 확인(C)**: "0.886–1.075" = T3 CRC32C/host/F1 [0.8855, **1.0750**]; weakest 1.0568; 1.5%=0.9852(1.48%); grid span [1.037,2.249]; 84/169; 13/13; TCP/CRC 성장 1.8118/1.7127→1.9760/1.9352. 초록 296단어. **256-KiB grid <1 셀(0.991/0.947/0.833/0.805/0.566/0.494)은 †"beyond the directional gate" 무위반**; null 2·2⁻¹²=2⁻¹¹ 정확. M41/M16·M31/M51 전부 Accept.
