# Round 031 — 심사표 아카이브 (동결 PDF 95353220…76d2, 12p; v15 · 유지 2/8)

운영 검증자: 8/8 준수, 실질 결함 0 (git 미사용). 동결 030==031 byte-identical.

## Reviewer A (systems)  a94849fa
**Major/Reject 0** (명시: "no fabricated numbers, no broken proofs, no hard contradictions"). ~20 Minor(비-Accept 요약):
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 1 Title / El2 / El3 / El7 / M5 / M48 | Minor | CXL/cross-host framing (단일호스트 증거) | **U계열 사용자 제약 그 자체**(CXL=스펙 공리, 무장치). "between hosts"(L299)=형식 정의+증명(설계대상); 결론(L1480)=명시 regime-bound. B가 El3·13·M5·M48 전부 Accept. rubric-misread/held. |
| 6 Theorems | Minor | Thm1/2 near-definitional; "four theorems" oversell; Thm4 empty set=spin 미노출 | 정리 정확(전원 무파괴). 깊이·노출은 권장. held. |
| 8 / M8 Controls | Minor | window 베이스라인 same-socket ~동률(A1 0.9965/0.9984), spin vs block CPU 공정성 | Table 3에 정직 인쇄; 확증 게이트는 pipe/TCP 대상(사용자 제약). held. |
| 10 / M43 Results | Minor | 절대처리량·진단수치 산문/아카이브; "22 transitions" 재현 | "22 distinct" 실제 **Table 5(L1353)**; 절대치=아카이브추적·비판정. held(C와 동일). |
| 13 / M48 Conclusion | Minor | "need not move bytes" 성능 과일반화 | **L1478 "regime-bound and its boundaries are printed"로 명시 한정** → 반증. B Accept. |
| 15/M4/M13/M15/M17/M28/M30 Readability | Minor | 밀집 어휘·장문·경구·coined jargon | 권장-Minor(M13 권장 상한); 전문독자 파스가능(B 확인). held. |
| M27 | Minor | §3 제목 "Predecessor Study" vs 본문 "predecessor manuscript" | 본문 L138/224/248/271/1435 일관; 제목만 상이. B Accept. 경계선 held. |
| M51 | Minor | "dynstat" 명명·objectSource/drainingSink API 유사 | 형식 라벨(NOMENCLATURE); 환경 컴포넌트. B Accept. held. |

## Reviewer B (theory)  a1a89d60
**Major/Reject 0** ("under adversarial theory attack, holds; no internal contradiction"). Minor 4건:
| El/M | Verdict | 사안 | 판정 메모 |
|---|---|---|---|
| 1 Title | Minor | CXL 명명, 장치 미평가(heavily hedged) | 사용자 제약. held. |
| 2 Abstract / M15 | Minor | 300단어(상한), 단일문단, 40+단어 종결문 | 권장-가독성. held. |
| 6 Theorems | Minor | Thm1 증명 개시문 "every predicate per call identity" vs P3 trace-wide(단, 증명 (iii)이 자인); Thm2 "same alphabet"<"same word"(진술은 "whenever observations coincide"로 hedge) | **정리 무파괴**(B 명시); prose 뉘앙스. held. |
| 15 Readability | Minor | coined-term 밀집 formal core | held. |
| — | 강점 | ρ1–ρ7 개별 검증 통과, 4 정리·비함의 논리건전, 84/169/13 산술 일치, 최강 반론 선제방어(M3·M5 exemplary) | — |
**B 정정**: pdftotext가 𝒢→G 평탄화하나 렌더 PDF는 italic G(grant)/calligraphic 𝒢(geometry) 구분 — 표기충돌 아님(B 비-flag).

## Reviewer C (methodology)  af3de462
Major 0. 유효 Minor 1건(2행 동일 사안).
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | p9 §7.1 ¶2·¶4; cf T3 | M43 | 절대 처리량(0.54–0.57/2.37–3.14 vs 0.44–0.51/1.23–1.92 GiB/s)·무크레딧 진단(−1.4/+8.5%, −19.0/+11.3%, 192블록 min 1.0745)이 산문 전용 — T3–5는 비율만. **비차단**: "In absolute terms" 서술·§6.1 아카이브 추적·비율 정합; 판정-관련 값은 전부 소싱. |
| M43 | Minor | p9 §7.1; cf T3–5 | M43 | 실험 자족성: 절대 GiB/s·3 진단 magnitude만 외부 아카이브(§6.1) 의존. 권장 수정: 처리량 표 추가 또는 "In absolute terms" 문장 삭제. 비차단. |

**독립 확인(C)**: "0.886–1.075" → T3 CRC32C host F1 [0.8855, **1.0750**] 추적(라운드030 A/C 오독 재반증); weakest 1.0568 → T3 A1 FNV/pipe [1.0568,…]; 1.5% 이내 → CRC32C host F1 0.9852=1.48%; grid credit-4/16/64 전부 T4 일치; null 2·2⁻¹²=2⁻¹¹ 정확; 사전등록 규칙 전부 비모순(256-KiB·내부크기 손실역은 §6.3 사전 ungated 선언); 84/169/13 산술 일치.
