# Round 034 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 동결본 **v16**(심사 대상, SHA 3532acb2…). 판정: **PASS (v16 기준 1/8)** — 단, §6에 따라 객관적 정밀성 fixable 2건 수정으로 **v17 전환·리셋**.

## 1. 코딩 시간 원장
코드 작업 없음: **0 s / 3600 s**. v17 수정은 원고 편집(비계상).

## 2. 동결 (심사 시점)
- main.pdf SHA-256(v16): `3532acb2701a098cb8d43cd7f94ef996b6475ebb26015f3f5b4f0d2f90fbe85c` (12쪽, overfull 0, 초록 296단어). v16 = v15 + 3 수정(Iso scope·용어·제목).

## 3. 독립 심사 (무메모리 3인 + 운영 검증자)
- 운영 검증자: **9/9 준수, 실질 결함 0** (v16 3 수정 확인, git 미사용).
- Reviewer A(systems): **Major/Reject 0**. Minor: 결론 1.5% 무한정(El13/M5), isolation/Iso 명명(M27), CXL-realism·가독성(held). "no Major-level defect survives."
- Reviewer B(theory): **Major/Reject 0**. Minor 1: "written once" 무 술어 강제(El2/3/M5). "formal core withstood adversarial attack; no contradictory printed statements."
- Reviewer C(methodology): **Major/Reject 0**. Minor: "1.22 vs 1.2144" 반올림(M14), 절대처리량 산문(El10/M43·held). "no Major/Reject; every decision-relevant number traces."
- 심사표 원본: reports/round-034-reviews.md.

## 4. 판정 (독립 판정관 — 바이트 재검증)
- **★1 결론 1.5% 무한정 → VALID-Minor**(scope-drop; L1474가 qualifier 누락, L103·L1122는 "in geometric mean"; 형제 접속절 per-block-universal이라 오독 유발). genuine fixable.
- **★2 "1.22" → VALID-Minor**(반올림 관례; fCrcWin 1.2144 nearest=1.21). genuine fixable(optional-but-recommended, 비-falsehood).
- **★3 "written once" → holdable Minor**(연화 불필요; "never move"=Thm 3 증명, "written once" theorem 미주장, 중심 은유). held.
- **★4 "isolation"/"Iso" → INVALID/cosmetic**(투명 약어). held.
- 전 수치(1.0568, [1.037,2.249] gated, 84/169, 13/13, [0.8855,1.0750]) table 정합. v16 3 수정 인쇄 확인.

**VALID_MAJOR_OR_REJECT_COUNT: 0 / LOWEST_VALID_LEVEL: Minor / PRINTED_FALSEHOOD_PRESENT: no / ROUND_PASS: yes.**

## 5. GENUINE_FIXABLES (판정관 명시)
1. L1474: "…host plane" → "…host plane **in geometric mean**"(오독 차단).
2. L1131: "between 1.06 and **1.22**" → "…and **1.21**"(반올림 관례 일치).
- HELD: written-once(중심 은유), isolation(cosmetic), framing/가독성/절대처리량.

## 6. 조치 결정 (v17)
원칙: **객관적 정밀성 오류(누락 qualifier·잘못된 반올림)는 수정, 주관적/설계/framing Minor는 held.** ★1·★2는 객관적이고 오독/불일치를 유발하므로 v17로 수정; ★3(written-once)·★4(isolation)는 판정관이 holdable/cosmetic로 판정해 held. 라운드 030–034에서 객관적 오류는 유한·거의 소진(Iso·결론1.5%·1.22)이므로 이 원칙은 수렴한다. v17 이후로는 valid Major/Reject 또는 true 인쇄허위만 수정하고 나머지 Minor tail은 [[review-hold-policy]]대로 held하여 8연속을 확보한다.
