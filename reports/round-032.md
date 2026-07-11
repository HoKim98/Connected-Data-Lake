# Round 032 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 동결본 **v15**. 연속 무수정 카운트: **3/8**.

## 1. 코딩 시간 원장
코드 작업 없음: **0 s / 3600 s** (원고 무변경; 유지 라운드).

## 2. 동결 (무수정 유지)
- main.pdf SHA-256: `95353220661cd44eeda83418ee0105f7e6e925e88553ce99f933e884c13376d2` (12쪽, overfull 0, 초록 296단어 표준계수).
- 동결 사슬: paper/ = backups/round-030 = round-031 = round-032 byte-identical(운영 검증자 cmp 확인). 백업 = **파일 복사만**(git 미사용).

## 3. 독립 심사 (무메모리 3인 + 운영 검증자)
- 운영 검증자: **8/8 준수, 실질 결함 0** (git 미사용).
- Reviewer A(systems): **Major/Reject 0**. Minor: CXL-realism framing(Title/El7/M48), 가독성(El15/M28/M13/M17), dynstat/fat-LTO(M51). "traced every headline number, no contradiction; irredundancy counterwords each break exactly one predicate; control suite unusually complete."
- Reviewer B(theory): **Major/Reject 0**. Minor: M5(stationarity 귀속·공개), M15/Thm4(bounded re-inspection 문구), M13/M27/M28(문단·기호·밀집), M51. "attacked hard, largely holds; Prop 1 sound; no theorem exceeds its proof; no Major, no Reject."
- Reviewer C(methodology): **Major/Reject 0**. Minor: 절대처리량 산문(El10/M9). "no Major/Reject; every decision-relevant number traces; null 2⁻¹¹ correct."
- 심사표 원본: reports/round-032-reviews.md.

## 4. 판정 (독립 판정관 — 바이트 재검증, escalation probe)
- **★1 M5 stationarity → VALID-Minor (무-escalation)**: Thm 3 L809 "Under the premises of Table 1 together with Ext, Vis, and Atm"로 명시 scoped; trusted-binding premise Table 1 L488·§4.2 L418 공개; 초록은 7-술어에 binding(=Thm 1)만 귀속. 허위 없음.
- **★2 Thm 4 liveness → VALID-Minor (무-escalation)**: L829-840 구조만 주장(empty blocking set, lock-freedom, "once enabled"·"never by suspension"; 0/0/0 census L1353), termination 미주장. 미공리 eventual-visibility가 미주장 명제를 못 깸.
- **수치 probe 전부 정합**: 1.0568, grid [1.037,2.249], 84=40+11+14+19/169=142+4+4+19, 13=4+1+4+3+1, gCrcHost [0.8855,1.0750]→"0.886-1.075", 1.094 보수 floor(실제 1.0949). 초록 "every measured block"은 pipe/TCP 1-GiB scoped(전부 >1); sub-1.0은 descriptive control/†-gated aux에 국한 → 무모순.
- **유효-Minor(보류)**: framing(선언된 설계대상 명명), 절대처리량(아카이브추적·비판정), 가독성/문단/기호, dynstat/LTO. M27 g/G/𝒢 → 무효(distinct glyph, 충돌 없음).

**VALID_MAJOR_OR_REJECT_COUNT: 0 / LOWEST_VALID_LEVEL: Minor / PRINTED_FALSEHOOD_PRESENT: no / ROUND_PASS: yes.**

## 5. 카운트
**연속 무수정 통과 3/8** (SHA 95353220…76d2). [[review-hold-policy]]에 따라 유효 Minor는 기록만 하고 v15 byte-identical 유지. B의 liveness-note 제안은 정리 무파괴 선택적 rigor(Minor)이므로 보류.
