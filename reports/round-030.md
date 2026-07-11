# Round 030 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-20 (UTC). 동결본 **v15**. 연속 무수정 카운트 목표: **1/8** (신규 8연속 유지의 첫 라운드).

## 1. 코딩 시간 원장
코드 작업 없음: **0 s / 3600 s** (원고 무변경; 유지 라운드).

## 2. 동결 (무수정 유지)
- main.pdf SHA-256: `95353220661cd44eeda83418ee0105f7e6e925e88553ce99f933e884c13376d2` (12쪽, overfull 0, 초록 294단어).
- 동결 사슬: paper/main.{pdf,tex} = backups/round-030/ byte-identical (교차 해시 MATCH). refs.bib·NOMENCLATURE·S2-INDEX 동일. S2 다이제스트 a23da3a4… §6.1 인쇄 유지.
- 백업 방식: **파일 복사만** (git 미사용; 영구 금지 준수).

## 3. 독립 심사 (무메모리 3인 + 운영 검증자)
- 운영 검증자: 10/10 준수, 실질 결함 0 (git 미사용 확인).
- Reviewer A(systems): element-7 **Major**(CXL 미실증), element-10 Minor(1.075 추적), M13 Minor(§6.3 falsifier 문단 길이).
- Reviewer B(theory): element-10 Minor(directional-gate dagger 정합), M9 Minor(Table 4 재구성성), M14 Minor(초록 단어수).
- Reviewer C(methodology): element-10/M14 Minor(1.075 추적), element-15/M15 Minor(초록 종결문 길이).
- 심사표 원본: reports/round-030-reviews.md.

## 4. 사전 바이트 검증 (판정관 입력, 리뷰어 힌트 아님)
- **F1 CRC32C host 셀 = "0.9852 [0.8855, 1.0750]"** (매크로 \gCrcHost). 상한 1.0750 → 산문 "0.886–1.075" 정확 추적. A의 "1.0730"·C의 "1.0573"은 **자릿수 오독**. → element-10(A·C) 무효.
- **Table 4 라인 1251-1253: 256/4†, 256/16†, 256/64† — 세 행 모두 dagger.** 범례 "beyond the directional gate, reported descriptively" + 산문(256-KiB 무-gate)과 완전 정합. B의 "256/16 undaggered" = **표 오독**. → element-10·M9(B) 무효.
- **초록 = 294단어 / 13문장.** ≤300 → 권장 밴드(250–300) 내. B의 "305–310, 300 초과" = **오계수**. → M14(B) 무효.
- **CXL 프레이밍**: 논문은 어떤 물리 CXL 장치도 주장하지 않음(스펙-수준 3 메모리 공리 발행자로만 인용; "axiom-satisfying substrate"). "다중-호스트 CXL 미실증" Major는 **rubric-misread**. → element-7(A) 무효.
- **유효 잔존(권장-Minor)**: A-M13(§6.3 falsifier 문단 ~10문장), C-15/M15(초록 종결문 37단어). 둘 다 리뷰어 자체 Minor 평정.

## 5. 판정 (독립 판정관)
독립 판정관이 8개 비-Accept 소견 전부를 main.tex 소스와 바이트 대조:
- **A-Elem7 Major → 무효** (rubric-misread; L341 "the paper claims nothing about any device", 기판 = 단일 캐시코히어런트 호스트의 두 격리 프로세스; CXL은 스펙-수준 공리 발행자로만 인용).
- **A-Elem10 / C-Elem10 Minor → 무효** (misread; L43 \gCrcHost = "0.9852 [0.8855, **1.0750**]", 상한 1.0750 = 산문 "1.075" 정확 추적; A는 1.0730·C는 1.0573으로 상호모순 오독).
- **B-Elem10 / B-M9 Minor → 무효** (misread; L1252 `256 & 16$^\dagger$` — 256/16도 dagger, 세 256-KiB 행 전부 dagger, 산문·범례와 정합).
- **B-M14 Minor → 무효** (miscount; 초록 296단어 표준계수, 250–300 밴드 내; 13문장은 정확).
- **A-M13 Minor → 유효** (§6.3 falsifier 문단 밀집 — 단, 실제 6 period-sentence/~11절, "10문장"은 과장).
- **C-Elem15/M15 Minor → 유효** (초록 종결문 36–38단어 다절 — 정확한 기술).

**VALID_MAJOR_OR_REJECT_COUNT: 0 / LOWEST_VALID_LEVEL: Minor / ROUND_PASS: yes.**

## 6. 카운트
**연속 무수정 통과 1/8** (SHA 95353220…76d2). 유효 2건은 모두 권장-Minor(문단·문장 길이) — §7 정책에 따라 기록만 하고 v15 byte-identical 유지.

## 7. 유지 정책
사용자 지시 "8회 연속 무수정 Accept/Minor"에 따라 **권장-Minor는 보류하고 v15를 byte-identical 유지**한다. 실질 결함(가독성 P5/P7/Theorem, 증명, 재구성성, M27)은 v14/v15에서 이미 해소. 향후 라운드에서 valid Major/Reject 또는 인쇄 허위가 출현할 때만 수정·리셋한다.
