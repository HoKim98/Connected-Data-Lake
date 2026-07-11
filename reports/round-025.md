# Round 025 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트: 목표 **5/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `956880e7f76abe63284e6f71806b3f610151b309b16b98985e98fd127ed48674` — v13과 byte-identical.
- 보류 Minor 3건: 제목 취향(U20), falsifier 실행 기하(완결성), P7/정리 1 문장 밀도(개선 후보).

## 3. 독립 심사

- 운영 검증자: 7/7 준수. / A: **element-7 Major** + Minor 4. / B: **element-6 Major**. / C: Minor 1(시드 재구성성).
- 심사표: reports/round-025-reviews.md.

## 4. 판정 (독립 판정관)

- **두 Major 모두 invalid**: A-7은 §6–7에 실기기/다중-호스트 CXL 실증 주장 문장 부재 + 4중 방어문으로 실증 범위를 공리-충족 기판으로 명시 축소(A가 요소 3 Accept과 정합) = 루브릭 오적용(잔여 element-1 Minor). B-6은 π1=…admit_u(ι,H_Ĉ)…(정확 단일간선); H⁺는 ρ2 admit 전용 → ρ3–ρ7 P2 충족; B 자기모순 = 인쇄 반증.
- 유효 5건 전부 Minor(제목, 정리1 증명 취향, P7/정리1 밀도, 시드 재구성성; A-8 window는 미제기 주장 요구로 invalid).
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 카운트 및 방어 확증

**연속 무수정 통과 5/8** (v13, SHA 956880e7…8674). U7/U8 방어 확증: 최강 각도(다중-호스트 CXL 미실증 Major)조차 "명시 배제 주장 요구"로 무효화. 개선 후보(P7/정리1 분리)는 8/8 후 재검토로 보류.
