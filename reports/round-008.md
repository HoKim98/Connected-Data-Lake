# Round 008 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트 목표: 이 동결본(v7)으로 1/8 재시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결

- main.pdf SHA-256: `b70dc29a1d78a14ee177e050e86c5f00b238c470deba138732b81c16d0deb6e8` (12페이지, overfull 0, 초록 296단어)
- 라운드 7 판정: FAIL(정리 2 증명 스텝 Major). v7 변경: 정리 2 설치-상대화(진술·증명·식 (6) 색인 문장·prefix-closure 보강), sharp null 지칭 정정(§6.2/§7.1), Fig.2(a) ack·T6 H3 캡션, P3 외연 확정, 모델 세대 문장 일반화, URL 4건 정리. 상세: reports/round-007.md §5.
- 유지 정책 지속: valid Major/Reject 또는 인쇄 허위만 수정 사유.

## 3. 독립 심사

- 운영 검증자: 15/15 준수, 실질 결함 0 (정리 2 상대화·sharp null·캡션·보류 청산·ρ 보존·192/1.0745 재검 전부 확인).
- Reviewer A(systems): **전 66요소 Accept — 캠페인 첫 만점 심사표.**
- Reviewer B(theory): Major 0, Minor 1 — ρ5 주석 "the post-recycle read breaks P_5"가 최초 위반점을 오서술(release 무성좌표(unstarred)라 release-없는 recycle에서 이미 접두어 언어 이탈; 명제 1 자체는 생존 — 나머지 6술어 충족을 B가 검증).
- Reviewer C(methodology): Major 0, Minor 1 — 인쇄 설계문("balances ordinal position")은 순환-시프트 추출도 허용하는데 그 경우 sharp null 하에서도 부호 비대칭(4/5) — 정확 2^-11은 전 조건 순서 균등 추출 절 요구.
- 심사표: 본 문서와 판정문에 인용 보존(별도 아카이브 생략 — 비-Accept 2건뿐).

## 4. 판정 (독립 판정관)

- 유효 2건 전부 **Minor**(ρ5 주석 오서술 — recycle에서 이미 이탈함을 접두어-폐쇄성으로 확정, read 삭제해도 위반 잔존; C 반례 수학적 건전성 확정 — (4/5)^12+(1/5)^12 ≈ 0.069 ≠ 2^-11). 무효 0.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 정책 발동 (v8 리셋)

라운드 8은 통과이나, ρ5 주석은 **인쇄된 단어에 대한 허위 진술**로 유지 정책 §3(round-006)의 수정 사유에 해당한다. 아울러 C의 균등성 절은 유일한 확률 진술의 지지 사슬 완결에 필수(3라운드 연속 동일 문장 공격 — 격상 전조 형태). **v8 최소 수정**: (1) ρ5에 $\mathsf{release}_u(d_e)$ 삽입 → 주석 "post-recycle read breaks P_5"가 문자 그대로 참(판정관 제시 두 수선 중 후자); (2) §6.2 "drawing its own arm order independently and uniformly over the condition orders" (구현 Fisher–Yates 전순열 균등 — 코드 확인, 사실 인쇄). 제안서 동기화 완료. 카운트 리셋(v7 1/8 폐기) 감수.
