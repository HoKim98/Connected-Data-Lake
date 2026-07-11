# Round 018 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-19 (UTC). 연속 무수정 카운트 목표: 이 동결본(v11)으로 1/8 재시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s** (구현은 읽기 전용 검증만; 원고·제안서 편집).

## 2. 동결

- main.pdf SHA-256: `1b95a1354f96ec0c4e3686edf2b0188c42628101b0e9cb4ad72bff31e76261a2` (12페이지, overfull 0, 초록 296단어)
- 라운드 17 판정: PASS(v10 5/8) — 그러나 §6.2 창-조건 인쇄 허위(구현 대조 확인)로 정책 발동, v11 리셋. 상세: reports/round-017.md §5.
- 보류 Minor 잔량: 0 (전량 청산).

## 3. 독립 심사

- 운영 검증자: 11/11 준수. / A: 전 66요소 Accept. / B: Minor 1(하위 2건 — P4 재시도 순서 미승격, P3 "word's sole" 범위). / C: Minor 1(지지집합 모호).
- 심사표: reports/round-018-reviews.md.

## 4. 판정 (독립 판정관)

- 유효 3건 전부 **Minor**: (a) 고아 retryAdmit 단어의 전-술어 통과를 술어별 검증(Fig.2(a) 호에 retryAdmit 부재 확인) — 정리 (iv) 생존, 추가-수정형; (b) 다중-호출 과잉제약 — 인쇄 허위 없음; (c) 순환-시프트 지지에서 P(sign-complete)=0.0687+4.1e-9 산술 검증 — 인쇄 상계가 그 독해에서 거짓이나 자연 독해+"sign symmetric" 절이 전체-지지를 지시, 2단어 무모호화 수정형.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes** → v11 1/8.

## 5. 정책 발동 (v12 리셋)

C-9는 유일 확률 진술의 지지 간극(한 독해에서 거짓 — 라운드 5·7 Major 전조 형태) — 클래스 (b) 수정 의무. **v12**: (1) "each block and fold drawing its own arm order independently and uniformly over all orderings of the five conditions from the seeded stream, which balances ordinal position in expectation" — 'rotation' 어휘 전면 제거(§6.2 널 문장도 "per-block arm orders"); (2) P4에 "follow same-pair reservation and acknowledgement" 승격(ρ 전체 무영향 확인); (3) P3 "no call has a second resolution, and each resolution is authorized by its captured c and installed g"(다중-호출 안전, ρ3 보존). 제안서 동기화. 12쪽·overfull 0·초록 296. v11 1/8 폐기 감수.
