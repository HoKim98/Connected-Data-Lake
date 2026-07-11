# Round 004 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트 목표: 이 동결본(v4)으로 1/8 시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s** (원고·제안서·NOMENCLATURE 편집과 재조판만; contrib/·crates/ 무변경).

## 2. 동결

- main.pdf SHA-256: `93e3ebfdccf06a768f82330c65d0ab25e898f99b1c13eb7a2640817bb8b9fdb1` (12페이지, overfull 0, 초록 296단어)
- 라운드 3 판정: ROUND_PASS(유효 Major 0, 유효 18건 전부 Minor). 전략: 재발성 Minor 전량을 v4에서 선제 해소해 8라운드 유지 중 Major 격상 분산을 축소(카운트 리셋 감수, reports/round-003.md §5).
- v4 변경 요지(라운드 3 valid Minor 18건 전량 + 예방 4건):
  - closed labels 정의 인쇄(§4.2) + fold 명사 첫 사용 주해(§4.2) → B-6/M34 해소.
  - Eligible 술어를 5조건·5문장으로 재작성(§5.1), 관찰맵 문단 분할(7문장), 파생 개념 문단 신설(5문장) → 6-세미콜론 run-on·9문장 해소(M15/M13).
  - §6.3 거부 행렬 13건 전량 항목화: Eligible 5개 절과의 crosswalk(4+1+4+3+1) → B/C-M43 해소.
  - 거주성 문장 3분할 + 주입 크기 인쇄(32-MiB 단일/2분할; 아카이브 memory_sampler_controls.csv로 검증) → A-15/C-7(c) 해소.
  - 모델 한도 인쇄("declared ceilings equal these exhausted counts", 재사용 세대 2) + 뮤턴트 반례 4종 사유·궤적 5–8 인쇄(§7.4; state-model 아카이브로 전량 검증) → C-7(b) 해소.
  - §7.4/§6.3 "reduced by one" 구문 정형동사 명확화 → B-M28 해소.
  - Table 2 pipe 커널 용량 인쇄(1-MiB 요청, 전 시행 충족; 4개 캠페인 576행 trials.csv로 검증) → A-8/M25 해소.
  - Fig 4 캡션에 배치(adjacent)+주 전송클래스(64-KiB/16크레딧) 명기 → A-M9 해소.
  - 초록·결론 크로스오버 주장에 adjacent 배치 한정어 → A-M39 해소.
  - M13 문장수(5–7) 전수 정비: §4.2 종결(7+5 분할), §6.2 ¶1(5)/채널 ¶(5)/확증설계(5+5 분할), §7.1 ¶1+¶2 병합(6)/기술 ¶(5)/무크레딧 ¶(5), §6.3 거부 ¶(5)/모델 ¶(5) → A/B/C-M13 해소.
  - 예방: 무크레딧 진단의 배치·짝 캠페인 명기(§6.2), sign-complete 셀 단위 판정 명문화, warmup 폐기 명문화, WebAssembly 분철 규칙(We-bAssembly 방지).
- 제안서 동기화(U4): 주입 크기(32-MiB 단일/분할)·13건 crosswalk 열거 반영. S2 증거 무변경(다이제스트 abc0a9af…f4ca 유지).

## 3. 독립 심사

- 리뷰어 3인(무기억, 동결 PDF만) + 운영 검증자 완료. 심사표 원본: `reports/round-004-reviews.md`.
- Reviewer A(systems): Major 0, Minor 6행(고유 4건: §1 무한정 보편 주장, Xen 계보 부재, §8 서수 불일치, 절대 처리량 앵커 부재).
- Reviewer B(theory): Major 0, Minor 3행(고유 2건: 인쇄 P7의 success 스칼라 미구속 → 정리 1(vii) 미방출; §3 'two studies' 자기지칭 이원화). 1차 출력이 토큰 한도 초과로 유실되어 압축 재출력.
- Reviewer C(methodology): Major 0, Minor 4행(고유 3건: 시드 전개·모델 한도 재구성성, 무크레딧 진단 A0 한정 대 16셀 보편 결론, 'Table 3 reports schedules' 오기술).
- 운영 검증자: 15/15 준수, 실질 결함 0.

## 4. 판정 (독립 판정관)

- 비-Accept 13건 전량 **valid, 전부 Minor**. 환각 0건(라운드 3의 '1.5106' 유형 재발 없음), 반박 0건, 루브릭 오적용 0건.
- 핵심 유지: B-6(P7 대 (vii))은 "인쇄 P7이 success 이벤트 자체의 스칼라를 고정하는 절이 없음"을 정독으로 확인(그림 2(a)는 순수 상태도, 𝒫는 타입·범위 검사만, ρ7 자체가 불일치 스칼라의 합법성을 입증) — refute 실패로 valid.
- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: **Minor** / **ROUND_PASS: yes**.

## 5. 전략 결정

라운드 4 통과. 다만 13건의 valid Minor 중 §1 보편 주장(3인 공통)과 P7 결합 간극은 후속 라운드에서 Major 격상 위험이 실재하므로, **v5 1회 수정**으로 전량 선제 해소한다(카운트 리셋 감수; v5가 8라운드 유지 대상). C-8(무크레딧 A0 한정)은 문구 스코핑이 아니라 **실측 완결**로 봉쇄: A1/F0/F1 무크레딧 진단 3건을 사전 계획 커밋 후 순차 실행 중(1차 시도는 실행 중 루트 파일 편집이 소스 감시를 트립해 INTEGRITY 거부 — 계획 수정 1로 기록, v2로 재실행). v5 반영 목록: §1 "1-GiB confirmatory" 한정어, P7 success 스칼라 구속절(ρ1–ρ7 비잉여성 보존 확인), §8 서수 재정렬, Xen grant tables 행+인용, 절대 처리량 앵커(0.54–0.57/2.37–3.14 GiB/s 대 0.44–0.51/1.23–1.92), Table 2 Streams 스코프, §6.1 추적성 확장(시드 전개·스케줄·모델 전이계), §6.3 한도 인쇄 포인터, 'Table 3' 문구 정정, §3 자기지칭 통일, 무크레딧 4캠페인 보편 실측 문장.
