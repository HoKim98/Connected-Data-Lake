# Round 002 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트: 0/8 (신규 동결 PDF, 이 라운드부터 카운트 시도).

## 1. 코딩 시간 원장

동결 시점까지 0 s; 판정 후 조치 단계에서 진단 모드 구현 135 s 발생 — 최종 원장은 §5 (합계 135 s / 3600 s).

## 2. 동결

- main.pdf SHA-256: `47ccace316548c57fccaca46ee468cedfe3069ed28d8a85136e9c47b44cd2855` (11페이지, overfull 0)
- 변경 요지(대 라운드1): 라운드1 valid 지적 전량 반영(결속 정리 신설, 반례어 인쇄, 용어 정의·통일, 판정 규칙 명문화, 범위 한정, placement 개명 등). 실험/증거 아카이브 불변(S2 인덱스 동일 ac90a676…def5cf).
- 백업: backups/round-002/.

## 3. 독립 심사

- 심사자 3인(A: systems, B: theory, C: methodology; 무기억, v2 PDF 단독) + 운영 검증자(저장소 접근) + 독립 판정자.
- 심사표 전문: `reports/round-002-reviews.md`. 운영 검증자: 10/10 준수, 추가로 유효 결함 2건 적발(1-GiB 하한 1.095 표기 vs 실측 1.094851 → 보수 표기 1.094로 정정; Table 2 "fabric:" 잔존 라벨 → cross-socket로 정정).

## 4. 판정

- 판정자 결과: 비-Accept 40건 중 **39 valid / 1 invalid**(C-M12 로드맵 — 루브릭이 명시 허용).
- **valid Major 2건**: (A-8) 채널 대조군에 강제된 credit 채널의 비용 무상계(최약 마진 5.68% 대비), (C-1) 제목 기판 무측정.
- **ROUND_PASS: no** — 연속 무수정 카운트 0/8 유지.
- 조치(v3):
  - A-8: `--channel-credits off` 진단 모드 구현(코딩 135 s) 후 동일 시드 짝지음 진단 캠페인으로 credit 규율 비용을 실측 — uncred/cred 처리량 비 gm: pipe FNV +0.8%/CRC +3.3%, TCP FNV −0.3%/CRC −1.4%(무크레딧이 오히려 느림) → 최약 마진 5.68%를 크게 하회. 본문 §6.2(설계 근거)와 §7.1(진단 수치)에 인쇄. 1차 진단(v1)은 실행 중 커밋으로 INCOMPLETE → 폐기·재실행(v3 아카이브 대체 예정).
  - C-1: 제목 방어 인쇄 강화 — 초록에 명명 근거("named for the fabric class whose specification publishes exactly these axioms"), §1 "the paper claims nothing about any device" 명시, §4.1 공리=설치 의무 구조로 재서술.
  - 그 외 valid Minor 전량 반영: Eligible 술어 인쇄, P1 request-event 정의, P6 접두사-안전 재서술, Thm1 항목화+증명 절별 대응, Prop1 반례어 목록화, Thm2 실현성 문단 재정초, Thm4 enabled-스코프 명시, 시드 4쌍 인쇄, 블록 회전 독립·타이 규칙, 스윕/그리드 블록 형상, 회수 임계(3/4), 로그비 결과 인쇄, 그리드 36평균 표(Table 6) 신설, grid point 용어 분리, 캡션 코인 재정의, Fbufs/IO-Lite 차별화 문단, 결론 레짐 한정, RDMA 전개, mediator 도입, M13 패딩, 활성화 서술 블록 범위 병기.

## 5. 코딩 시간 원장 (갱신)

| 세그먼트 | UTC 시작 | UTC 종료 | 경과 |
|---|---|---|---|
| S1: uncredited-channel 진단 모드 | 14:07:43Z | 14:09:58Z | 135 s |
| 합계 | | | **135 s / 3600 s** |

## 6. 사건 기록

- 14:2xZ 편집 스크립트의 자기-truncate 실수로 main.tex 0바이트화 → git(d44e82d)에서 즉시 복구, 이후 편집 전량 안전 패턴으로 재적용(데이터 손실 없음).
- 진단 캠페인 v1: 실행 중 저장소 커밋으로 무결성 INCOMPLETE → 폐기. v2: 래퍼 강제종료의 SIGPIPE 전파로 중단 → 폐기. v3: stdout 파일 직결·분리 실행으로 재기동.
