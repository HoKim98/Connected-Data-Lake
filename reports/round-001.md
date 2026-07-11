# Round 001 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트: 0/8 (이 라운드에서 PDF 최초 동결 예정).

## 1. 코딩 시간 원장 (상한 3600 s)

| 세그먼트 | UTC 시작 | UTC 종료 | 경과 |
|---|---|---|---|
| S1: primary v4 역할별 핀닝 + placement 계약 + 테스트 | 06:22:40Z | 06:29:55Z | 435 s |
| S2: provenance placement 행 기록 | 06:40:34Z | 06:41:46Z | 72 s |
| S3: auxiliary v14 (endpoint 1G, 밴드+기울기 기준) | 09:30:01Z | 09:34:51Z | 290 s |
| S4: auxiliary v15 (geometry 방향 스코프) | 10:58:13Z | 11:01:39Z | 206 s |
| 합계 | | | **1003 s / 3600 s** |

코드 외 작업(초기화, 제안서·논문 집필, 캠페인 실행·감시, 증거 검증)은 미계상.

## 2. 이번 라운드 수행 내역

- 이전 라운드 산출물 전면 폐기(round-000 커밋), MILESTONES.md 신규 작성.
- 제안서/Related-Works를 ePipe-over-CXL(다중-노드, 기판 공리 Ext/Vis/Atm/Iso)로 전면 개정.
- 사전 계획 동결: `contrib/cxl-experiments/config/epipe-primary-tpds-v4-plan.md` + v4 계약(placement 2종 내장).
- 확증 캠페인 4종(A0/A1/F0/F1) 실행: [진행 기록은 §3].
- 보조 캠페인(v13 rerun), capability 캠페인, bounded model: [진행 기록은 §3].
- 원고 초안 작성(main.tex), NOMENCLATURE.md 작성, PDF 동결: [§4].

## 3. 실험 실행 기록 (30분 점검 포함)

- 06:37Z dry(adjacent/fabric, 64M, integrity-only): 메커니즘 검증 통과. 개발 증거로만 보존, 추론 제외(사전 계획 선언).
- 06:42:53Z→07:04:18Z A0(adjacent,pair0) ELIGIBLE. 확증 4셀 전 블록 >1.
- 07:04:18Z→07:23:56Z A1(adjacent,pair1) ELIGIBLE. 동일.
- 07:23:56Z→07:44:56Z F0(fabric,pair0) ELIGIBLE. CRC32C/TCP 1.976 [1.894, 2.062].
- 07:44:56Z→08:05:53Z F1(fabric,pair1) ELIGIBLE. 16셀 부호-완전, 최약 블록 1.056816.
- 08:08:03Z→09:13:50Z auxiliary v13 재실행: 전 스윕 status=ok, 무결성 위반 0. 판정 12건 실패
  (64M 상단 endpoint의 환경 이동, 활성화 '단조 수렴' 조항의 과잉 엄격성, 16M 기하 envelope의
  작동점 불일치). futex census(0/0/0, lock 매치 0, 대조군 2/2/1)와 메모리 명제는 통과.
  → v14 계약 수정(endpoint 1G, 밴드+기울기 기준, 기하 1G)을 사전 기록 후 재실행 예정.
  v13r2 아카이브는 불변 보존·추론 제외.
- 09:13:50Z→09:20:54Z capability smoke(v1 인자): 기하 인자 누락으로 양성 케이스 즉시 거부 → 인자 보정.
- 09:28:18Z state-model: 관측 후 정확 한도 4모델 통과, 한도-1 12건 폐쇄 실패, 변이 4종 반례(별도 재실행으로 확보).
- 09:35:07Z→09:42:02Z capability smoke(v2 인자): 케이스 14/14 통과, 실행 중 루트 파일 쓰기로 transient 감시 1건 → 실행 중 쓰기 금지 규율 확립.
- 09:42:02Z→09:48:48Z capability final: **PASS** (양성 1 + 격리 음성 13, 무결성 전 항목 stable).
- 09:48:48Z→10:56:44Z auxiliary v14: 교차(1M/1G)·수렴·futex 통과, geometry 6셀(256-KiB 청크 深credit)만 실패 → 전송단위 상각 기제로 판독, v15 스코프 수정 사전 기록.
- 11:02:01Z→12:11:47Z auxiliary v15: **ELIGIBLE** — 전 단계 통과(게이트 24셀 [1.037, 2.249], 서술 6셀).
- 30분 점검 기록: 08:37/09:07/10:05(수동 검증 동반)/10:35(geometry 4/9)/11:32(size 1G)/12:02 — 데드락 없음.

## 4. PDF 동결

- main.pdf SHA-256: `abfcebf7fda8962bcd345929c5e221e19a729564e19f5a68a7e9fa3515f0331d` (10페이지, overfull 0, 미충전 값 0)
- S2 최상위 인덱스 SHA-256: `ac90a676755a004e677c39399d0493e911e573d7b515320a7d937b8812def5cf` (46개 추론 레코드 + 개발 증거 분류)
- 백업: backups/round-001/ (pdf, tex, bib, NOMENCLATURE, S2-INDEX, sha256)

## 5. 독립 심사 결과

- 심사자 3인(systems/theory/methodology 페르소나, 무기억, PDF 단독 입력, 요소별 판정; R1은 API 타임아웃으로 1회 재발사) + 독립 판정자 1인.
- 심사 표 전문: `reports/round-001-reviews.md`. 판정자 전문: 판정 테이블(각 비-Accept의 valid/invalid + 근거).
- 판정 결과: **valid Major Revision 7건 / valid Reject 0건 / ROUND_PASS: no** (연속 카운트 0/8 유지).
  - valid Major 사슬: '충분성 증명 부재'(§1 주장 vs §5 무정리) + Thm3 용어 미정의(lock/blocking)·credit 미모델·반례어 미제시.
  - invalid 처리(입증된 루브릭 오독): M49×2(실용성 실험 6기준을 '실험 조건 6개'로 오독; 본 논문엔 해당 실험 없음), M29 계열×2(칼럼 최대 너비를 전체 폭으로 오독), M45×1(ns/B 단위를 복합 개념으로 오독).
- 조치: 유효 지적 전량을 v2에 반영 — 결속 정리(Theorem 1) 신설로 충분성을 인쇄된 정리로 전환, 반례어 7종 전문 인쇄, blocking-transition set 정의·통일, application credit/live/coordination words 모델 정의, 유지 규칙·블록비 산식·슬로프 밴드 수치·그리드 36/24 선언, 1.06–1.22 정정, placement 명칭 fabric→cross-socket, ambient 정의, 크레딧 공정성 근거, NUMA/TCP 유효 버퍼 행, 반증 결과 표(Table 5), 기억-일관성 계보 행, 초록 재배열(기여 종결)·문장 분할, 경구체 완화, S1 호칭 통일, 차별화 문단 독립.

## 6. 마일스톤 전수 재검증

- 운영 검증자(저장소 접근): **12/12 준수** — PDF 무결성(SHA 일치), M33 용어집·범위, M47 의존성(dynstat+libc뿐), 코딩 원장(1003s), 사전 계획 선행 커밋(3건), ELIGIBLE 전건, S2 인덱스 무결성+표본 재계산, 수치 추적성 6종 재계산 일치, U4 제안서 동기화, U7 실 CXL 부재(18행 전수 분류), 백업, U1 브랜치.
- PDF 마일스톤(M1–M51)은 심사자 3인이 각자 전수 판정(§5 아카이브 참조); valid 위반은 §5의 조치 목록으로 해소.

## 7. 백업

- git 커밋: e2a85e7(제안서/계획), 69f2bc5·bace6e7(코드·원고), 41922b4(동결), ae332ae(라운드2 준비) 외.
- backups/round-001/: 동결 PDF(abfcebf7…f0331d) + tex/bib/용어집/S2-INDEX + sha256.

## 8. 라운드 종료 판정

- Round 001: **FAIL** (valid Major 7). 연속 무수정 카운트 0/8. v2 수정 후 round-002로 진행.
