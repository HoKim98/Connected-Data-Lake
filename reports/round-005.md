# Round 005 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트 목표: 이 동결본(v5)으로 1/8 시작.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**. 무크레딧 진단 3건은 기존 바이너리·기존 플래그 재사용(코드 무변경); 계획 문서·원고·색인 편집은 비계상 대상.

## 2. 동결

- main.pdf SHA-256: `9868dc4ab528cc066399dabb72d6a3aa2cd7c2a1ac5e891b8d9390eda2ae8c50` (12페이지, overfull 0, 초록 296단어)
- 라운드 4 판정: ROUND_PASS(13건 전량 valid Minor, Major 0, 환각 0) — reports/round-004.md.
- v5 변경 요지(라운드 4 valid Minor 13건 전량 해소):
  - **§1 핵심 주장 한정**: "faster in every retained block of every 1-GiB confirmatory campaign at both placements" (A-3/A-M5/A-M14/C-10 해소).
  - **P7 강화**: "success follows exhaustion and every drain, carrying exhaustion's byte count and fold" — 정리 1(vii) 완전 방출; ρ1–ρ6는 success 이벤트 부재, ρ7의 z₀는 이미 exhaustion 값과 일치하므로 상대 비잉여성 보존 (B-6/B-M5 해소).
  - **무크레딧 진단 완결(실측)**: A1/F0/F1 진단 3건 추가(INTEGRITY_ELIGIBLE; 계획 문서·수정 1 사전 커밋). §6.2 "accompanies every campaign"; §7.1: 셀 gm 변화 −1.4%~+8.5%, 단일블록 −19.0%~+11.3%, **192/192 블록 비율 >1 (최소 1.0745)** — 16셀 보편이 추론이 아닌 실측 (C-8 해소). 스케줄 SHA가 크레딧 캠페인과 동일(같은 시드→같은 스케줄 증명).
  - **절대 처리량 앵커**: guest 0.54–0.57(FNV)/2.37–3.14(CRC32C) GiB/s 대 채널 0.44–0.51/1.23–1.92 (A-M1 해소).
  - **§8 경계 서수 정정**(First–Fourth) + **Xen grant tables** 계보 행·인용 추가 (A-15/A-11 해소).
  - **Table 2 Streams 스코프**(primary/auxiliary 구분), **§6.1 추적성 확장**(시드 전개·스케줄·모델 전이계 명시), **§6.3 한도 인쇄 포인터**, **"Table 3" 문구 정정**, **§3 자기지칭 통일**("S1 and this paper") (A-M14부차/C-7/C-10부차/B-M24 해소).
  - S2 재색인: 신규 진단 3건 18행 + 완결 계획 문서 행 추가, A1 1차 시도 dev-excluded 기재; 새 다이제스트 `a23da3a4f187fd40419e5d855ea48b878107a5efe4008458d11983c092964491` §6.1 인쇄.
- 제안서 동기화(U4): §1급 한정 문구는 제안서 §7이 원래 4캠페인 스코프로 서술되어 무변경; P7 강화절, 무크레딧 4캠페인 실측(192/192, 1.0745), 절대 앵커 반영. Related-Works.md에 Xen 계보 추가.
- 실행 사고 1건: 1차 A1 진단이 실행 중 루트 파일 편집(제안서 동기화)로 소스-조상 감시 트립 → INTEGRITY 거부. 계획 수정 1로 기록, v2 재실행으로 해소. 재발 방지: 캠페인 실행 창에는 루트·소스 쓰기 전면 금지(paper/·reports/·target/만).

## 3. 독립 심사

- 운영 검증자: **15/15 준수, 실질 결함 0.** 핵심 재계산 — 192/192 블록 >1(전역 최소 실측 1.074480), 셀 GM 변화 −1.393%…+8.543%, 단일블록 −18.985%…+11.242%, 스케줄 SHA 짝지음 완전 일치(pair0=4c4aeaa3…, pair1=d17bfb0b…), 절대 앵커 재계산 브래킷 일치, ρ1–ρ6 success 이벤트 부재·ρ7 z₀ 강화절 충족 확인, S2 다이제스트·저자 블록·U7(위반 0)·U4 동기화 전부 확인.
- 부기(결함 아님): 인쇄 수치는 표기 정밀도의 최근접 반올림(1.074480→1.0745, +8.543→+8.5, 3.1434→3.14, 1.2268→1.23). 보수 방향 표기가 아니라는 참고만 남김 — PDF 단독 심사로는 관측 불가, 아카이브 대조로만 식별되는 표기 관례 사안.
- Reviewer C(methodology): Major 0, Minor 3 — (5) T5 캡션 "declared 0.1 bound" 중 슬로프 형태가 §6.3에 그 형태로 미선언(캡션 진실성), (7) 거주성 3개 크기·경합 대조 구성·그리드 extent 미인쇄, (9) 슬로프 추정량 집계·로그 밑 미인쇄.
- Reviewer A(systems): Major 0, Minor 3 — (7) 그리드 extent 미인쇄(T2가 §6.3 선언을 약속), (14) Fig. 1 본문 미인용(고아 플로트), (M25) T2 메모리 단위 모순(57,259,236 kB 총량 대 노드 "23.7/32.2 GB" 합).
- Reviewer B(theory): **Major 1** + Minor 3 — (6, Major) 인쇄 술어에 "exhaustion 이후 publication 금지" 절 부재: π1≺pub(d0)≺drain≺exhaust≺pub(d1)≺drain≺success 단어가 at-event 독해로는 P1–P7 충족·정리 1(vii) 위반(성공이 전체 단어 fold가 아닌 F(b0) 운반), whole-word 독해로는 P7의 prefix-closure 파괴; 부수: P4 문자 독해("after which only adoption, read, release, or recycle … may follow")가 §4.4("no retry admission or second terminal") 및 ρ7의 success 후 complete와 모순 → Prop 1 j=7 "나머지 여섯 충족" 진술 훼손. (M1/M3/M5) 동일 사슬 파생.

## 4. 판정 (독립 판정관)

- **ROUND_PASS: no.** VALID_MAJOR_OR_REJECT_COUNT: **1** / LOWEST_VALID_LEVEL: **Major**.
- B-6 Major **유지**: 판정관 정독 결과 (a) P1–P7 어느 절도 exhaust와 success 사이의 신규 발행을 금지하지 않음(P4는 terminal 이후만 관장, exhaust는 terminal 아님; P5는 슬롯별; P7 레지스트리 절은 태그 ι 관할), (b) at-event 독해에서는 구성 단어가 L_ctr에 속하며 (vii) 반증, whole-word 독해에서는 P7의 prefix-closure 붕괴 — 두 독해 모두에서 중심 주장(정리 1(vii)/prefix-closed 주장)이 인쇄만으로 미지지, (c) P4 문자 독해가 ρ7의 complete·P7의 quiesce와 모순되어 Prop 1 종결문 반박. 라운드 4의 P7 값-결합 간극(1절 추가 수정형)과 달리 어느 독해로도 중심 주장이 무너지므로 Major.
- 그 외 9건(A: 그리드 extent/Fig.1 미인용/메모리 단위; C: T5 슬로프 선언 형태/거주성·경합·extent 재구성성/추정량·로그 밑) 전부 valid Minor.
- 무효 0건.

## 5. 조치 (v6)

Major 1건과 valid Minor 9건 전량을 v6에서 해소:
- **P7**: "no publication of $u$ follows its exhaustion" 절 추가(부정형 — exhaust 부재 트레이스에서 존재 함의 논쟁 차단). at-event/whole-word 독해 일치, (vii) 방출 복원.
- **P4**: "afterwards no retry admission or second terminal follows, and later events of $u$ only adopt, read, release, or recycle earlier publications, complete, or quiesce" — §4.4와 정합, ρ7의 complete·P7의 quiesce 허용, ρ4 단독 파괴 보존.
- **Prefix-closure 방출문** 신설(식 (6) 직후): 각 절이 선행자 순서·prefix 내 고정값만 요구, $B_u$는 발행-종결성으로 exhaust 시점 고정 → 각 $P_j$·$\mathcal L_{\mathrm{ctr}}$ prefix-closed.
- Minor 9건: 거주성 3크기(1 MiB/64 MiB/1 GiB)+슬로프·비율 보고형 0.1 선언(T5 캡션 진실성 복원), 경합 대조 구성(상호배제 워드 1개·행위자 2), 그리드 extent(64-MiB), 슬로프 추정량(퍼-크기 중앙값 스프레드/크기 스팬)+자연로그 밑, Fig. 1 본문 인용, 메모리 단위 정정(54.6 GiB 총량, 노드 23.1/31.5 GiB — numactl MiB 원값 23,673/32,243 확인), §7.2 문구 정렬.
- 조판: bbl 증가로 인한 \balance 최종쪽 vbox 잔여를 해소하기 위해 \balance 제거(자연 채움; 마지막 쪽이 사실상 만재), Table 6 arraystretch 0.97→0.94(시각 무감지), 게재본 URL 2건(farm/doublefetch) 정리 — **12쪽, overfull 0**.
- 제안서 동기화: P4/P7/거주성/그리드/슬로프 추정량 + **잔존 구버전 기준 정정**(스윕 상단 endpoint "64 MiB"→"1 GiB", 그리드 "1 GiB에서 셀 평균"→v15 기준) — U4 위반 잠재 1건 발견·해소.
