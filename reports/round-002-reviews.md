# Round 002 — 심사표 아카이브 (동결 PDF 47ccace3…2855, 11p)

Accept 축약, 비-Accept 원문 보존. 운영 검증자: 10/10 준수 + 유효 결함 2건 발견(1-GiB 하한 1.095 표기는 실측 1.094851 하회 — 보수 표기는 1.094; Table 2 Placements 행 "fabric:" 잔존) — 작업본에 즉시 반영됨(v3).

## Reviewer A (systems)

Accept: 2,4,5,7,9,10,12,13 / M1,M2,M4,M6–M9,M11–M14,M16,M18–M24,M26–M33,M36–M38,M40–M51.

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1 | Minor | p.1;§4.1;T2 | M5/M39 | 제목 기판 무측정(spec 인용뿐). |
| 3 | Minor | §4.1;Abs | M5 | "supplies Ext/Vis/Atm at specification level" — 두-호스트 합성 유효성 무증명·무측정. |
| 6 | Minor | Thm4+§4.3;Thm1 | M5/M39 | Thm4 "without waiting" vs credit 지연(enabling 대기) 모순; census가 지연시간 미측정; Thm1 정의 재진술. |
| 8 | **Major** | §6.2;T2;T3 | 공정성 | 채널에 강제된 credit 채널; 무크레딧 대조 부재; 비용 상계 없음; 최약 마진 5.68%로 부호-완전성 위협. |
| 11 | Minor | §8;T5 | 차별화 | Fbufs/IO-Lite(정지 페이로드 직계 조상) 델타가 표 한 줄에 매몰. |
| 14 | Minor | Fig4/T3 캡션 | M35 | 캡션이 코인(guest condition/block/campaign) 미재정의, T3의 FNV/CRC 미전개. |
| 15 | Minor | Thm1;Prop1;PTC | M15/M34 | Thm1 100+단어 7절; Prop1 정의 10개 콤마 체인; "primary transfer class" 미정의. |
| M3 | Minor | T2;§7.1;§4.1 | M3 | 무기기 공격에 대한 인쇄 방어가 spec 인용+2점 외삽뿐. |
| M5 | Minor | §4.1 | M5 | spec-level 공급 주장 무증명. |
| M10 | Minor | T1/T4 셀 | M10 | 표 셀 서술문. |
| M15 | Minor | Thm1;Prop1 | M15 | 동일. |
| M17 | Minor | Abs;§9 말미 | M17 | "every byte pays for motion"; name/admit/release 삼련구. |
| M25 | Minor | T2 | M25 | pipe 버퍼 용량 미기재. |
| M34 | Minor | Abs/§7.2;§6.2 | M34 | primary transfer class·sign-complete 미정의. |
| M35 | Minor | Fig4/T3 캡션 | M35 | 동일. |
| M39 | Minor | §7.1 vs T3 | M39 | "not a measurable tax" vs 블록 −11.45%. |

## Reviewer B (theory)

Accept: 1,2,3,4,5,7,8,9,10,11,12,13,14 / M2–M4,M6–M9,M11–M14,M16–M22,M24–M32,M35–M38,M40–M51.

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 | Minor | P2;P6;P1;Thm2 | 정의 완결성 | (a) eligibility predicate 미인쇄→P2 검증 불가; (b) P6 "mandatory census" vs 접두사-폐쇄(ρ2–ρ5,ρ7에 census 無)→j=2 증인 붕괴(문언 독해 시); (c) "request event" 미정의; (d) Thm2 실현성 문단이 시뮬레이션 주장(정련 관계 부재). |
| 15 | Minor | Thm1;Prop1 | M15/M4 | 세미콜론 체인·역참조 과다. |
| M1 | Minor | P2 | M1 | 계약이 端到端 검증 불가. |
| M5 | Minor | Abs vs §5.3 | M5 | "non-entailment guarantees" vs 본문 "witnessed result". |
| M10 | Minor | T4 | M10 | 셀 서술문. |
| M15 | Minor | Thm1;Prop1 | M15 | 동일. |
| M23 | Minor | Eq5–Prop1 | M23 | 일독 정체. |
| M33 | Minor | P2;P1 | M33 | eligibility predicate·request event가 정의 어휘 밖. |
| M34 | Minor | §2.2;§4.2 | M34 | RDMA 본문 미전개; "the mediator" 무도입. |
| M39 | Minor | §7.1 vs T3 | M39 | "not a measurable tax" 동일. |

## Reviewer C (methodology)

Accept: 2,3,6,11,12,14,15 / M1–M11,M15–M26,M28–M33,M35–M42,M44–M51.

비-Accept:
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 1 | **Major** | p.1;§4.1;T2 | M5/M14 | 제목 기판의 측정 0건. |
| 4 | Minor | 불릿1–2 vs Thm1 | M37/M14 | binding theorem 이중 계상(불릿1과 불릿2). |
| 5 | Minor | §6.3;T4;§6.2 | 규칙 완결성 | 회수 허용치 미인쇄(99.99%<100% pass 근거); 스윕·그리드 유지 규칙 미인쇄. |
| 7 | Minor | §6.3;Fig4;§7.4;§6.1 | 재구성성 | 스윕 블록수·반복수, 그리드 반복수, 시드 값, 13케이스 목록, 모델 한도값 미인쇄. |
| 8 | Minor | §6.2;T2 | 대조 경쟁력 | 무제약 채널 기준 부재; pipe 용량 미기재. |
| 9 | Minor | §6.2 | 정확성 조건 | 블록 간 회전 독립·타이 규칙 미인쇄. |
| 10 | Minor | §6.3 vs §7.2 | 선택 보고 | log-ratio 결과 미보고; 36 평균 미제시(범위만); "24 cells"는 평균 수. |
| 13 | Minor | §9 | 균형 | 결론이 유리 결과만(레짐 한정성 누락). |
| M12 | Minor | §1 로드맵 | M12 | 로드맵=읽기 안내 주장. |
| M13 | Minor | §4.1 lead-in;차별화 캡슐 | M13 | 3문장 문단 2곳. |
| M14 | Minor | §6.3 vs §7.2 | M14 | means/cells 계수 불일치. |
| M27 | Minor | §6.2 vs §6.3 | M27 | "cell" 과적. |
| M34 | Minor | Abs | M34 | TCP 미전개; 명명이 CXL 전개보다 선행. |
| M43 | Minor | §6.3;Fig4;§7.4 | M43 | 위 재구성성 항목들. |
