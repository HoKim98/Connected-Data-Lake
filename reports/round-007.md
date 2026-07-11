# Round 007 — ePipe over CXL (IEEE TPDS)

날짜: 2026-07-18 (UTC). 연속 무수정 카운트: 목표 **2/8** (동일 SHA 유지).

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s**.

## 2. 동결 (무수정 유지)

- main.pdf SHA-256: `f602ac33789a50f09ca4164f2ee7e998eecbdb398f1db10d0151b8906d4b09b5` — v6와 byte-identical (backups/round-006/과 동일 파일 복사, paper/ 무변경).
- 보류 중 valid Minor(기록 유지, 수정 안 함): T6 캡션 H3 재정의, P3 외연 모호성, "reuse-identity" 명칭 단발.

## 3. 독립 심사

- 운영 검증자: 8/8 준수(동결 사슬 007=006=paper/, 무드리프트, 아카이브 무결성, 보류 Minor 원형), 실질 결함 0.
- Reviewer A(systems): Major 0, Minor 2행(보류 중 H3 캡션 재발견 + 신규 Fig.2(a) "ack" 캡션 주해 부재).
- Reviewer B(theory): **Major 1** — 정리 2 증명 스텝 "Membership in L_ctr is a property of the observed word alone" 반박: P2의 Eligible(Ĉ,G,𝒢)는 단어-외부 설치 상태 의존(G·𝒢 운반 이벤트 부재; originate≺fetch≺capture≺reserve≺admit 단어가 설치에 따라 소속 상이, 관측은 동일).
- Reviewer C(methodology): Major 0, Minor 1행 — 2^-11의 널 지칭 오기(회전 교환가능성은 설계상 자명 참; 정확 확률은 조건 재라벨 불변 sharp null 요구).
- 심사표 원본: reports/round-007-reviews.md.

## 4. 판정 (독립 판정관)

- **ROUND_PASS: no.** VALID_MAJOR_OR_REJECT_COUNT: **1** / LOWEST_VALID_LEVEL: **Major**. 유효 3건(Major 1 + Minor 2), 무효 0.
- B-6 Major 유지 근거: 알파벳 (5)에서 g는 take/resolve만 운반; 관측 맵은 설치 상태 무운반; 자체 prefix-closure 문장("values already fixed within its prefix")도 P2에 의해 반증; §6.3 거부 행렬이 '교란된 설치 하의 실행'을 스스로 상정 — 명명 정리의 증명이 인쇄로 붕괴.
- 연속 무수정 카운트 **리셋** (1/8 → 0).

## 5. 조치 (v7)

Major 1건 + Minor 2건 + 보류 Minor 3건 전량 해소:
- **정리 2 상대화**: 진술 "Under a fixed installation, membership …", 증명 "property of the observed word and the fixed installation, whose grants (q,J,W) and geometry (q,u₀,K,S) name no domain either …"; 식 (6) 직후 installation 색인 문장 신설(P2·P3가 설치를 평가; 계약은 설치로 색인, coin 'installation' NOMENCLATURE 등재); prefix-closure 문장에 "or by the installation" 보강.
- **널 지칭 정정**: §6.2 "Under the sharp null that condition labels do not affect block outcomes, the independently drawn per-block rotations make each retained block's sign symmetric and independent, so … 2^-11"; §7.1 "declared sharp null"; coin 'sharp null' 등재.
- **캡션**: Fig.2(a)에 "ack acknowledges the reserved pair", T6에 "H3: S1's page-stability invariant (Section 3)".
- **보류 Minor 청산**: P3 "the word's sole resolution, and it is authorized by c and g"(외연 확정); §7.4 "every model runs at reuse generation two"(전 모델 세대 2 — 아카이브 전 행 확인, 명칭 드리프트 소멸).
- 조판: URL 4건(faasm/capsicum/capvms/iolite — 게재 논문) 정리 + 문장 압축으로 12쪽·overfull 0 유지. 제안서 동기화(정리 1[제안서 번호] 상대화, 널 문장, P3, 기여문 설치 한정).
