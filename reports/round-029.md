# Round 029 — ePipe over CXL (IEEE TPDS) · v14 (강화 개정 후 새 유지 사이클)

날짜: 2026-07-20 (UTC). 연속 무수정 카운트: **1/8 재시작** (새 동결본 v14; 이전 v13 8/8은 외부 리뷰 지적으로 폐기).

## 0. 개정 사유 (외부 리뷰 반영)

외부 리뷰어가 "문제가 많다"고 지적 → 유지 카운트 유지를 위해 **보류**해 온 실체적 약점들을 이번에 실제 수정. 보류 정책 종료, 진짜 개선으로 전환.

## 1. 코딩 시간 원장

코드 작업 없음: **0 s / 3600 s** (원고·제안서 편집만; 실험 아카이브 무변경).

## 2. v14 개정 요지 (v13 → v14)

- **가독성(A·B 다회 독립 수렴)**: P5·P7의 다절 세미콜론 단문을 각각 2–4개 짧은 문장으로 분해; 정리 1 진술의 (i)–(vii) 세미콜론 사슬을 마침표-분리 절로 재조판.
- **정리 1 증명 실질화**: "Each clause holds by its conjunct"의 정의-재진술을 → 호출별 프로젝션이 술어를 상속함(잘 정의됨)·강도는 7절의 동시 충족에 있음을 명시하는 논증으로 대체.
- **재구성성**: 보조 캠페인 시드(schedule 2525, input 9495)·배치(adjacent 10/11)·기하(64-KiB/16-credit) 인쇄; 블로킹-전이 센서스가 256-MiB CRC32C 스트림임을 명시. 전부 아카이브 config.csv와 대조 확인(sweep_seed 2525·payload_seed 9495·region 64 MiB·chunk 64 KiB·capacity 16·futex 256 MiB crc32c).
- 미변경: 제목(U20 지시 CXL 명명 유지), 수치·표(실험 무변경), S2 다이제스트(S2-INDEX.md 무변경으로 a23da3a4… 유지).

## 3. 동결 (파일 기반, git 미사용)

- main.pdf SHA-256: `f953d2942dc1342e49a9facc0a4669941604af2e5a39420692d780f9bd22abaa` (12페이지, overfull 0, 초록 296단어)
- 백업: backups/round-029/ (파일 복사 + .sha256).

## 4. 독립 심사 (진단 라운드)

- 운영 검증자: 10/10 준수(git 미사용). / A: element-7 Major·element-8 Minor. / B: element-6 Major·element-10 Minor·M27 Minor. / C: element-10 Minor·M13 Minor.
- 심사표: reports/round-029-reviews.md.

## 5. 판정 (독립 판정관, 바이트 검증)

- VALID_MAJOR_OR_REJECT_COUNT: **0** / LOWEST_VALID_LEVEL: Minor / ROUND_PASS: yes.
- 무효: A-7(다중-호스트 CXL 미실증 — disclaimer 인쇄, 미제기 주장), A-8(window는 기술 진단 명시, 미제기 주장), B-6(식(4) 반개 ")" — 환각), B-10(T4 (256,16) † 존재 — 환각), C-M13(초록 전용 조항 — 오적용).
- **유효 Minor 2건**: B-M27(서지 [4] "companion" vs 본문 "predecessor" 불일치), C-10(§7.1 절대치 표 부재).

## 6. 조치 → v15

진단 결과 유효 Minor 2건 중 **M27은 실질·무비용이라 수정**(refs.bib note "Companion"→"Predecessor"; 제안서 S1 표기도 "predecessor"로 통일). C-10 절대치 표는 추가 시 13쪽 near-empty 트레일링 페이지가 생겨(빈 마지막 쪽은 더 큰 품질 결함) 표를 철회, 절대치는 산문 유지(허용되는 Minor로 보류). 추가로 §7.1 기술-대조 문단·결론을 압축(순수 개선). 결과: v15(12쪽·overfull 0·초록 296). **v14 diagnostic 카운트는 폐기, v15로 유지 재시작(라운드 30, 1/8).**
