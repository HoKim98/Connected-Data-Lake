# Round 017 — 심사표 아카이브 (동결 PDF 53bae83f…2d64, 12p; v10 유지)

운영 검증자: 7/7 준수, 실질 결함 0.

## Reviewer A (systems) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 10 Results | Minor | p.9 §7.1; p.7 §6.2/T2 | 추적성 | §7.1 "every staged byte now crosses the socket boundary twice more"가 인쇄 전제(§6.2 소비자-도메인 2복사 + T2 first-touch)로 도출 불가 — first-touch 하 소비자-로컬 스테이징이면 추가 횡단 0. **[내부 확인: 구현은 단일 프로세스 2스레드, 복사 1=producer→공유 윈도우, 복사 2=consumer→사설 — §6.2의 "in the consumer domain" 자체가 평가 시스템과 불일치(인쇄 허위, 정책 발동)]** |

## Reviewer B (theory) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 6 Theorems | Minor | p.3 식(2) | 구간 규약 | 폐구간 "]" 주장 — 라운드 12·14 바이트-반증 동일 환각 3차 재발 후보. |

## Reviewer C (methodology) — Major 0
| El | Verdict | Locator | Violated | Chain(요지) |
|---|---|---|---|---|
| 5 Rules | Minor | p.8 §6.3; p.10 T5 | 선언-보고 형식 | 크기별 0.1N 선언 대비 T5는 슬로프+최대-스트림 비 요약형만 보고. **[내부 확인: 기계 게이트 자체가 슬로프+최대-비 형식 — 크기별 0.1N 문자 선언은 1 MiB 절대 RSS/N≈11.6과도 상충하는 잠재 허위, 정책 발동]** |
| 9 Stats | Minor | p.8 §6.3; p.9 §7.2 | 완결성 | 슬로프 통계의 spread·피차분 양 미정의(라운드 13 동일 사안 재발). |
