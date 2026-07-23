# Round 07 PDF-only Independent Adjudication

## 판정 범위와 무결성

- 판정 입력은 main.pdf, reports/frozen-pdf.sha256, reports/round-07-reviewer-a.md, reports/round-07-reviewer-b.md 네 파일로 제한했다.
- main.pdf를 새로 계산한 SHA-256은 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이다.
- reports/frozen-pdf.sha256의 고정값도 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이므로 정확히 일치한다.
- 고정 PDF는 8쪽이다. 이번 round를 위해 1–8쪽을 새로 렌더링하고 본문, 그림, 표, 캡션, 각주 및 참고문헌을 모두 판독했다.
- 판정은 PDF에 보이는 내용만으로 수행했다. 보충자료의 실제 접근 가능성을 추정하지 않았고, PDF 밖의 출처를 검색하거나 사용하지 않았다.

## 8쪽 신규 전면 판독 기록

| 쪽 | 이번 판독에서 확인한 핵심 근거 |
|---:|---|
| 1 | 제목과 저자 정보는 정상 렌더링된다. 초록은 두 선행 연구의 독립성, shared instance 부재, network/storage completeness fields, 보충자료를 한꺼번에 담아 매우 조밀하다. 하단 funding note에는 IITP(Institute, government(Ministry, Resources(MOTIR처럼 괄호 앞 공백이 빠진 문자열이 실제로 보인다. |
| 2 | 본 연구는 구현·benchmark가 아닌 bounded record comparison이며 두 binary question과 exact co-referenced falsifier를 제시한다. 세 contribution bullet은 기존 B1–B3 결과 보존, 미보고 관계, roadmap 연결을 구분한다. 이름이 명시된 supplement가 public-interface inventory, producer/consumer fields, exact locators, per-file SHA-256을 담는다고 설명하지만 URL/DOI는 보이지 않는다. |
| 3 | Figure 1은 solid source relations와 dashed unreported cross-paper relations를 구분하고 캡션에서 integrated invocation을 주장하지 않는다고 한정한다. “Group B total; boundary unstated” 문구는 명시적 경고이지만 gateway–client 영역 가까이에 놓여 공간적 오독 여지가 있다. Table I은 열과 행이 record 중심인데 caption은 endpoints라고 부른다. Related Work는 세 evidence theme을 inclusion 기준으로 제시하고 interface-only papers를 제외한다. |
| 4 | Related Work는 각 시스템을 본문에서 설명하지만 exhaustive/systematic search protocol은 제시하지 않는다. Source Record는 두 focal publication의 구체 section/figure, 검색어, full-text/visual search, 두 pass, public-interface identity tracing, exact-locator falsifier를 제시한다. 18 public-interface files와 digest를 말하지만 외부 persistent locator는 없다. Complete network/storage predicates와 “not reported”의 corpus 한정을 명시한다. |
| 5 | Table II는 execution placement, network observation, data-placement record, retained boundary로 비교 축을 나누지만 “Closest”의 ranking rule은 없고 여러 시스템을 한 행에 묶어 일부 cell이 union summary처럼 읽힌다. 본문은 shared operational instance를 가정하지 않고 네 storage elements의 위치가 같을 필요가 없다고 재확인한다. Table II caption과 cells은 작은 글씨와 많은 줄바꿈으로 조밀하다. |
| 6 | Table III은 선행 환경을 재실험하지 않고 재현하며 100 trials와 95% CI를 포함한다. 4 nodes × 6 drives × 5.8 TB는 139.2 TB인데 같은 행에는 154-TB Ceph cluster가 있어 raw/binary/decimal 기준 설명이 빠져 있다. 본문은 configured replicas와 actual supplying set을 구분하고, comparator들을 relation의 기존 사례로만 사용한다. Table III은 읽을 수 있으나 매우 조밀하다. |
| 7 | Table IV의 두 readiness cell은 “about 110 s for 500”, “about 67 s for 500”이라 적어 cell 자체에는 500의 entity가 없다. 주변 본문에는 각각 allocation과 synchronization configuration임이 설명된다. Table V는 eligible storage host group과 미보고 actual supplier record를 분리한다. Discussion은 두 결과의 독립성, shared instance 비가정, internal telemetry 제외, logical flow와 counter boundary의 차이를 반복한다. |
| 8 | 결론은 declared corpus/public record에만 결과를 한정하고 implementation/internal telemetry 부재로 확대하지 않는다. 참고문헌은 모든 named system을 번호로 연결하지만 일부는 direct URL이 있고 일부는 conventional metadata만 있어 persistent-identifier 형식이 균일하지 않다. |

## 독립 판정 기준

- **Valid**: finding의 핵심 관찰과 개선 필요성이 PDF에서 직접 확인된다. Reviewer의 원 severity는 별도로 재판정한다.
- **Partly Valid**: 국소적인 명료성·추적성·재현성 문제는 남지만 finding의 전제, 범위, 인과 또는 치명도 일부가 PDF의 명시적 한정과 근거로 축소된다.
- **Invalid**: 핵심 전제가 PDF와 모순되거나 논문이 명시적으로 수행하지 않는 별도 연구 설계를 필수조건으로 바꾼다.
- **Surviving severity**는 고정 PDF의 핵심 record-gap 결론을 뒤집거나 검증을 실질적으로 막을 때만 Major/Reject로 둔다. 국소적 copy-editing, 표 가독성, 문헌선정 표현, locator, recall/control 보강은 Minor로 판정한다.

## 모든 non-Accept finding 독립 매핑

### Reviewer A

| Finding | 독립 판정 | Surviving severity | PDF-only 판정 이유 |
|---|---|---|---|
| V1 | Valid | Minor | p.1 초록은 굵은 글씨의 긴 단락이 왼쪽 열 대부분과 오른쪽 열 상단까지 이어져 prior result, 새 분석, 새 finding의 시각적 계층이 약하다. 내용은 식별 가능하므로 표현상 Minor이다. |
| V2 | Valid | Minor | funding note에서 IITP(Institute, government(Ministry, Resources(MOTIR 등 괄호 앞 공백 누락을 직접 확인했다. 국소 copy-editing 결함이다. |
| V3 | Partly Valid | Minor | “Group B total”이 gateway–client 쪽과 가까워 공간적 연상을 만들 여지는 있다. 그러나 같은 label이 “boundary unstated”를 명시하고 caption도 logical arrow와 metric boundary를 분리하므로 잘못된 relation을 실제로 주장한다는 해석은 성립하지 않는다. |
| V4 | Valid | Minor | Table I caption은 endpoints라고 하지만 행과 열은 readiness, measurements, cross-paper comparison을 포함한 records를 다룬다. Record-oriented caption으로 고치는 것이 정확하다. |
| V5 | Valid | Minor | Table II와 III은 다행 caption과 작은 wrapped cells로 본문보다 scanning 부담이 크다. clipping이나 해독 불능은 아니므로 layout/readability Minor이다. |
| V6 | Partly Valid | Minor | PDF는 supplement의 고유 제목, 내용, 18 files, per-file SHA-256을 반복해 명시하므로 core evidence가 완전히 “absent”하다는 표현은 과하다. 다만 detached PDF에서 직접 해석 가능한 URL/DOI/repository identifier가 없어 persistent resolution은 개선해야 한다. |
| V7 | Partly Valid | Minor | p.4는 구체 검색어, final-publication locations, full-text와 visuals, context reading, identity tracing, 두 negative passes, exact falsifier를 제공한다. 따라서 recall이 단순 asserted라는 평가는 과하다. Query log, synonym expansion, seeded-positive/recall check가 보이지 않는 부분은 Minor 재현성 한계로 남는다. |
| V8 | Valid | Minor | Table III의 4 × 6 × 5.8 TB는 139.2 TB인데 154-TB cluster와 함께 적혀 있다. TB/TiB 또는 raw/usable 기준을 명시하지 않아 실제 unit-basis ambiguity가 있다. 핵심 documentary finding과 독립적인 표 설명 문제이다. |
| V9 | Valid | Minor | Table IV cell의 “for 500”은 entity를 직접 적지 않는다. 주변 본문에서 500 allocations와 500 synchronization configurations임을 복원할 수 있으므로 모호성은 국소적이다. |

### Reviewer B

| Finding | 독립 판정 | Surviving severity | PDF-only 판정 이유 |
|---|---|---|---|
| R7-A | Valid | Minor | Section III은 세 inclusion theme을 주지만 database, query, date, candidate/screening counts 또는 “Closest” ranking rule을 제공하지 않는다. 따라서 superlative와 선택 과정은 재현 가능하지 않다. 그러나 관련 시스템은 focal 두-paper corpus의 negative result가 아니라 기술적 precedent와 novelty exclusion을 경계 짓는 보조 비교이므로 Major가 아니다. “Selected examples”로 낮추거나 protocol을 추가하면 해결된다. |
| R7-B | Partly Valid | Minor | Interface-only papers를 제외하는 규칙이 desired evidence의 존재를 기준으로 삼는 것은 맞다. 다만 논문은 evidence-gap prevalence, uniqueness 또는 common-practice rate를 추정하지 않고, 이미 존재하는 positive evidence forms를 보여 주기 위해 관련 시스템을 선택한다. 따라서 selection이 focal gap을 만들어 낸다는 failure chain은 성립하지 않으며 대표성 오독을 막는 scope 문구만 보강하면 된다. |
| R7-C | Partly Valid | Minor | Focal papers의 exact completeness predicate를 comparator 전체에 적용하지 않은 것은 사실이다. 그러나 Table II는 각 comparator가 focal five-field schema를 모두 충족한다고 주장하지 않고, 특정 relation/mechanism이 이미 존재하는 example임을 보인다. 동일 predicate를 강제하는 counterexample은 비교 목적을 바꾼다. 다만 per-claim exact section/page locator가 없어 positive precedent의 추적성은 Minor로 남는다. |
| R7-D | Partly Valid | Minor | Section III 본문은 여러 시스템을 개별 설명하고 Table II의 일부 semicolon-separated cells은 system 순서에 대응한다. 따라서 attribution이 전부 사라진 것은 아니다. 그럼에도 특히 RackBlox; Scalio; Wang et al. 같은 grouped row는 network/storage/device/cache/queue/drive 표현이 union인지 각 system 공통인지 불분명하다. 행 분리와 typed definitions가 필요한 Minor table-design 문제이다. |
| R7-E | Partly Valid | Minor | 동일 저자들이 자신들의 두 선행 publication을 audit하며 independent coder, disagreement report, preregistration을 보고하지 않는 것은 실제 control limitation이다. 그러나 질문이 post hoc라는 사실만으로 탐색적 documentary analysis가 무효가 되지는 않는다. 두 pass, 객관적 completeness fields, 구체 source locations, any-exact-locator falsifier와 bounded “not reported” 문구가 있어 Major 수준의 미검증 self-claim은 아니다. |
| R7-F | Partly Valid | Minor | evidence-audit 방법 계보, baseline 또는 held-out application이 없어 방법적 novelty를 독립 검증하지 못한 부분은 맞다. 반면 PDF는 contribution을 “bounded decomposition”이라고 부르고 새 mechanism, benchmark, integrated pipeline을 명시적으로 부인한다. Roadmap 문장도 성능 개선 효과가 아니라 다음 평가가 기록해야 할 evidence fields를 뜻한다. 별도 case study를 필수로 요구하는 Major failure chain은 과하며 position/requirements-analysis framing 보강만 남는다. |
| R7-G | Partly Valid | Minor | V6와 같은 사안이다. Named supplement, inventory 종류, 18-file corpus, exact locators와 digests가 선언되어 artifact의 성격은 식별된다. PDF 내 persistent external locator가 없는 점은 실제 한계지만, PDF-only로 accompanying supplement의 부재나 접근 실패를 입증할 수 없어 Major로 볼 수 없다. |
| R7-H | Partly Valid | Minor | 검색은 word list만이 아니라 full-text, visuals, context reading, producer/consumer identity tracing과 두 pass를 포함하므로 raster 관계나 alias가 필연적으로 누락된다는 counterexample은 확정적이지 않다. OCR/query syntax, synonym expansion, seeded-positive sensitivity와 독립 recall test가 보고되지 않은 점은 Minor 재현성 한계이다. |
| R7-I | Partly Valid | Minor | PDF는 public/private boundary, non-implementation inference, no shared instance, abstraction별 차이를 여러 곳에서 제한하지만 structured threats-to-validity section에서 literature-selection, same-author coding, grouped attribution, unresolved locator를 한데 논의하지는 않는다. R7-A–R7-E의 모든 강한 인과는 성립하지 않으나 살아남은 selection/control/locator 한계를 명시할 필요는 있다. |
| R7-J | Valid | Minor | Table II의 “already established”와 “novelty excluded”는 broad evaluative shorthand이고 grouped cells에 exact page/section locator가 없다. References도 direct URLs 제공이 균일하지 않다. Conventional citations로 시스템 식별은 가능하므로 verification/readability Minor이다. |

## Post-adjudication 51항목 전체

아래 표는 두 reviewer의 각 번호에 연결된 finding을 위 독립 판정으로 필터링한 뒤 남는 최악 severity를 표시한다.

| # | 사후 판정 | 살아남은 finding |
|---:|---|---|
| 1 | Accept | — |
| 2 | Accept | — |
| 3 | Accept | — |
| 4 | Minor | R7-A, R7-B |
| 5 | Minor | V1 |
| 6 | Accept | — |
| 7 | Minor | V2, R7-E |
| 8 | Minor | R7-F |
| 9 | Minor | R7-B, R7-F |
| 10 | Accept | — |
| 11 | Accept | — |
| 12 | Minor | R7-E |
| 13 | Accept | — |
| 14 | Minor | R7-A |
| 15 | Minor | R7-A |
| 16 | Minor | V3, R7-A |
| 17 | Minor | R7-A |
| 18 | Minor | R7-B |
| 19 | Minor | V4, R7-B |
| 20 | Minor | R7-B |
| 21 | Minor | R7-C |
| 22 | Minor | V5, R7-C |
| 23 | Minor | R7-D |
| 24 | Minor | R7-D |
| 25 | Minor | V6, R7-D |
| 26 | Minor | V7, R7-D |
| 27 | Minor | R7-C, R7-D |
| 28 | Minor | R7-D |
| 29 | Accept | — |
| 30 | Minor | V8 |
| 31 | Minor | V5, R7-E |
| 32 | Minor | R7-E |
| 33 | Minor | R7-G |
| 34 | Minor | R7-H |
| 35 | Minor | V9, R7-E, R7-H |
| 36 | Accept | — |
| 37 | Accept | — |
| 38 | Minor | R7-C, R7-G |
| 39 | Minor | R7-F |
| 40 | Minor | R7-F |
| 41 | Minor | R7-I |
| 42 | Minor | R7-I |
| 43 | Minor | R7-I |
| 44 | Accept | — |
| 45 | Minor | R7-J |
| 46 | Accept | — |
| 47 | Minor | R7-J |
| 48 | Accept | — |
| 49 | Minor | R7-F |
| 50 | Minor | V2, V3, V4, V5, R7-J |
| 51 | Minor | V1, V5, R7-G |

집계: Accept 13, Minor 38, Major 0, Reject 0, 합계 51.

## Post-adjudication 12요소 전체

| 요소 | 사후 판정 | 살아남은 근거 |
|---|---|---|
| Title | Accept | 제목은 범위와 두 분리 축을 명확히 드러내며 priority claim을 하지 않는다. |
| Abstract | Minor | V1의 시각적 밀도와 R7-A/R7-B의 related-example scope 명료화 |
| Core claim | Minor | V6/V7 및 R7-E의 artifact locator, recall documentation, independent-control 한계 |
| Contributions | Minor | R7-F의 evidence-audit lineage와 position/requirements framing 보강 |
| Hypotheses/questions | Minor | R7-E의 post hoc·same-author control disclosure |
| Method/evidence design | Minor | V6/V7, R7-A–R7-C, R7-G/R7-H의 locator, selection, comparator traceability, recall 보강 |
| Controls/statistical judgment | Minor | V8의 capacity unit basis와 R7-E/R7-H의 independent/recall control |
| Results | Minor | V6, R7-C, R7-G의 artifact 및 positive-precedent locator 보강 |
| Related work | Minor | R7-A–R7-D의 “closest” protocol, positive-example scope, per-system attribution과 normalization |
| Conclusion | Minor | R7-F/R7-I의 roadmap 의미와 surviving threats 명시 |
| Format | Minor | V2–V5와 R7-J의 spacing, figure placement, caption semantics, table density |
| Readability | Minor | V1/V5/R7-J의 text density, grouped shorthand, exact-source traceability |

집계: Accept 1, Minor 11, Major 0, Reject 0, 합계 12.

## 최종 Round 07 판정

- **Valid findings:** V1, V2, V4, V5, V8, V9, R7-A, R7-J. 모두 surviving severity Minor이다.
- **Partly Valid findings:** V3, V6, V7, R7-B, R7-C, R7-D, R7-E, R7-F, R7-G, R7-H, R7-I. 모두 surviving severity Minor이다.
- **Invalid findings:** 없음.
- Valid 또는 Partly Valid로 살아남은 **Major: 0**.
- Valid 또는 Partly Valid로 살아남은 **Reject: 0**.
- Post-adjudication 최악 severity는 **Minor**이다.
- **Round 07 count 여부: Count.** 남은 사항은 copy-editing, 표/그림 가독성, related-example 선정·attribution, supplement locator, recall 및 independent-control disclosure의 개선점이다. 고정 PDF가 한정한 두-paper public-record gap의 핵심 결론을 무효화하는 Major/Reject finding은 없다.
