# Round 08 PDF-only Independent Adjudication

## 판정 범위와 무결성

- 허용된 입력은 main.pdf, reports/frozen-pdf.sha256, reports/round-08-reviewer-a.md, reports/round-08-reviewer-b.md 네 파일뿐이다.
- main.pdf를 새로 계산한 SHA-256은 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이다.
- reports/frozen-pdf.sha256의 고정값 역시 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이므로 정확히 일치한다.
- 고정 PDF는 총 8쪽이다. 최종 round를 위해 1–8쪽을 새로 렌더링하고 본문, 그림, 표, 캡션, 각주와 참고문헌을 모두 다시 판독했다.
- 본 판정은 PDF에 실제로 보이는 주장과 근거만 사용한다. 보충자료가 접근 가능하거나 불가능하다고 외삽하지 않았고 PDF 밖의 출처를 사용하지 않았다.

## 8쪽 신규 전면 판독 기록

| 쪽 | 이번 판독에서 확인한 핵심 근거 |
|---:|---|
| 1 | 초록은 independent/complementary predecessors, shared instance 비가정, network/storage completeness fields, supplement 및 두 negative finding을 한 블록에 담아 매우 조밀하다. Network answer는 same condition, endpoints, quantity, unit을 요구하고 storage answer는 binding, dataset state, invocation, execution host, supplying storage set을 요구한다. |
| 2 | 두 binary question과 “exact co-referenced record with a locator for every required element”라는 falsifier가 명시된다. Contribution은 새 mechanism/benchmark가 아니라 bounded decomposition이라고 한정한다. 세 번째 bullet은 network/storage split이 세 roadmap direction을 계속한다고 서술한다. Named supplement의 inventory, producer/consumer fields, exact locators, per-file SHA-256은 선언되지만 persistent URL/DOI는 보이지 않는다. |
| 3 | Figure 1은 source relations와 unreported cross-paper relations를 solid/dashed로 분리하고 integrated invocation을 주장하지 않는다고 명시한다. Table I의 body는 records/readiness/measurements를 다루는데 caption은 endpoints라고 부른다. Related Work는 세 evidence theme을 inclusion 기준으로 두고 interface-only papers를 제외하지만 candidate search/ranking protocol은 없다. |
| 4 | Source Record는 final publications의 구체 section/figure, 검색 명사, full-text/visual search, context reading, producer/consumer identity tracing, two passes, exact-locator falsifier를 제시한다. Complete network relation은 condition/endpoints/quantity/unit으로 정의되며, metric boundary가 없으면 topology diagram의 quantity가 endpoints와 결합되지 않는다고 설명한다. Complete storage relation은 binding/state/invocation/host/supplying set이며 replica count는 eligible copies일 뿐 actual supplier가 아니라고 구분한다. |
| 5 | Table II는 evidence categories를 나누지만 “Closest”의 search/ranking rule과 per-cell exact locator가 없고 grouped rows가 조밀하다. Storage comparison은 one declared dataset state를 invocation에 사용된 Ceph node/replica/daemon/device set에 map하는 기록만 묻고, 네 followed element의 위치가 같을 필요가 없다고 명시한다. Network 결과는 Group B total을 보존하면서 storage-facing/storage-internal quantity에 percentage를 배정하지 않는다. |
| 6 | Table III은 재실험이 아니라 predecessor environment의 재현이라고 밝히며, 100 trials와 95% CI를 보고하되 unreported interval/variance/counter/interface는 추가하지 않는다고 설명한다. 4 × 6 × 5.8 TB는 139.2 TB인데 같은 행은 154-TB cluster를 적어 capacity unit basis가 모호하다. Runtime version은 “not stated”라고 투명하게 표시한다. Storage 본문은 configured copies, actual daemons/drives satisfying ranges, cache를 명시적으로 구분한다. |
| 7 | Table IV는 현재 기록과 evidence boundary를 열별로 제시하고 Table V는 eligible storage host group과 actual supplier record 부재를 분리한다. Discussion은 per-path volume과 set-valued placement가 서로를 증명하지 않으며, shared instance를 가정하지 않고 “not reported”가 “not implemented”를 뜻하지 않는다고 반복한다. 후속 평가는 별도 path volume과 placement identity를 기록할 수 있다고 조건부로 제안한다. |
| 8 | 결론은 declared corpus의 record만 한정하며 implementation/internal telemetry로 확대하지 않는다. 마지막 문장은 분해가 roadmap을 계속하는 데 필요한 evidence를 식별한다고 말하지만 구현된 instrumentation이나 성능효과를 주장하지 않는다. |

## 독립 판정 기준

- **Valid**: finding의 핵심 관찰과 개선 필요성이 PDF에서 직접 확인된다. Reviewer의 원 severity는 별도로 재판정한다.
- **Partly Valid**: 국소적인 명료성·재현성·추적성 문제는 남지만 finding의 전제, 범위, 인과 또는 치명도 일부가 PDF의 명시적 규칙과 한정으로 축소된다.
- **Invalid**: 핵심 전제가 PDF와 모순되거나, 논문이 명시적으로 주장하지 않은 구현·일반 방법 검증을 필수조건으로 바꾼다.
- **Surviving severity**는 고정 PDF의 bounded record-gap 결론을 뒤집거나 그 판정을 실질적으로 불가능하게 할 때만 Major/Reject로 둔다. 국소적인 wording, artifact identity, protocol detail, independent control, table readability 문제는 Minor로 판정한다.

## 모든 non-Accept finding 독립 매핑

### Reviewer A

| Finding | 독립 판정 | Surviving severity | PDF-only 판정 이유 |
|---|---|---|---|
| H1 | Valid | Minor | p.1 초록은 predecessor architecture, roadmap terms, 수치, topology, 두 predicate, artifact mechanics, 결과와 관련연구까지 한 굵은 block에 담아 시각적·인지적 밀도가 높다. 내용은 모두 식별 가능하므로 readability Minor이다. |
| H2 | Invalid | — | 논문은 roadmap direction을 상호배타적인 분류 결과나 conformance rule로 제시하지 않는다. p.5는 roadmap terms가 “not conformance rules”라고 명시하고 p.7은 두 gap이 해당 directions에 필요한 기록을 조건부로 설명한다. Observability gap이 동시에 Accelerated Data Transfer를 알릴 수 있다는 counterexample은 논문 주장과 양립하므로 finding의 failure가 아니다. |
| H3 | Valid | Minor | Table I caption은 endpoints라고 부르지만 body는 readiness, duration/resources, transfer volume과 cross-paper visibility를 포함한 records를 다룬다. Caption ontology를 records로 맞출 필요가 있다. |
| H4 | Valid | Minor | “Closest related evidence”에 database, query, date, candidate count, ranking/exclusion log가 없어 선택을 replay할 수 없다. 다만 이 집합은 focal two-paper negative corpus가 아니라 기술적 precedent를 경계 짓는 보조 비교이므로 핵심 결과를 무효화하지 않는다. |
| H5 | Partly Valid | Minor | PDF는 supplement의 고유 제목, 내용 종류, 18-file count, exact-locator/per-file-digest 성격을 반복해 식별하므로 evidence package가 전혀 정의되지 않았다는 표현은 과하다. 그러나 detached PDF 안에는 URL, DOI, archive accession, manifest/hash list가 없어 persistent recovery를 개선할 필요가 있다. |
| H6 | Partly Valid | Minor | p.4는 source locations, 검색어, full-text와 visual review, context reading, identity tracing, two passes와 exact falsifier를 제공한다. 따라서 search가 전혀 executable하지 않다는 평가는 과하다. Literal query/OCR settings, alias expansion, command log, seeded recall test가 없는 부분은 Minor 재현성 한계이다. |
| H7 | Partly Valid | Minor | 두 pass가 서로 다른 evidence channels를 검사하지만 independent human coder나 disagreement procedure는 보고하지 않는다. 이는 실제 control limitation이다. 다만 객관적 completeness fields, source locations, identity tracing과 any-exact-locator falsifier가 있어 같은 자기확증만으로 결론이 성립한다는 Major failure chain은 축소된다. |
| H8 | Partly Valid | Minor | 논문은 unreported storage-facing quantity에 percentage를 배정하지 않고, 그 부재 때문에 physical-path reduction을 결론낼 수 없다고 분명히 말한다. 가상 값에 대한 sensitivity 예시는 practical consequence를 더 직관적으로 만들 수 있으나, 0 또는 29.61 GiB 같은 미보고 값을 채우는 분석은 본문의 no-estimation 원칙에 필수적이지 않다. |
| H9 | Valid | Minor | Table III의 24 × 5.8 TB는 139.2 TB이며 154-TB cluster와 산술적으로 맞지 않는다. TB/TiB, nominal/raw/usable 중 어느 기준인지 설명이 없어 실제 capacity-unit ambiguity가 있다. |
| H10 | Valid | Minor | Tables II–V는 읽을 수 있고 clipping도 없지만 작은 type, 긴 uppercase captions와 heavily wrapped cells 때문에 normal-scale row tracing 부담이 크다. Layout/readability Minor이다. |

### Reviewer B

| Finding | 독립 판정 | Surviving severity | PDF-only 판정 이유 |
|---|---|---|---|
| R8-A | Partly Valid | Minor | 네 tuple fields만 떼어 읽으면 metric boundary가 별도 필드처럼 보일 여지는 있다. 그러나 question은 quantity가 “for” the named relation이어야 하고 falsifier는 모든 요소가 exact co-referenced여야 한다. p.4의 metric-boundary 문장은 다섯째 필드를 추가하는 것이 아니라 diagram에 따로 보이는 endpoints와 quantity가 동일 relation이라는 귀속 증거가 없음을 설명한다. Endpoints 사이의 bytes를 명시적으로 공동 참조한 record라면 counter/interface 이름 없이도 tuple을 만족한다. 이 관계를 더 명료하게 쓰는 Minor wording 개선만 생존한다. |
| R8-B | Partly Valid | Minor | Named supplement, 18-file scope, inventory/fields/locators/digests가 PDF에 명시되어 artifact의 의미는 특정된다. 하지만 PDF 자체에 persistent locator나 embedded manifest가 없어 detached-PDF replication이 중단되는 것은 사실이다. Accompanying supplement의 실제 부재나 hash 불일치는 PDF-only로 입증되지 않으므로 Major가 아니다. |
| R8-C | Partly Valid | Minor | Protocol은 term search만이 아니라 full text, visuals, contextual reading, producer/consumer identity tracing, 두 evidence passes와 exact update rule을 포함한다. 따라서 제시한 raster/UUID relation이 필연적으로 누락된다는 counterexample은 확정적이지 않다. OCR/query/alias/depth 규격, known-positive recall과 independent recoding이 없는 부분은 Minor이다. |
| R8-D | Partly Valid | Minor | PDF는 selected dataset state, one invocation, input ranges, set used/supplying, execution host를 요구하고, configured/eligible replicas와 actual satisfying daemons/drives 및 cache를 명시적으로 구분한다. 그러므로 세 replicas를 actual supplier로 자동 인정하는 모호성은 본문이 배제한다. 다만 canonical identity key, dataset version/time window, range granularity와 cache/service relation을 typed schema로 형식화하지 않은 점은 Minor predicate-clarity 한계이다. |
| R8-E | Partly Valid | Minor | 두 independent papers에 shared instance가 없다는 사실 때문에 cross-paper join이 예상상 부재라는 지적은 맞고, complete/near-miss control은 분해의 일반성을 보강할 수 있다. 그러나 논문은 일반 audit classifier의 accuracy를 주장하지 않고 스스로 “bounded decomposition”, no integrated pipeline/mechanism/benchmark라고 한정한다. Requirements analysis로 좁히라는 reviewer의 대안은 이미 본문 framing과 대체로 일치하므로 Major가 아니다. |
| R8-F | Partly Valid | Minor | Capacity arithmetic은 H9처럼 실제로 미해결이다. 반면 Table III은 complete reproducibility capsule이라고 주장하지 않고 “reproduces, rather than reruns” predecessor records라 밝히며, unreported intervals/variance를 새로 만들지 않는다고 명시한다. Runtime “not stated”도 숨긴 결함이 아니라 보존된 absence이다. Raw trials, CI estimator와 reset/order audit가 없다는 이유로 현재 documentary result를 Major로 무효화할 수 없다. |
| R8-G | Partly Valid | Minor | Interface-only negatives를 제외하고 positive evidence forms를 선택하며 “Closest” protocol이 없는 것은 selection/representativeness 한계이다. 그러나 논문은 gap prevalence를 추정하지 않고 comparator가 focal five-field schema 전체를 만족한다고도 주장하지 않는다. Comparator는 특정 mechanism/relation의 precedent일 뿐이다. “Selected examples” 명시, per-system rows와 exact locators가 필요한 Minor related-work 개선으로 남는다. |
| R8-H | Partly Valid | Minor | Figure/Table cells마다 stable evidence ID가 없는 것은 실제 traceability 약점이다. 그러나 p.4는 focal predecessor의 구체 figure/table/section locations를 열거하고 Tables IV–V는 published record와 evidence boundary를 보이며, named supplement가 exact locators를 보유한다고 선언한다. Synthesis가 아무 source provenance도 없는 assertion이라는 평가는 과하고, in-PDF ledger는 Minor 보강이다. |
| R8-I | Valid | Minor | 제목만으로 documentary audit 방법이 완전히 드러나지 않고, p.1 초록과 p.5–7 표들은 verification task에 비해 조밀하다. 그럼에도 topic은 정확하고 표는 판독 가능하며 clipping/overlap이 없어 presentation/readability Minor이다. |
| R8-J | Invalid | — | PDF는 roadmap을 구현하거나 instrument collection이 충분하다고 주장하지 않는다. p.5는 roadmap terms가 conformance rules가 아니라고 하고, p.7은 “a following evaluation can” 및 “would connect”라는 조건문으로 필요한 observation records를 제안한다. “needed”는 documentary analysis가 식별한 필요 evidence이지 구현 효과의 검증 주장이 아니므로 event schema, overhead, privacy 또는 controller integration을 필수로 요구하는 counterexample은 범위를 바꾼다. |

## Post-adjudication 51항목 전체

아래 표는 양 reviewer의 해당 번호에 연결된 모든 non-Accept finding을 위 판정으로 필터링한 뒤 남는 최악 severity를 표시한다.

| # | 사후 판정 | 살아남은 finding |
|---:|---|---|
| 1 | Minor | R8-I |
| 2 | Accept | — |
| 3 | Minor | R8-B |
| 4 | Minor | R8-A |
| 5 | Accept | — |
| 6 | Minor | R8-A |
| 7 | Minor | R8-D |
| 8 | Minor | H1, R8-A, R8-D |
| 9 | Minor | R8-E |
| 10 | Minor | R8-E; R8-J는 Invalid |
| 11 | Accept | — |
| 12 | Minor | R8-A, R8-D |
| 13 | Minor | R8-B |
| 14 | Minor | R8-B |
| 15 | Minor | R8-B, R8-H |
| 16 | Minor | R8-C |
| 17 | Minor | R8-C; H2는 Invalid |
| 18 | Minor | R8-C |
| 19 | Minor | R8-C |
| 20 | Minor | R8-D |
| 21 | Minor | H3, R8-D |
| 22 | Minor | R8-D |
| 23 | Minor | H4, R8-D |
| 24 | Minor | R8-A |
| 25 | Minor | R8-A |
| 26 | Minor | H5 |
| 27 | Minor | H5 |
| 28 | Minor | R8-E |
| 29 | Minor | H6, R8-E |
| 30 | Minor | H6, R8-E |
| 31 | Accept | — |
| 32 | Minor | H7, R8-F |
| 33 | Minor | R8-F |
| 34 | Minor | R8-F |
| 35 | Minor | R8-F |
| 36 | Minor | R8-F |
| 37 | Minor | R8-F |
| 38 | Minor | R8-B, R8-H |
| 39 | Minor | R8-H |
| 40 | Minor | H8, R8-D, R8-H |
| 41 | Minor | R8-H |
| 42 | Minor | H9, R8-G |
| 43 | Minor | R8-G |
| 44 | Minor | R8-G |
| 45 | Accept | — |
| 46 | Minor | R8-C, R8-E, R8-G |
| 47 | Accept | — |
| 48 | Accept | R8-J는 Invalid |
| 49 | Accept | — |
| 50 | Minor | R8-I |
| 51 | Minor | H10, R8-B |

집계: Accept 8, Minor 43, Major 0, Reject 0, 합계 51.

## Post-adjudication 12요소 전체

| 요소 | 사후 판정 | 살아남은 근거 |
|---|---|---|
| Title | Minor | R8-I의 documentary-study 성격 명시와 제목 framing |
| Abstract | Minor | H1, R8-A, R8-B의 밀도, tuple/co-reference 표현, artifact locator |
| Core claim | Minor | H5/H6 및 R8-A/R8-D의 artifact/protocol과 predicate 형식화 |
| Contributions | Minor | R8-E의 bounded requirements-analysis framing과 positive example 보강; H2는 Invalid |
| Hypotheses/questions | Minor | R8-A/R8-D의 co-reference, identity/time/range semantics 명료화 |
| Method/evidence design | Minor | H5–H7 및 R8-B–R8-E의 persistent locator, executable detail, recall/independence와 schema 보강 |
| Controls/statistical judgment | Minor | H9, R8-C, R8-E, R8-F의 capacity unit, recall/positive control, inherited-statistics disclosure |
| Results | Minor | R8-A, R8-D, R8-H의 tuple wording, typed storage relation, direct evidence IDs |
| Related work | Minor | H4/R8-G의 selection protocol, outcome-scope 명시, per-system attribution |
| Conclusion | Accept | Corpus/public-record 한정이 명확하며 R8-J의 구현효과 전제는 Invalid |
| Format | Minor | R8-H/R8-I/H10의 evidence IDs, table density와 normal-scale verification |
| Readability | Minor | H1/H10/R8-I의 abstract 및 evidence-table 압축도 |

집계: Accept 1, Minor 11, Major 0, Reject 0, 합계 12.

## 최종 Round 08 판정

- **Valid findings:** H1, H3, H4, H9, H10, R8-I. 모두 surviving severity Minor이다.
- **Partly Valid findings:** H5, H6, H7, H8, R8-A, R8-B, R8-C, R8-D, R8-E, R8-F, R8-G, R8-H. 모두 surviving severity Minor이다.
- **Invalid findings:** H2, R8-J. 불계상한다.
- Valid 또는 Partly Valid로 살아남은 **Major: 0**.
- Valid 또는 Partly Valid로 살아남은 **Reject: 0**.
- Post-adjudication 최악 severity는 **Minor**이다.
- **Round 08 count 여부: Count.** 남은 문제는 abstract/table density, caption semantics, related-example selection, supplement identity, search/recall/independent-control detail, predicate schema와 capacity-unit 설명의 개선점이다. 고정 PDF가 한정한 two-paper public-record gap의 핵심 결론을 무효화하는 Major/Reject finding은 없다.
