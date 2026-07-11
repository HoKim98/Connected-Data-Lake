# Round 06 PDF-only Independent Adjudication

## 판정 범위와 무결성

- 판정 입력은 main.pdf, frozen-pdf.sha256, round-06-reviewer-a.md, round-06-reviewer-b.md 네 파일로 제한했다.
- main.pdf를 새로 SHA-256 계산한 값은 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이다.
- frozen-pdf.sha256의 고정값도 f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9 이므로 정확히 일치한다.
- 고정 PDF는 총 8쪽이며, 이번 판정을 위해 1–8쪽을 모두 새로 렌더링하여 본문, 표, 그림, 캡션을 전면 판독했다.
- 본 판정은 PDF에 실제로 보이는 주장과 근거만을 사용한다. 보충자료가 존재한다고 추정하거나, 반대로 접근할 수 없다는 이유만으로 부재를 단정하지 않는다.

## 8쪽 전면 판독 기록

| 쪽 | 새 판독에서 확인한 핵심 근거 |
|---:|---|
| 1 | 논문은 두 선행 논문이 독립적인 상보 연구임을 먼저 밝힌다. 네트워크 답에는 condition/endpoints/quantity/unit, 스토리지 답에는 ModelStorageBinding, dataset state, invocation, execution host, supplying storage set이 필요하다고 정의한다. 두 선행 논문이 shared dataset/binding/invocation을 제공하지 않는다는 범위 제한과, 이름이 명시된 보충자료 및 파일별 SHA-256도 선언한다. |
| 2 | “no shared dataset, binding, or invocation instance”를 명시하며 구현·통합 파이프라인·벤치마크 연구가 아니라 기록 비교라고 한정한다. 각 필수 요소를 정확히 공동 참조하는 locator 하나가 나오면 해당 gap이 반증된다는 falsifier도 제시한다. |
| 3 | Figure 1은 실선의 출처 내 관계와 점선의 미보고 교차 논문 관계를 분리하고, supplying node/replica set 미보고와 volume 미분리를 표시한다. 캡션은 integrated invocation을 주장하지 않는다고 명시한다. Table I과 related-work 문단은 비교 대상의 기술적 위치를 제공한다. |
| 4 | 최종 출판물을 권위 corpus로 삼고, 구체적인 section/figure와 검색어를 적는다. 전체 텍스트·시각자료 검색과 public-interface identity tracing의 두 pass, producer/consumer identity 추적, private/generated/internal telemetry 제외, exact locator가 나오면 결론이 바뀐다는 규칙을 설명한다. Replica count는 eligible copies이지 supplier set이 아니라고 구분한다. |
| 5 | shared operational instance가 없으므로 한 declared dataset state를 invocation에 사용된 Ceph node/replica/daemon/device set과 연결하는 기록의 존재만 묻는다고 재확인한다. 추적 요소 네 가지를 열거하고 “Their locations need not be equal”이라고 하여 동일 파일·동일 위치를 요구하지 않는다. |
| 6 | 성능 수치는 재실험이 아니라 선행 논문의 수치를 재현한 것이며 새 측정량·분산·counter/interface를 추가하지 않았다고 명시한다. Section VI-B는 3-replica 선언을 configured eligible copies로, input ranges를 실제로 공급한 set과 분리하고, range별 host가 다를 수 있으며 page-cache dropping도 supplier를 식별하지 못한다고 설명한다. 한편 4 × 6 × 5.8 TB = 139.2 TB와 154-TB cluster 표기가 함께 있어 capacity/unit 설명의 모호성은 실제로 남는다. |
| 7 | Table V는 Ceph RBD 선언의 네 storage nodes·세 replicas를 eligible host group으로 기록하면서, invocation 전반에 유지된 실제 storage-node/replica/daemon/device supplier record는 없다고 별도 행에 둔다. Per-path volume은 co-location을, set-valued placement는 traffic reduction을 증명하지 않는다고 경계하고, shared instance를 가정하지 않는다는 범위를 반복한다. |
| 8 | 결론은 선언된 corpus의 public records에만 결과를 한정하고 구현 전체나 internal telemetry의 부재로 확대하지 않는다. 후속 연구도 observation contract와 cross-layer binding을 중심으로 제안한다. |

## 판정 기준

- **Valid**: 지적의 핵심 사실과 개선 필요성이 PDF로 직접 확인된다. 다만 reviewer가 제시한 severity는 별도로 다시 판정한다.
- **Partly Valid**: 명료성·재현성 개선점은 남지만, reviewer가 전제한 결함의 범위·인과·치명도 일부가 PDF의 명시적 한정이나 반례로 축소된다.
- **Invalid**: 핵심 전제가 PDF와 모순되거나, 논문이 명시적으로 제외한 다른 연구 설계를 필수 요건으로 요구한다.
- **Surviving severity**는 고정 PDF의 결론을 뒤집거나 핵심 검증을 불가능하게 하는 정도만 Major/Reject로 본다. 국소적인 정의·locator·재현성·표현 개선은 Minor로 판정한다.

## 모든 non-Accept finding 독립 매핑

### Reviewer A

| Finding | 독립 판정 | Surviving severity | PDF-only 근거와 판정 이유 |
|---|---|---|---|
| N1 | Partly Valid | Minor | 제목만으로는 documentary evidence audit라는 방법적 성격이 선명하지 않다. 다만 “Connectable-to-Connected Gap” 자체가 핵심 새 framing을 드러내므로 novelty가 전혀 보이지 않는다는 강한 해석은 성립하지 않는다. |
| N2 | Valid | Minor | 초록은 범위, 두 gap, 수치, 완전한 답의 필드, 보충자료까지 매우 압축하여 novelty와 읽기 흐름이 희석된다. 이는 표현상 개선점이며 결과의 타당성을 손상하지 않는다. |
| N3 | Invalid | — | Section VII의 후속 연구가 선행 roadmap과 연결된다는 사실을 숨기지 않고 명시하며, roadmap 준수나 exhaustive taxonomy를 주장하지 않는다. 새 observability concern을 덧붙이는 것과 continuation을 구분하지 못했다는 지적의 전제가 PDF와 맞지 않는다. |
| N4 | Partly Valid | Minor | 기술 시스템 관련연구는 있으나 documentary/systematic evidence-audit 방법의 선행 연구 위치는 얕다. 방법론적 lineage를 보강할 여지는 있지만, 현재 논문의 주 비교축이 기술적 evidence boundary라는 점 때문에 Major 결함은 아니다. |
| N5 | Partly Valid | Minor | Table II와 관련 문단은 비교 시스템과 inclusion rationale를 제공하지만 후보군·제외 사유의 재현 가능한 목록은 없다. 비교의 의미는 유지되며 선택 과정 투명성의 Minor 개선점으로 남는다. |
| N6 | Partly Valid | Minor | PDF는 보충자료 제목, 포함 내용, 18개 파일, 파일별 SHA-256을 명시하지만 detached PDF 자체에는 URL/DOI/저장소 식별자가 없다. 따라서 locator 개선은 필요하나, PDF만으로 보충자료가 “unresolved/absent”라고 단정하거나 핵심 결과를 Major로 무효화할 수는 없다. |
| N7 | Partly Valid | Minor | 검색어, 구체적 source locations, full-text/visual search, 두 pass, identity tracing, exact-locator falsifier가 기재되어 있어 “recall evidence가 없다”는 표현은 과하다. Query log·candidate disposition·coverage 표가 없다는 재현성 개선점만 남는다. |
| N8 | Partly Valid | Minor | 독립 이중 코딩이나 외부 adjudication은 보고되지 않았다. 그러나 객관적인 completeness predicates, 두 pass, 정확한 반증 규칙이 있어 단순 self-assertion만은 아니다. 독립 검토 부재는 Minor control limitation이다. |
| N9 | Valid | Minor | Figure 1, Table IV–V와 주변 설명은 많은 alias와 cross-layer 관계를 좁은 지면에 압축한다. 내용은 추적 가능하지만 시각적 계층·용어 key를 보강할 필요가 있다. |

### Reviewer B

| Finding | 독립 판정 | Surviving severity | PDF-only 근거와 판정 이유 |
|---|---|---|---|
| R6-A | Partly Valid | Minor | 논문은 S3/Data Pond와 EXT4/RBD/objects가 동일 구현 객체라고 주장하지 않으며 shared instance가 없다고 반복한다. 한 declared dataset state가 binding·invocation·supplier와 공동 참조되는 기록이 있는지를 묻고, 위치가 같을 필요도 없다고 명시한다. 따라서 완전한 변환 사슬의 부재는 관찰한 gap 자체이지 선행 필수조건은 아니다. 다만 representation-independent dataset-state identity와 허용되는 변환 증거를 더 형식적으로 정의하면 predicate가 더 선명해진다. |
| R6-B | Partly Valid | Minor | p.4와 Section VI-B는 replica count/eligible copies와 실제 input ranges를 공급한 set을 명시적으로 구분하고, range별 host 차이 및 cache-dropping의 비식별성도 설명한다. “conflates”라는 핵심 주장은 반박된다. 다만 supplier의 정규 타입(node/replica/daemon/device), range 범위와 시간창을 더 엄밀히 고정할 여지는 있다. |
| R6-C | Partly Valid | Minor | producer/consumer identities를 registration, invocation, data access, deployment를 따라 추적하며 exact co-reference를 반증 기준으로 둔다. 그러나 canonical join keys, provenance edge 유형, temporal constraints가 표 형태로 완전히 규격화되지는 않았다. 이는 재현성 명료화 문제이지 결론을 막는 Major 결함은 아니다. |
| R6-D | Invalid | — | 완전성 규칙은 의미론적 필드와 “any exact co-referenced record”를 요구하며 동일 위치나 문자열 리터럴만을 요구하지 않는다. ModelStorageBinding은 실제 비교 대상 시스템의 명명된 public record이다. 전혀 다른 controller chain을 동일하게 수용해야 한다는 요구는 선언된 두 선행 논문 corpus 밖의 일반화 요건이다. |
| R6-E | Partly Valid | Minor | 독립·비통합 연구라는 사실은 숨은 confounder가 아니라 p.1–2, p.5, p.7에 명시된 연구 조건이며, 논문은 구현 부재가 아니라 공개 기록의 join 부재만 결론낸다. 통합 positive control은 유용한 후속 검증이 될 수 있으나 현재의 bounded documentary question을 성립 불가능하게 하지는 않는다. |
| R6-F | Partly Valid | Minor | N6와 같은 핵심이다. 제목·내용·파일 수·digest 선언은 있으나 stable external locator가 PDF에 없다. 접근 실패가 입증된 것은 아니므로 Major가 아니라 Minor artifact-identification limitation이다. |
| R6-G | Partly Valid | Minor | N7·N8과 중복된다. 검색어·두 pass·visual search·identity tracing·exact falsifier는 존재한다. 검색 log, recall sampling, 독립 coder가 없다는 부분만 Minor로 남는다. |
| R6-H | Partly Valid | Minor | 그림의 한 storage box가 nodes, replicas, monitors를 압축해 보이게 하지만 본문과 Table V는 monitors, eligible replicas, OSD/device 가능 단위, actual suppliers를 구분한다. 계층형 key/typed diagram을 추가할 표현상 개선은 있으나 결과의 계층 혼동은 아니다. |
| R6-I | Partly Valid | Minor | Table II는 시스템들이 동일 abstraction이라는 주장이 아니라 execution placement, network observation, data-placement record, boundary를 열별로 대조하는 evidence-form 비교다. 비동등한 계층임을 더 직접 표시하고 선정 기준을 보강할 수 있으나, 비교 자체가 무효라는 Major 평가는 성립하지 않는다. |
| R6-J | Valid | Minor | p.6의 4 nodes × 6 drives × 5.8 TB는 139.2 TB인데 같은 표는 154-TB cluster를 적는다. raw/usable/decimal/binary 중 어느 기준인지 설명이 없어 실제 capacity ambiguity가 있다. 이는 선행 결과를 재현한 국소 표기 문제이며 핵심 gap 판정을 뒤집지 않는다. |
| R6-K | Partly Valid | Minor | cross-layer alias가 많아 독자 추적 부담이 있는 것은 맞다. 다만 본문과 표는 eligible group, actual supplier, node/replica/daemon/device를 의도적으로 구분하고 있어 의미가 소실된 것은 아니다. 용어표·canonical alias를 추가할 Minor readability 개선점이다. |

## Post-adjudication 51항목 전체

아래 severity는 두 reviewer의 해당 항목 non-Accept finding을 위 표의 독립 판정으로 필터링한 뒤 남는 최악 severity이다. Invalid finding만 연결된 항목은 Accept로 복원했다.

| # | 사후 판정 | 살아남은 finding |
|---:|---|---|
| 1 | Accept | — |
| 2 | Minor | R6-E |
| 3 | Accept | — |
| 4 | Minor | N1, R6-A |
| 5 | Accept | — |
| 6 | Minor | R6-E |
| 7 | Minor | R6-C |
| 8 | Minor | N2 |
| 9 | Minor | R6-E |
| 10 | Minor | R6-A |
| 11 | Accept | — |
| 12 | Accept | — |
| 13 | Accept | — |
| 14 | Accept | — |
| 15 | Minor | R6-A |
| 16 | Minor | R6-A, R6-C |
| 17 | Minor | R6-C |
| 18 | Minor | R6-C; N3는 Invalid |
| 19 | Minor | R6-C |
| 20 | Accept | R6-D는 Invalid |
| 21 | Minor | R6-B |
| 22 | Minor | R6-B |
| 23 | Minor | N4, R6-B |
| 24 | Minor | N5, R6-B |
| 25 | Minor | R6-B |
| 26 | Minor | R6-B |
| 27 | Minor | N6, R6-H |
| 28 | Minor | N6, R6-H |
| 29 | Accept | — |
| 30 | Minor | N7, R6-B |
| 31 | Accept | — |
| 32 | Minor | N8, R6-H |
| 33 | Minor | R6-B, R6-H |
| 34 | Minor | R6-E |
| 35 | Minor | R6-E |
| 36 | Minor | R6-F |
| 37 | Minor | R6-F, R6-G |
| 38 | Minor | R6-G |
| 39 | Minor | N6, N7 |
| 40 | Minor | R6-I; N3는 Invalid |
| 41 | Minor | R6-I |
| 42 | Accept | — |
| 43 | Minor | N4, N5 |
| 44 | Minor | R6-J |
| 45 | Accept | — |
| 46 | Accept | — |
| 47 | Minor | R6-A, R6-E |
| 48 | Accept | — |
| 49 | Accept | — |
| 50 | Minor | R6-K |
| 51 | Minor | N2, N9, R6-F |

집계: Accept 15, Minor 36, Major 0, Reject 0, 합계 51.

## Post-adjudication 12요소 전체

| 요소 | 사후 판정 | 근거 |
|---|---|---|
| Title | Minor | N1과 R6-E 중 제목의 방법·범위 명료화 부분만 생존 |
| Abstract | Minor | N2와 R6-A의 압축도·dataset-state 정의 명료화 |
| Core idea | Minor | R6-A, R6-B, R6-C, R6-E의 형식화·경계 명료화만 생존 |
| Contributions | Minor | R6-E의 documentary contribution framing 명료화; N3는 Invalid |
| Hypotheses/questions | Minor | R6-A, R6-B의 dataset identity와 supplier typing 명료화 |
| Method | Minor | N6–N8 및 R6-C, R6-F, R6-G의 locator·join-key·검색 재현성·독립 검토 |
| Controls/statistical analysis | Minor | R6-E의 positive-control 제안은 선택적 보강이며, R6-J capacity/unit ambiguity가 생존 |
| Results | Minor | R6-A, R6-E 및 supplement locator 관련 범위·표현 명료화 |
| Related work | Minor | N4, N5, R6-I의 방법 lineage·선정 기준·비동등 계층 표시 |
| Conclusion | Accept | corpus/public-record 한정과 비구현 주장 경계가 명시됨 |
| Figures/tables/formatting | Minor | R6-H의 typed hierarchy와 R6-J의 capacity 단위 설명 |
| Readability | Minor | N2, N9, R6-K의 밀도·alias·시각적 traceability |

집계: Accept 1, Minor 11, Major 0, Reject 0, 합계 12.

## 최종 Round 06 판정

- Valid finding: N2, N9, R6-J — 모두 surviving severity Minor.
- Partly Valid finding: N1, N4, N5, N6, N7, N8, R6-A, R6-B, R6-C, R6-E, R6-F, R6-G, R6-H, R6-I, R6-K — 모두 surviving severity Minor.
- Invalid finding: N3, R6-D — 불계상.
- Valid 또는 Partly Valid로 살아남은 Major: 0.
- Valid 또는 Partly Valid로 살아남은 Reject: 0.
- Post-adjudication 최악 severity: Minor.
- **Round 06 count 여부: Count.** 고정 PDF의 핵심 주장이나 검증 가능성을 막는 Major/Reject가 없으며, 남은 문제는 국소적인 정의, locator, 검색 재현성, 관련연구 위치, 표기 및 가독성 개선이다.
