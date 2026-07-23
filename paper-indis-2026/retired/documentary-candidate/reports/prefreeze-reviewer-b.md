# Pre-freeze Reviewer B — Raw PDF-only Review

The reviewer was given only `main.pdf`; no source, guideline, report, or manuscript hint was supplied. Because the PDF contains no numbered milestone glossary, the reviewer stated an operative paper-quality premise for each number.

| # | Operative premise | Status |
|---:|---|---|
| 1 | Informative, specific title | Accept |
| 2 | Title accurately signals study type | Minor Revision |
| 3 | Authorship and affiliations identified | Accept |
| 4 | Abstract supplies context | Accept |
| 5 | Abstract states the gap | Accept |
| 6 | Abstract states a reproducible method | Major Revision |
| 7 | Abstract reports the quantitative result accurately | Accept |
| 8 | Abstract bounds its claims | Accept |
| 9 | Keywords represent the subject | Accept |
| 10 | Introduction motivates the problem | Accept |
| 11 | Core terminology is internally consistent | Major Revision |
| 12 | Research lineage is explained | Accept |
| 13 | Study has a valid common unit of analysis | Reject |
| 14 | Research questions have operational decision criteria | Major Revision |
| 15 | Hypotheses are falsifiable and belong to this study | Major Revision |
| 16 | Contributions are explicitly enumerated | Accept |
| 17 | Contribution is novel and consequential | Reject |
| 18 | Paper organization is clear | Accept |
| 19 | Related-work coverage is broad enough | Accept |
| 20 | Closest work is synthesized comparatively | Accept |
| 21 | Novelty is not falsely claimed over existing mechanisms | Accept |
| 22 | Central claims are traceable to exact sources | Major Revision |
| 23 | Conceptual model connects semantically compatible entities | Major Revision |
| 24 | Evidence corpus is completely defined | Major Revision |
| 25 | Evidence versions are immutable and identifiable | Major Revision |
| 26 | Search/inspection protocol is reproducible | Major Revision |
| 27 | Evidence extraction has an auditable schema | Major Revision |
| 28 | Reported/not-reported classification rule is stated | Accept |
| 29 | Classification bias and reviewer reliability are controlled | Major Revision |
| 30 | Negative-evidence claims are validly established | Reject |
| 31 | Supplementary evidence is discoverable | Major Revision |
| 32 | Measurement provenance is inspectable | Major Revision |
| 33 | Physical topology and roles are documented | Accept |
| 34 | Experimental conditions are defined | Accept |
| 35 | Metrics are operationally defined | Major Revision |
| 36 | Units and reduction arithmetic are correct | Accept |
| 37 | Controls address the present claims | Minor Revision |
| 38 | Statistical uncertainty is reported sufficiently | Major Revision |
| 39 | Cache, routing, and replica confounders are handled | Major Revision |
| 40 | Plausible alternative interpretations are tested | Major Revision |
| 41 | Network finding is supported by independent evidence | Major Revision |
| 42 | Storage-placement finding follows from an observed chain | Reject |
| 43 | Every result is traceable within the paper | Major Revision |
| 44 | Figure 1 distinguishes observed and missing relations | Accept |
| 45 | Tables preserve evidence categories without overstatement | Major Revision |
| 46 | Threats to validity and limitations are analyzed | Major Revision |
| 47 | Discussion confronts implications and contradictions | Major Revision |
| 48 | Conclusion is no stronger than demonstrated evidence | Major Revision |
| 49 | References are sufficient and conventionally formatted | Accept |
| 50 | PDF format is legible and accessible | Minor Revision |
| 51 | Prose is concise and non-repetitive | Major Revision |

## Non-Accept chains

- **M02 / Title:** p. 1 title and p. 2 Section I. The title can be read as a new transfer/placement measurement, whereas the paper says it adds no benchmark and examines missing predecessor records.
- **M06 / Abstract reproducibility:** p. 1 Abstract and p. 4 Section IV-A. “Complete publications and supplied master source tree” lacks a source identifier, version, or extraction protocol in the PDF.
- **M11 / Terminology:** pp. 1–2 Section I and p. 6 Section VI-B. `in-storage-node` means same node holding the data, while the evaluated topology labels the DGX-2 as server node and four other hosts as storage nodes; retaining both leaves the analysis rule implicit.
- **M13 / Common unit — Reject:** p. 2 Sections II-A–B, p. 3 Figure 1, p. 6 Table III and Section VI-A. Connectable exposes an S3-compatible ModelStorageBinding lineage, while Connected Group B uses an EXT4-formatted Ceph RBD. No shared dataset/binding/invocation instance is established, so the absent join may be non-integration rather than loss of observability in an operational pipeline.
- **M14 / Decision criteria:** pp. 1–2 Section I and p. 4 Sections IV-B–C. “How far” has no full/partial/absent rule.
- **M15 / Falsifier:** pp. 1–2 Section I. The explicit hypothesis belongs to Connected; the paper's presence/absence questions do not state their own falsifier.
- **M17 / Consequence — Reject:** p. 2 Section I and p. 4 Section IV-C. The expected absence of joins between separate studies is not validated as a mechanism, measurement, dataset, or general method.
- **M22–M27 / Evidence traceability:** p. 4 Section IV-A. Exact source locators are placed in an accompanying report; the PDF does not identify immutable source versions, search terms/synonyms, an extraction sheet, or a retrievable supplement.
- **M23 / Conceptual model:** p. 3 Figure 1. The figure calls the construction a handoff while the central cross-paper links are dashed and unobserved, and no entity mapping joins the object-storage binding to the block-device experiment.
- **M29 / Reliability:** p. 4 Section IV-A. No second coder, disagreement procedure, or reliability result is reported for the negative classification.
- **M30 / Negative evidence — Reject:** p. 4 Section IV-A and pp. 5–7. An unspecified corpus/search plus no common cross-paper instance cannot distinguish a missing record from an unsearched alias/interface or a relation that never existed.
- **M31 / Supplement:** p. 1 Abstract and p. 4 Section IV-A. The source-evidence report has no title or archival identifier in the PDF.
- **M32 / Measurement provenance:** p. 2 Section II-B, p. 5 Section V-A, p. 6 Table III. Point estimates are inherited; counter source and measurement boundary are unavailable.
- **M35 / Metric definition:** p. 4 Section IV-B and p. 5 Section V. The metric lacks counter, interface, and link boundary; payload, client NIC, server NIC, switch port, and aggregate traffic imply different conclusions.
- **M37 / Controls — Minor:** p. 5 Section IV-D and p. 6 Table III. Cache dropping and hash comparison validate the inherited workload, not the record-linkage question.
- **M38 / Uncertainty:** p. 2 Section II-B and p. 6 Table III. One hundred trials and 95% confidence intervals are stated but interval values and variance are not shown.
- **M39 / Confounders:** p. 5 Section IV-D and p. 6 Section VI-B. Dropping the server page cache does not identify Ceph cache state, replica choice, object storage daemon, or path.
- **M40 / Alternative interpretations:** p. 4 Section IV-B and p. 5 Section V-A. Figure 8's application-flow arrows do not determine where the reported aggregate was counted.
- **M41 / Network evidence:** p. 5 Section V and p. 7 Table IV. No interface counter or exact in-PDF negative-search record supports the new storage-facing absence result.
- **M42 / Storage chain — Reject:** p. 6 Section VI and p. 7 Table V. No binding is linked to the Group B input or invocation trace, so the PDF cannot distinguish a dropped identity from systems that were never integrated.
- **M43 / Result traceability:** p. 4 Section IV-A and p. 7 Tables IV–V. Row-level source locators are external.
- **M45 / Table overstatement:** p. 7 Table IV. “Complete input is read through RBD” is placed under “Published quantity,” although logical input is not physical link traffic and the separate volume is unreported.
- **M46–M47 / Validity and contradiction:** p. 7 Section VII. The discussion does not directly resolve self-audit/corpus uncertainty, absent shared instance, diagram interpretation, or the same-node/topology distinction.
- **M48 / Conclusion:** pp. 7–8 Section VIII. “The handoff divides at the gateway” turns unreported dashed relations into a concrete architectural boundary.
- **M50 / Format — Minor:** pp. 5–7 Tables II–V. Dense captions and wrapped cells reduce scanability; PDF tagging and title/author metadata are absent.
- **M51 / Repetition:** Abstract, Section I, Section V, and Sections VII–VIII repeat the same two omissions with limited additional analysis.

## Requested elements

| Element | Status |
|---|---|
| Title | Minor Revision |
| Abstract | Major Revision |
| Core claim | Reject |
| Contributions | Reject |
| Hypotheses/questions | Major Revision |
| Method/evidence design | Reject |
| Controls/statistical judgment | Major Revision |
| Results | Reject |
| Related work | Accept |
| Conclusion | Major Revision |
| Format | Minor Revision |
| Readability | Major Revision |

The element-level failure chains repeat the numbered chains above. The decisive counterexamples were: (1) an unintegrated pair of studies necessarily has no shared instance; (2) a striped replicated RBD read can be served by several holders; (3) application-flow arrows do not identify the counter boundary; and (4) an internal telemetry relation may exist while being absent from the selected public record.
