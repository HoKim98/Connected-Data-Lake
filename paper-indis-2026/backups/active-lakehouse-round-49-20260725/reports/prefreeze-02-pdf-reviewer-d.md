# Pre-freeze PDF-only adversarial review 02-D

- Status: non-counting; candidate changed after review
- PDF SHA-256: `bcaaafef5dea73d9477ed2e0d01d4876f62ef239c6b76ba1f7d53b262059e376`
- Scope supplied to reviewer: immutable PDF only
- Pages visually read: 1--8
- Reject: 0; Major Revision: 0; Minor Revision: 3
- Consecutive frozen-PDF count: `0/8`

| Element | Label |
|---|---|
| Title | Minor Revision |
| Abstract | Accept |
| Core claim | Accept |
| Contributions | Accept |
| Experimental question | Accept |
| Design | Accept |
| Controls | Minor Revision |
| Decision rule | Accept |
| Result evidence | Accept |
| Related work | Accept |
| Conclusion | Accept |
| Figure 1 | Accept |
| Table I | Accept |
| Table II | Accept |
| Table III | Accept |
| Table IV | Accept |
| Table V | Accept |
| Format | Accept |
| Readability | Minor Revision |

## Non-Accept findings

### Title — Minor Revision

- Locator: PDF p. 1, title.
- Premise: the title should identify the observed construct without implying that Connected's condition-level network transfer volume was reproduced or decomposed.
- Failure chain: the title foregrounds network transfer volume, while p. 4, Section IV-B defines application data on two scheduled connections and excludes protocol, retransmission, storage-internal, and ambient traffic. Two runs can therefore have the same Tables IV--V application bytes but different transfer volumes.
- Suggested correction: qualify the title with connection-position application bytes.

### Controls — Minor Revision

- Locator: PDF p. 4, Section IV-A, paragraph beginning “Both Data Sources”; p. 5, Section IV-C, paragraph beginning “The executable”.
- Premise: a semantic-correctness oracle should have provenance independent of the evaluated executable.
- Failure chain: the PDF gave the expected result length and digest without naming the independent production procedure. If the same faulty executable produced both the expected and observed outputs, all digest checks could pass for an incorrect literal-`ERROR` result.
- Suggested correction: state the independent pre-campaign oracle procedure.

### Readability — Minor Revision

- Locator: PDF p. 1, Abstract and Introduction opening; p. 5, Section V; p. 7, Discussion opening and Conclusion.
- Premise: later sections should add interpretation rather than repeat the same result and boundary statements.
- Failure chain: the two byte lengths, absent-versus-complete first connection, and non-decomposition/non-placement boundary recur in each listed location; removing repeated exposition would leave the question, rule, evidence, and scope intact.
- Suggested correction: retain the identities in the method and use shorter cross-referenced interpretation later.

## Disposition

The title was retained because the user required the existing title and broad structure to remain stable; the abstract, method, and conclusion already delimit the metric. Oracle provenance was added to Section IV-A. Repeated statements were retained where they independently bound the abstract, visual evidence, analysis, discussion, and conclusion. This review cannot count because the PDF changed.
