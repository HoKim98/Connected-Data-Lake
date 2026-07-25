# Pre-freeze PDF-only adversarial review 03-A

- Status: non-counting; superseded by revision
- PDF SHA-256: `b1c2cdaff9fc8744b9fe591fc961cbe458189dbc9c701788a8f0e48acaf153cf`
- Input to reviewer: immutable PDF only
- Pages visually read: 1--8
- Labels: Reject 0; Major Revision 3; Minor Revision 4; Accept 12
- Consecutive count: `0/8`

| Element | Label |
|---|---|
| Title | Accept |
| Abstract | Minor Revision |
| Core claim | Accept |
| Contributions | Major Revision |
| Experimental question | Accept |
| Design | Major Revision |
| Controls | Minor Revision |
| Decision rule | Accept |
| Result evidence | Major Revision |
| Related work | Accept |
| Conclusion | Accept |
| Figure 1 | Accept |
| Table I | Accept |
| Table II | Accept |
| Table III | Accept |
| Table IV | Minor Revision |
| Table V | Accept |
| Format | Accept |
| Readability | Minor Revision |

## Major findings

### Contributions

- Locator: p. 2, Section I contribution bullets; p. 7, Section VII, paragraphs 2--4.
- Premise: contributions must not imply behavior of a named system when the experiment is a constructed role-level dataflow.
- Failure chain: the paper says it instantiates roles rather than either implementation. An actual Ceph-backed deployment may add caching, replication, internal calls, or other paths while retaining those roles. The four custom-substrate observations therefore do not establish implementation behavior.
- Minimal correction: validate the actual stack or frame the contribution solely as a role-level endpoint-accounting result.

### Design

- Locator: p. 2, Section I, paragraph beginning “The experiment instantiates”; p. 5, Section IV-C; p. 6, Table III.
- Premise: a lineage-framed system design requires either construct equivalence or a non-system claim.
- Counterexample: Connected's Ceph-backed topology could add physical paths while the custom three-node substrate continues to produce Table IV.
- Minimal correction: perform actual-stack validation or state that the construction supports no implementation inference.

### Result evidence

- Locator: p. 5, Section IV-C companion-archive paragraph; p. 5, Section V; p. 6, Table IV.
- Premise: exact-byte claims must be auditable in the PDF or attached artifact.
- Failure chain: the reviewer treated `input` and `result` aliases as hiding the numbers and noted that the PDF has no external artifact locator.
- Minimal correction: expose numeric meanings and digest status per attempt and identify the submitted supplement.

The Table IV portion of this finding is directly answered by the caption, which defines `input` as 31,788,301,041 B and `result` as 6,966,888 B. The revision nevertheless adds per-connection digest-pass state and retains the archive digest.

## Minor findings

- **Abstract, p. 1:** predecessor setup was considered too detailed. The 293-word abstract was retained because it follows problem--gap--approach--result--contribution and remains within the guideline range.
- **Controls, pp. 5--6:** one frozen order and warm cache do not estimate repeatability or cold-path behavior. The paper already confines the decision to one realized block; the revision explains why one correct counterexample decides only the identification question.
- **Table IV, p. 6:** aliases were considered less direct than numeric cells. The caption's exact values remain, and the table now displays digest-pass state for every opened connection.
- **Readability, pp. 1, 5, 7:** boundary repetition was considered excessive. Boundary statements remain where necessary to constrain claims independently.
