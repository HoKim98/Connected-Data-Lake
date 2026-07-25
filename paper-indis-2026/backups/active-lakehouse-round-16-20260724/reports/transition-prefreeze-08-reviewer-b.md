# Transition pre-freeze PDF-only review 08-B

- PDF SHA-256: `9a7c2c139353cd856b9b8d7b5a1df54a021cc05f086ee0679787ce47ff3ccab7`
- Input available to reviewer: immutable `main.pdf` only
- Pages read: 1--8
- Accept: 13
- Minor Revision: 10
- Major Revision: 2
- Reject: 0

| Element | Label | Non-Accept location and failure chain |
|---|---|---|
| Title | Minor Revision | p.1 versus pp.5--6: the preserved title is broader than application records and target materialization. |
| Abstract | Minor Revision | p.1: the predecessor condition total and the tested downstream record were not separated as different observation objects. |
| Core claim | Minor Revision | pp.1--2, 5, 7: “record” could include condition/input-copy metadata, which would itself identify the upstream state; the tested data projection must be explicit. |
| Contributions | Major Revision | p.2: deterministic filtering of identical copies makes output equality immediate unless the new knowledge is stated as an audit of the predecessor measurement projection. |
| Hypothesis/question | Accept | |
| Terminology | Minor Revision | pp.5--7: `movement` could imply exclusive relocation although the original source remains present; T2 is target materialization/replication. |
| Figure 1 | Accept | |
| Table I | Accept | |
| Table II | Accept | |
| Table III | Accept | |
| Table IV | Accept | |
| Table V | Accept | |
| Experimental design | Accept | |
| Controls | Accept | |
| Decision rule | Accept | |
| Results | Accept | |
| Network analysis | Major Revision | pp.5--7: a condition total could distinguish F1 from F4, so the paper must not infer non-identification from Connected's total; only the Result Return data projection is tested. |
| Storage analysis | Minor Revision | pp.5--7: target presence and input-copy selection change together; the result is ordered target materialization, not a placement effect. |
| Related work | Minor Revision | pp.3--4: the identifiability/provenance problem is not directly compared with an observation-projection literature. |
| Discussion | Minor Revision | pp.6--7: adding input-source metadata would make the downstream record identifying; the dependence on a data-only record projection should be discussed. |
| Conclusion | Minor Revision | p.7: the target-local choice must be stated as following target materialization, not caused by placement alone. |
| Scope/causality | Accept | |
| Reproducibility | Accept | |
| Format | Minor Revision | pp.3--7: long all-cap captions combine legends and decision rules. |
| Readability | Minor Revision | pp.1--7: repeated byte representations and repeated identifiability statements obscure the total-versus-payload distinction. |

