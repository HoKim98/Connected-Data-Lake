# Transition pre-freeze disposition 08

- Reviewed candidate PDF SHA-256: `9a7c2c139353cd856b9b8d7b5a1df54a021cc05f086ee0679787ce47ff3ccab7`
- PDF-only reviewers: `transition-prefreeze-08-reviewer-a.md` and `transition-prefreeze-08-reviewer-b.md`
- Independent predecessor-source gate: `transition-prefreeze-08-source-gate.md`
- Frozen: no
- Active consecutive count: `0/8`
- Coding time in this disposition: `0 s`
- Experiment time in this disposition: `0 s`

## Valid Major findings and disposition

1. **Condition-level total versus tested projection.** Both PDF-only reviewers correctly found that Connected's total network transfer volume and the present Result Return application-data observation had not been separated sharply enough. The manuscript now defines the tested data projection as payload bytes, framed-stream bytes, application-frame count, and result digest. It excludes record, condition, input-copy, and target-state metadata. Connected's condition total remains a predecessor observation boundary; it is not reconstructed, compared, held equal, decomposed, or tested for upstream-state determinacy.
2. **Contribution beyond deterministic output equality.** The deterministic equality of the filtered output is now identified as the semantic control. The tested counterexample is the many-to-one relation from two different source--server connection states to the same data-only Result Return projection.
3. **Supplementary-material acquisition path.** The introduction now names both exact archive files as part of the INDIS supplementary-material bundle co-submitted with the paper. Analysis Boundaries gives their SHA-256 digests and states that they contain the frozen specification, physical manifest, complete role records, checksum index, executable, validation decisions, and inspection instructions.

## Other valid findings and disposition

- The manuscript distinguishes the fixed input byte value from the changed input-copy identity.
- The not-opened predicate requires a frozen role assignment with neither listener nor dial target, endpoint inapplicability, no open or accept event, and zero counters. It remains an application-role observation rather than a host-wide traffic claim.
- T2 is now described as target materialization and full-object transfer while the original source remains present. It is not described as migration, relocation, or exclusive movement.
- Discussion states that adding condition or input-copy metadata would distinguish the records; the counterexample applies only to the explicitly defined data projection.
- The title, author and funding block, eight major sections, one figure, and five tables remain unchanged.

The predecessor-source gate accepted all 37 consolidated source claims. Because the manuscript source changed after the reviewed SHA, this candidate is not frozen and none of these checks counts toward the required eight consecutive same-SHA rounds.
