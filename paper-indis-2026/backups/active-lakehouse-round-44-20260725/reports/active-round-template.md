# Active Frozen-PDF Review-Attempt Template

This template is instantiated separately for every review attempt, including an
attempt that does not qualify. It contains no paper result, review label, or
frozen-PDF identity. Replace placeholders only with evidence from the active
attempt. Do not add an overall verdict, aggregate score, recommendation, or
ranking.

## Round Identity and Input Isolation

- Attempt identifier: `<attempt-001 and monotonically increasing>`
- Consecutive qualifying count before this attempt: `<integer 0-7>`
- Reviewer A identifier: `<independent reviewer identifier>`
- Reviewer B identifier: `<independent reviewer identifier>`
- Independent adjudicator identifier: `<identifier distinct from all reviewers>`
- Independent milestone auditor identifier: `<identifier distinct from all reviewers and the adjudicator>`
- Independent process-closure auditor identifier:
  `<identifier distinct from both reviewers, adjudicator, and milestone auditor>`
- Frozen PDF path supplied to reviewers: `<path>`
- Freeze-evidence path supplied only to the adjudicator, milestone auditor, and
  process-closure auditor: `<path>`
- Attempt report directory:
  `paper-indis-2026/reports/attempt-<monotonic-number>/`
- Prior-attempt reports supplied to reviewers: `No`
- Manuscript source supplied to reviewers: `No`
- Bibliography or supplementary material supplied to reviewers: `No`
- Author explanation, expected finding, or review hint supplied to reviewers: `No`

### PDF-only isolation checks

- [ ] Each reviewer received only one immutable PDF.
- [ ] Reviewer A and Reviewer B have different identifiers and were evaluated
      independently.
- [ ] Each reviewer inspected every page of that PDF.
- [ ] Reviewers could not inspect manuscript source, experiment records,
      milestone records, prior reviews, adjudications, or freeze evidence.
- [ ] Reviewer A and Reviewer B did not receive one another's observations.
- [ ] No prompt stated an expected label, expected conclusion, prior criticism,
      or preferred disposition.

## Neutral PDF-only Reviewer Prompt

> Act as an independent adversarial reviewer of the attached workshop paper.
> Inspect the attached PDF from the first page through the last page. Use no
> source file, supplementary file, prior review, author explanation, external
> hint, or expected conclusion. Evaluate every one of the 114 applicable milestones and
> every element listed in the element table independently with exactly one of
> these labels: `Accept`, `Minor Revision`, `Major Revision`, or `Reject`. For
> a process-only milestone, evaluate only its manuscript-visible requirement or
> claim; do not invent external process evidence. If the PDF makes no such
> process assertion and contains no contradiction, `Accept` means only that no
> PDF-visible violation exists; it does not certify external compliance. Do not
> provide an overall
> verdict, score, recommendation, or ranking. For every label other than
> `Accept`, identify the exact PDF page and the applicable section, table,
> figure, or equation; state the violated premise or evaluation requirement;
> and give a reproducible counterexample or logical failure chain. Absence of a
> mandatory claim, contribution, hypothesis, experiment, measurement, result,
> or conclusion is a defect at its actual severity and is not `Accept` merely
> because the PDF omits it. The optional theorem row is `Accept` only if the PDF
> makes no theorem or formal-proposition claim. Do not infer text, locations,
> evidence, or claims that are absent from the PDF.

## Reviewer Element Table

Create one completed copy of this table and one completed copy of the canonical
114-milestone table for each reviewer. Every row receives one independent label.
Required content that is absent is labeled according to its actual severity.
Only E06 may be `Accept` for verified absence of a theorem or formal-proposition
claim.

| Element ID | Independently evaluated element | Label (`Accept`, `Minor Revision`, `Major Revision`, `Reject`) | PDF page and local anchor | Evidence-based rationale | Non-`Accept` finding ID(s) |
|---|---|---|---|---|---|
| E01 | Title |  |  |  |  |
| E02 | Abstract |  |  |  |  |
| E03 | Core claim |  |  |  |  |
| E04 | Core contribution or contributions |  |  |  |  |
| E05 | Main hypothesis |  |  |  |  |
| E06 | Theorem, formal proposition, or absence of such a claim |  |  |  |  |
| E07 | Experimental question and purpose |  |  |  |  |
| E08 | Experimental design |  |  |  |  |
| E09 | Treatment and controlled variables |  |  |  |  |
| E10 | Baseline and comparison validity |  |  |  |  |
| E11 | Measurement definition and validity |  |  |  |  |
| E12 | Statistical decision rule |  |  |  |  |
| E13 | Reported measurements and numerical consistency |  |  |  |  |
| E14 | Interpretation and evidence scope |  |  |  |  |
| E15 | Related work and novelty boundary |  |  |  |  |
| E16 | Background source grounding and taxonomy-only distinction |  |  |  |  |
| E17 | Discussion |  |  |  |  |
| E18 | Conclusion |  |  |  |  |
| E19 | Figure content and self-contained caption |  |  |  |  |
| E20 | Table content and self-contained captions |  |  |  |  |
| E21 | Cross-element consistency |  |  |  |  |
| E22 | Page format and venue fit |  |  |  |  |
| E23 | Visual legibility |  |  |  |  |
| E24 | Top-to-bottom readability |  |  |  |  |
| E25 | Citation and reference presentation |  |  |  |  |

## Non-`Accept` Exact-Evidence Records

Complete one record per non-`Accept` reviewer element, reviewer milestone, or
milestone-auditor row. Do not merge separate failures.

### Finding `<evaluator-id>-<sequential-number>`

- Evaluator identifier: `<reviewer or milestone-auditor identifier>`
- Item ID: `<E01-E25, G01-G45, G47-G50, U01-U51, or T01-T14>`
- Milestone ID, if applicable: `<Gxx, Uxx, Txx, or N/A>`
- Label: `<Minor Revision | Major Revision | Reject>`
- Evidence class: `<PDF-facing | process-only>`
- Exact PDF page: `<one-based page number | Not applicable for process-only>`
- Exact section or subsection: `<printed heading or N/A>`
- Exact table: `<printed table number or N/A>`
- Exact figure: `<printed figure number or N/A>`
- Exact equation: `<printed equation number or N/A>`
- Exact process-evidence path and local anchor:
  `<required for process-only; otherwise N/A>`
- Exact phrase or visible feature:
  `<short PDF locator | Not applicable for process-only>`
- Violated premise or requirement: `<specific premise or requirement>`
- Reproducible counterexample: `<steps and observable contradiction, or N/A>`
- Logical failure chain: `<premises -> failed inference -> unsupported claim>`
- Evidence needed to falsify this finding:
  `<specific PDF or immutable freeze-evidence item>`

## Independent Adjudication

Adjudication has two phases. Phase A begins only after both reviewers finish and
covers every reviewer non-`Accept` finding. The milestone auditor then completes
the independent 114-row audit without inheriting any reviewer label. Phase B
covers every milestone-auditor non-`Accept` finding. In both phases the
adjudicator receives only the frozen PDF, immutable freeze evidence, and the
applicable finding records. The adjudicator does not rewrite a finding for
convenience and does not invalidate a finding because a repair would be
expensive. A finding may be invalidated only when its claimed location or
content is absent, or when the frozen PDF or immutable freeze evidence directly
disproves the stated reading.

### Input-integrity checks

- [ ] The adjudicator is independent of Reviewer A and Reviewer B.
- [ ] The adjudicator used the same frozen-PDF bytes supplied to both reviewers.
- [ ] The adjudicator verified the frozen-PDF SHA-256 before examining findings.
- [ ] Phase A gives every reviewer non-`Accept` finding exactly one
      adjudication record before the milestone audit begins.
- [ ] Phase B gives every milestone-auditor non-`Accept` finding exactly one
      adjudication record before process closure.

### Adjudication record `<finding-id>`

- Reviewer finding ID: `<finding-id>`
- Frozen-PDF SHA-256 verified: `<exact SHA-256>`
- Evidence class: `<PDF-facing | process-only>`
- Claimed page exists: `<Yes | No | Not applicable for process-only>`
- Claimed local anchor exists: `<Yes | No | Not applicable>`
- Claimed phrase or visible feature is present:
  `<Yes | No | Not applicable for process-only>`
- Stated premise or requirement is accurate: `<Yes | No>`
- Counterexample or failure chain is reproducible: `<Yes | No>`
- Evidence directly refuting the finding:
  `<exact PDF or immutable freeze-evidence location | None>`
- Finding validity: `<Valid | Invalid>`
- If invalid, permitted invalidation basis:
  `<nonexistent PDF/process location or content | PDF/immutable freeze evidence directly disproves reading>`
- Retained element label when valid:
  `<Minor Revision | Major Revision | Reject | Not applicable>`
- Adjudication rationale: `<evidence-bound rationale>`

## Canonical 114-Milestone Table

Create three independently completed copies: one for Reviewer A using only the
PDF, one for Reviewer B using only the PDF, and one for the milestone auditor.
No row may inherit a label from an earlier attempt, and no rows may be combined.
Each row receives exactly one of `Accept`, `Minor Revision`, `Major Revision`,
or `Reject`. Every non-`Accept` row references a complete exact-evidence record.
The two reviewers evaluate manuscript-visible compliance only. The milestone
auditor uses the frozen PDF and only the narrowly required evidence for each
non-PDF condition: supplied predecessor papers, immutable author/funding
baseline, nomenclature and citation evidence, contrib-only implementation and
round-ledger evidence, user-instruction chronology, available-skill inventory and
skill-compliance record, pre-freeze record, complete action and time ledgers,
attempt reports, immutable freeze evidence, and backups. Process-only findings
cite exact evidence paths rather than inventing PDF locations. For process-only
rows, a reviewer label covers only PDF-visible compliance; the milestone
auditor's label covers actual process compliance.

| Milestone | Independently verified requirement | Label (`Accept`, `Minor Revision`, `Major Revision`, `Reject`) | Exact PDF or process-evidence location | Non-`Accept` finding ID(s) |
|---|---|---|---|---|
| G01 | Expert readership |  |  |  |
| G02 | Scientific core claim |  |  |  |
| G03 | Anticipated reviewer attacks |  |  |  |
| G04 | Intuitive and readable writing |  |  |  |
| G05 | No claim beyond evidence |  |  |  |
| G06 | Paper rather than technical documentation |  |  |  |
| G07 | No deceptive or meta-self-promotional prose |  |  |  |
| G08 | Restrained abbreviations |  |  |  |
| G09 | Visuals alone communicate the result |  |  |  |
| G10 | Visuals avoid prose-as-layout |  |  |  |
| G11 | Concise abstract |  |  |  |
| G12 | No reading instructions |  |  |  |
| G13 | Paragraph length |  |  |  |
| G14 | Abstract consistency and 250–300 words |  |  |  |
| G15 | Concise sentences |  |  |  |
| G16 | Limit discussion serves claim testing |  |  |  |
| G17 | Plain academic style |  |  |  |
| G18 | Follow-up independence and predecessor distinction |  |  |  |
| G19 | Short general section titles |  |  |  |
| G20 | Foundational or integrated contribution stated |  |  |  |
| G21 | No unused implementation features |  |  |  |
| G22 | Avoid unnecessary abbreviations |  |  |  |
| G23 | Top-to-bottom rendered-format review |  |  |  |
| G24 | Self-reference uses “paper” consistently |  |  |  |
| G25 | Detailed experimental environment |  |  |  |
| G26 | Venue-appropriate style |  |  |  |
| G27 | Consistent terminology and numbered coins |  |  |  |
| G28 | No difficult sentence in full reading |  |  |  |
| G29 | Tables fill their declared column width |  |  |  |
| G30 | Academic terminology over technical jargon |  |  |  |
| G31 | Open-source link only in an introduction endnote |  |  |  |
| G32 | Nomenclature file complete |  |  |  |
| G33 | First-use expansion of nonstandard terms |  |  |  |
| G34 | Every visual defines its terms |  |  |  |
| G35 | Abstract order |  |  |  |
| G36 | Introduction lists proven contributions |  |  |  |
| G37 | Prior-work distinction confined to the Related Work taxonomy |  |  |  |
| G38 | Contributions stay within guarantee scope |  |  |  |
| G39 | Author, affiliation, funding, and formatting unchanged |  |  |  |
| G40 | No generic Limitations section or defensive prose |  |  |  |
| G41 | Clear simple evaluation and new approach |  |  |  |
| G42 | Evaluation purpose, hypothesis, result, and scope are sufficient |  |  |  |
| G43 | Deconstruct rather than combine concepts |  |  |  |
| G44 | Avoid sprawling component combinations |  |  |  |
| G45 | Approach valuable before experiment execution |  |  |  |
| G47 | Scope is narrow and every claim is provable |  |  |  |
| G48 | Practical experiment conditions |  |  |  |
| G49 | Deconstructive claim yields performance decomposition or improvement |  |  |  |
| G50 | No code or implementation detail in paper |  |  |  |
| U01 | Git is permanently prohibited |  |  |  |
| U02 | Connectable source basis is the master branch |  |  |  |
| U03 | Earlier request not to add an experiment |  |  |  |
| U04 | Preserve the paper’s large structure and refine expressions |  |  |  |
| U05 | Two 2026 predecessor papers control terminology |  |  |  |
| U06 | Broad related work and no duplicate novelty claim |  |  |  |
| U07 | INDIS 2026, network plus data, eight-page paper |  |  |  |
| U08 | Exact author and funding block |  |  |  |
| U09 | Replace inherited experiment and analysis with a core-concept experiment |  |  |  |
| U10 | Complete the paper and repeat eight adversarial PDF reviews |  |  |  |
| U11 | Authorized additional SSH experiment resource |  |  |  |
| U12 | One-hour allocation for each experiment round |  |  |  |
| U13 | Network-bandwidth plot as the main experiment |  |  |  |
| U14 | Performance improvement is the primary result |  |  |  |
| U15 | Discard all assistant-designed experiments and byte-centered analysis |  |  |  |
| U16 | Do not repeat an old compute-pulls-data question |  |  |  |
| U17 | Reader-centered experimental presentation |  |  |  |
| U18 | Use only Connected's explicit future work as the experimental question |  |  |  |
| U19 | Create an isolated PVC for the experiment |  |  |  |
| U20 | Use a Kubernetes kubeconfig for the experiment |  |  |  |
| U21 | Keep the manuscript focused on the positive result |  |  |  |
| U22 | Proceed without asking the user questions |  |  |  |
| U23 | Every paper component focuses on network-performance improvement |  |  |  |
| U24 | Exclude network-driver and firmware identifiers from the paper |  |  |  |
| U25 | Keep standard network and object-storage terms abbreviated |  |  |  |
| U26 | Make the abstract self-contained for readers unfamiliar with the predecessors |  |  |  |
| U27 | Explain eDMA's experimental role in the abstract and introduction |  |  |  |
| U28 | Ground the abstract in field-standard scientific framing |  |  |  |
| U29 | Provide a standalone background section |  |  |  |
| U30 | Present the Ops–Dev dual-layer separation as Connected's background contribution |  |  |  |
| U31 | Give workshop readers a complete and accessible background |  |  |  |
| U32 | Keep every active milestone and checklist item unchecked until all comply |  |  |  |
| U33 | Keep statistical significance out of the abstract |  |  |  |
| U34 | Exclude limitation narratives from the paper |  |  |  |
| U35 | Write an argumentative research paper rather than defensive technical documentation |  |  |  |
| U36 | Challenge established expectations and contribute new knowledge |  |  |  |
| U37 | Leave reviewer defense outside the manuscript |  |  |  |
| U38 | Keep the manuscript discovery-centered and omit outlier-analysis narrative |  |  |  |
| U39 | Accelerate a practical data-lake operation with Wasm and eDMA |  |  |  |
| U40 | Demonstrate acceleration on a practical open-source data-lake or lakehouse stack |  |  |  |
| U41 | Exclude guideline item 46 for this paper |  |  |  |
| U42 | Keep implementation under contrib and enforce round boundaries |  |  |  |
| U43 | Use only the mobilex context from the local kubeconfig |  |  |  |
| U44 | Exclude desktop nodes from the experiment |  |  |  |
| U45 | Admit exact same-rack Control Plane nodes |  |  |  |
| U46 | Continue every internal round toward paper completion and terminate only after eight qualifying reviews of one unchanged final PDF |  |  |  |
| U47 | Terminate only after eight consecutive validations |  |  |  |
| U48 | Prohibit intentional blank space |  |  |  |
| U49 | Exempt experiment runtime and continue manuscript work |  |  |  |
| U50 | Eight reviews cannot validate an incomplete paper |  |  |  |
| U51 | Confine every prior-work distinction to the taxonomy |  |  |  |
| T01 | Final PDF freeze |  |  |  |
| T02 | Eight consecutive same-SHA PDF review rounds |  |  |  |
| T03 | Per-round coding limit and experiment-runtime exemption |  |  |  |
| T04 | Multiple independent PDF-only reviewers in every review attempt |  |  |  |
| T05 | Element-wise labels and no overall verdict or score |  |  |  |
| T06 | Complete evidence for every non-Accept finding |  |  |  |
| T07 | Separate independent adjudication |  |  |  |
| T08 | Qualifying-round threshold and exact eight-round stop |  |  |  |
| T09 | Markdown reports |  |  |  |
| T10 | Backup after every review attempt |  |  |  |
| T11 | Applicable SKILL.md compliance |  |  |  |
| T12 | Independent milestone verification in every round |  |  |  |
| T13 | H2 milestone records and numbered modification history |  |  |  |
| T14 | Later user requirements recorded before disposition |  |  |  |

## Coding Ledger and Experiment Runtime Record

- Attempt UTC start: `<YYYY-MM-DDTHH:MM:SSZ>`
- Attempt UTC hard stop: `<YYYY-MM-DDTHH:MM:SSZ>`
- Attempt UTC close: `<YYYY-MM-DDTHH:MM:SSZ>`
- Coding, modification, and debugging limit: `3600 s`
- Experiment runtime: `<seconds, exempt from coding limit>`

| Interval | Activity class (`coding` or `experiment runtime`) | UTC start | UTC stop | Coding-charge seconds | Evidence location |
|---|---|---|---|---:|---|
| `<01>` |  |  |  |  |  |

- Coding total: `<integer seconds; use 0 when none>`
- Exempt experiment runtime total: `<integer seconds; use 0 when none>`
- [ ] Every coding, modification, debugging, and experiment-runtime interval is present.
- [ ] No manuscript, proposal, evidence-reading, PDF-inspection, or review time
      is falsely charged as coding or experiment time.
- [ ] No coding or debugging is hidden under a non-coding activity class.
- [ ] Combined charged total is at most `3600 s`.
- [ ] Coding stopped safely at or before the hard stop; any experiment that
      continued beyond it was already launched and remained unpolled.

## Same-SHA and Backup Checks

- Expected frozen-PDF SHA-256: `<64 lowercase hexadecimal characters>`
- PDF byte size: `<integer bytes>`
- PDF page count: `<integer>`
- Freeze UTC: `<YYYY-MM-DDTHH:MM:SSZ>`
- Pre-attempt PDF SHA-256: `<SHA-256>`
- Reviewer A input PDF SHA-256: `<SHA-256>`
- Reviewer B input PDF SHA-256: `<SHA-256>`
- Adjudicator input PDF SHA-256: `<SHA-256>`
- Milestone-auditor input PDF SHA-256: `<SHA-256>`
- Post-attempt PDF SHA-256: `<SHA-256>`
- Attempt-backup PDF SHA-256: `<SHA-256>`
- Attempt-backup path: `<monotonically numbered immutable backup path>`
- Attempt-backup UTC: `<YYYY-MM-DDTHH:MM:SSZ>`
- Attempt-backup governing-source identity record: `<path and SHA-256>`
- Attempt-backup result-binding identity record: `<path and SHA-256>`
- Attempt-backup freeze-evidence identity record: `<path and SHA-256>`

- [ ] The pre-attempt, Reviewer A input, Reviewer B input, adjudicator input,
      milestone-auditor input, post-attempt, and attempt-backup PDF SHA-256
      fields are each identical to the expected frozen-PDF SHA-256. The
      governing-source, result-binding, and freeze-evidence identity records
      retain their own independently verified SHA-256 values.
- [ ] The PDF remained byte-identical throughout the round.
- [ ] The numbered backup was created for this attempt, whether qualifying or
      nonqualifying.
- [ ] The pre-review backup contains the frozen PDF, governing source,
      bibliography, nomenclature, result binding, and immutable freeze-evidence
      record.
- [ ] No earlier attempt report or backup was overwritten.

## Provisional Consecutive-Qualifying Calculation

Complete these mechanical checks after both adjudication phases and before
process closure. They are not an overall review field. Every failed check makes
the provisional disposition nonqualifying. The process-closure auditor verifies
this completed calculation; the calculation is not changed after that audit.

- [ ] Every reviewer element has exactly one permitted label.
- [ ] Reviewer A assigned exactly one permitted label to every milestone.
- [ ] Reviewer B assigned exactly one permitted label to every milestone.
- [ ] The milestone auditor assigned exactly one permitted label to every
      milestone.
- [ ] Every valid non-`Accept` finding has exact location, premise, and
      reproducible counterexample or logical failure chain.
- [ ] No valid reviewer element, reviewer milestone, or auditor milestone is
      labeled `Major Revision`.
- [ ] No valid reviewer element, reviewer milestone, or auditor milestone is
      labeled `Reject`.
- [ ] The least favorable valid label is `Accept` or `Minor Revision`.
- [ ] Every identity, isolation, adjudication, time-ledger, same-SHA, backup, and
      report-path check above passed.
- [ ] If the previous consecutive count is greater than zero, this PDF SHA-256
      matches the immediately preceding attempt and that attempt qualified.
- Previous consecutive qualifying count: `<integer 0-7>`
- Provisional attempt disposition: `<Qualifying | Nonqualifying>`
- Provisional consecutive qualifying count:
  `<previous + 1 for Qualifying; 0 for Nonqualifying>`

If any PDF byte changes, the provisional count is `0/8` on the new PDF. If any
valid `Major Revision` or `Reject` remains, the attempt is provisionally
nonqualifying and its provisional count is `0/8`. Its reports and numbered
backup remain required.

## Independent Process-Closure Attestation and Final Commit

The process-closure auditor acts only after the provisional calculation above is
complete. The auditor receives the immutable freeze-evidence bundle and verifies
all preceding attempt evidence, every label, and the provisional mechanical
decision. The closure report, including the final commit below, is written after
every other attempt record and is the final, deliberately nonrecursive Markdown
record. Nothing in the attempt may change after it is written.

- Closure-auditor identifier: `<same distinct identifier declared above>`
- Closure report path:
  `paper-indis-2026/reports/attempt-<number>/process-closure.md`
- Continuity predecessor:
  `<pre-freeze gate path for first attempt | immediately preceding attempt path>`
- [ ] Both reviewer reports exist in the declared attempt report directory.
- [ ] Every Reviewer A and Reviewer B element row has exactly one permitted
      label.
- [ ] Every Reviewer A and Reviewer B milestone row has exactly one permitted
      label.
- [ ] Every independent milestone-auditor row has exactly one permitted label.
- [ ] Every valid non-`Accept` finding has the required complete exact-evidence
      record.
- [ ] Adjudication Phase A covers every reviewer non-`Accept` finding.
- [ ] The independent 114-milestone audit exists and combines no rows.
- [ ] Adjudication Phase B covers every milestone-auditor non-`Accept` finding.
- [ ] The coding ledger is complete and at most `3600 s`; experiment runtime is recorded separately.
- [ ] The same-SHA and pre-review-backup checks above all pass.
- [ ] Every required attempt record other than this closure report is Markdown
      under `paper-indis-2026/reports/attempt-<number>/`.
- [ ] The provisional disposition and count are mechanically reproducible from
      the completed checks and permitted labels.
- [ ] The continuity predecessor exists, and no review attempt, PDF change,
      valid finding, provisional disposition, or count transition was skipped.
- [ ] The closure auditor is distinct from both reviewers, the adjudicator, and
      the milestone auditor.

Every checkbox, final-commit field, and conditional check in this entire closure
section, including the fields below, is mandatory when applicable. Compute
`Process-closure result` only after populating the entire section. It may be
`Pass` only when every unconditional checkbox passes, final-commit equality is
`Pass`, and the exact-stop check is either `Pass` at `8/8` or correctly `N/A` at
`0/8`--`7/8`. If any required field is blank, any checkbox fails, or `N/A` is
used outside those stated cases, `Process-closure result` is `Fail`, the final
attempt disposition is `Nonqualifying`, and the final consecutive qualifying
count is `0/8`. When closure is `Fail`, final-commit equality is `N/A` and the
exact-stop check is `N/A`.

- Process-closure result: `<Pass | Fail>`
- Final attempt disposition:
  `<provisional disposition when closure is Pass | Nonqualifying when closure is Fail>`
- Final consecutive qualifying count:
  `<provisional count when closure is Pass | 0 when closure is Fail>`
- Final-commit equality:
  `<Pass when closure is Pass and both final values are byte-for-byte identical to the provisional values | N/A only when closure is Fail>`
- Exact-stop check:
  `<Pass when the final count is 8/8 and the sequence is closed without another attempt | N/A only when the final count is 0/8--7/8>`
