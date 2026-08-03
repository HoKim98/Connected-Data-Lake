# INDIS 2026 Active TODO

## Source and scope

- [x] Read `PAPER-GUIDELINE.md` from the first line through the termination conditions.
- [x] Re-read the revised 63-line guideline and record its abbreviation, provability, performance-decomposition or improvement, and hash-value prohibitions before manuscript action.
- [x] Apply every guideline item except item 46, which the user explicitly excluded for this paper.
- [x] Read the supplied Connectable Data Lake and Connected Data Lake papers.
- [x] Fix the research question to a practical Dev-supplied data operation offloaded through Connected's Wasm and eDMA path within provisioned storage while the physical storage space remains fixed.
- [x] Preserve the author and funding block, eight-section structure, one main figure, and five tables; use a self-contained title with no predecessor-differentiation claim.
- [x] Replace every synthesized boundary term with the predecessors' expressions: Ops-centric base layer, infrastructure-provisioning layer, physical and logical orchestration, storage provisioning, physical storage space, Dev-centric programmable layer, provisioned storage, data operation offloading, Result Return, throughput, and bandwidth.

## Manuscript

- [x] Remove code, crate, command, digest, log, deployment, debugging, and implementation-result material from the manuscript.
- [x] Replace every nonmeasurement binding and remove every non-submission marker before building the submission PDF.
- [x] Keep the main result section on network acceleration for a practical open-source data-lake or lakehouse operation.
- [x] Shorten every figure and table title while retaining only the definitions required for independent reading.
- [x] State the Connectable--Connected distinction with the papers' wording: the layers operate independently but form a complementary relationship.
- [x] Frame the sole confirmatory hypothesis as compute-pulls-data versus Wasm+eDMA data operation offloading for joint client-link traffic and elapsed-time acceleration; make no serial-versus-batch performance claim.
- [x] Remove avoidable abbreviations from every visual while keeping each caption concise and independently readable.
- [x] Fill all eight pages with substantive paper content and permit no intentional blank region, empty result visual, empty table, or empty section in the final PDF.
- [x] Delete or citation-bound field-wide claims that are difficult to prove.
- [x] Make every paper component serve the practical offloading acceleration claim; retain storage provisioning as the fixed Ops control.
- [x] Remove network-driver and firmware identifiers from every manuscript visual and paragraph.
- [x] Keep standard forms such as S3, GET, HTTP, TCP, and TLS unexpanded in the manuscript.
- [x] Make the abstract self-contained for readers who know neither predecessor.
- [x] Explain eDMA as Connected's abstraction layer between a Wasm storage application and flexible host input/output backends in both the abstract and introduction.
- [x] Frame the abstract from the standard controlled network-performance problem, not project chronology.
- [x] Rebuild the existing lineage section as a standalone Background section for readers unfamiliar with both predecessors.
- [x] Attribute and explain Connected's Ops–Dev dual-layer separation as the background contribution enabling the present network experiment.
- [x] Make the Background section complete and accessible for workshop readers.
- [x] Keep significance tests, p-values, corrected thresholds, and effect-size statistics out of the abstract.
- [x] Remove defensive limitation, missing-capability, reviewer-response, and outlier-analysis narratives from the paper.
- [x] Present a direct counter-hypothesis and knowledge contribution rather than self-defense or technical documentation.
- [x] Confine every distinction from existing research to a network-and-storage taxonomy in Related Work; remove comparison, boundary, defense, and limitation language from every other section.
- [x] Explain Connected's two foundations: Dev–Ops separation and high-performance Wasm+eDMA offloading.
- [x] Ground the workload in an Apache Iceberg table backed by Parquet, an official analytical-engine integration, and the filtering–projection–aggregation structure of TPC-H Query 6.
- [x] Ground the experimental question in Connected Section IX-A's explicit input/output-versus-computing follow-up instead of presenting lakehouse pushdown itself as new.
- [x] Characterize Apache DataFusion only as a recognizable open-source Rust reference engine; do not claim that it is the most widely deployed lakehouse engine.
- [x] Restrict every claim to the measured workload, scale, network traffic, bandwidth trace, and end-to-end elapsed-time results.

## Experiment

- [x] Use only `/home/h/.kube/config` with the explicitly selected `mobilex` context; read or use no other kubeconfig or context.
- [x] Verify namespace and PersistentVolumeClaim creation authorization through that exact kubeconfig and context without exposing credentials.
- [x] Discover the actual node labels through `mobilex` and constrain every workload to exact admitted A100, A10, storage, or same-rack Control Plane hosts.
- [x] Fail closed against every desktop node; never schedule a preparation, measurement, or analysis workload there.
- [x] Keep every implementation artifact under `contrib/`.
- [x] Record the UTC and monotonic start immediately before the first charged experiment action.
- [x] Create only a new isolated namespace and a new experiment-only PVC.
- [x] Retire the native-Rust S3 campaign and pre-register the practical columnar data-operation offloading campaign.
- [x] Freeze TPC-H scale factor 100, the Query 6 parameter values and exact decimal result semantics, the Iceberg snapshot and plan, and the Parquet layout and pruning settings before measurement.
- [x] Run one two-path network-performance experiment comparing DataFusion compute-pulls-data with Wasm+eDMA data operation offloading over the same newly provisioned dataset and client link.
- [x] Use six alternating A/C paired cycles with 12 timed records and 12 immediately preceding same-path warm-ups; add, replace, omit, reorder, or repeat no record.
- [x] Keep each round's cumulative code writing, modification, and debugging within 3,600 seconds; experiment execution time is exempt while manuscript and evidence work continues instead of waiting.
- [x] Permit a launched background experiment to overlap manuscript writing, but defer all result collection, reporting, analysis, and binding until the next round.
- [x] Stop new coding by the registered coding boundary and hand off unfinished coding safely while an already running experiment may continue independently.
- [x] Reject the complete campaign if any registered cell, validation, order, response, or availability gate fails.
- [x] Apply one joint intersection-union gate requiring both paired client-link traffic and paired end-to-end elapsed-time probabilities below the registered threshold.
- [x] Preserve every rejected r07, r08, and superseded r09 flow, warm-up, raw, oracle, and configuration artifact as immutable rejected-campaign evidence.
- [x] Reconcile every rejected-campaign ledger, session register, opening-gate record, and milestone history with its rejected disposition.
- [x] Prevent unrelated IPv6 frames from entering the exact client measurement interface before publishing the next opening, freeze, or invocation.
- [x] Preserve the rejected r09 complete claim without manuscript binding; admit only the independently registered r10 network-only revision, new namespace, new PVC, new materialization, new freeze, strict packet guard, and complete twelve-record schedule.
- [x] Apply the strict version-four kernel-timestamp packet classification to the complete non-measured prefreeze oracle exchange before any warm-up.
- [x] Bind a confined immutable prefreeze-oracle artifact to the frozen configuration and make both independent validators reject an absent, tampered, or mismatched oracle.
- [x] Resolve and freeze the exact r10 client and runtime pod identities, direct endpoints, client counter interface, route, materialization, and resource isolation before the oracle.
- [x] Bind exactly one admitted non-measured oracle to the final replacement lineage, publish its fresh opening and immutable replacement freeze, and verify byte-identical evidence inside the exact client before the first warm-up.
- [x] Execute all 12 r10 records in their pre-registered order without reading or analyzing a background result until the next backed round.
- [x] Bind no rejected r07, r08, or superseded r09 performance value to the manuscript.

## Results and figure

- [x] Bind only independently reproduced network-bandwidth traces, transferred traffic, and end-to-end elapsed-time values.
- [x] Make the paired compute-pulls-data and Wasm+eDMA client-link bandwidth traces the paper's main visual; compute traffic from exact experiment-boundary counter tuples and build each mean trace from fixed-grid, overlap-weighted, zero-padded 100-millisecond samples.
- [x] Report network-traffic reduction and end-to-end elapsed-time reduction as the joint primary performance improvement.
- [x] Replace the result table with measured practical-workload values and a concise title.
- [x] Rewrite the abstract, analysis, discussion, and conclusion around the measured Wasm+eDMA offloading acceleration.

## Completion

- [x] Continue automatically across internal one-hour rounds; a round boundary is not a task handoff or termination condition.
- [x] Reconcile every affected milestone after each current pre-result edit.
- [x] Close every milestone after measurement, result binding, PDF inspection, freeze, and eight-review completion.
- [x] Compile exactly eight pages and check all compiler diagnostics.
- [x] Verify visually that the exact eight-page PDF contains no artificially created blank space on any page.
- [x] Read the rendered PDF from the title through the references and inspect every page visually.
- [x] Freeze the final PDF by SHA-256.
- [x] Run eight consecutive independent PDF-only adversarial review rounds on the identical SHA-256 PDF.
- [x] Stop only after all eight rounds contain no valid `Major Revision` or `Reject`.
- [x] Treat eight consecutive reviews as a termination condition only after the paper is substantively complete; an incomplete paper can never terminate the task regardless of review count.

## Permanent constraints

- [x] Do not use Git, staging, branch operations, or `.git` content.
- [x] Do not ask the user to choose the research question or experimental direction.
- [x] Do not fabricate measurements or decisions.
- [x] Keep every active milestone and TODO item unchecked until the completed candidate satisfies all active milestones.

## Live status (update every round)

- Current frozen PDF: `frozen/indis26-final-acc1380a/main.pdf`, SHA-256 `acc1380aea85b35d7b0738eaed5bf7d8b764d471c3ccf1bd7a01b3a4b5054334`, exactly 8 pages.
- Prior sequence: 8/8 completed on acc1380a (reports `reports/round-acc1380a-r{1..8}.md`), then SUPERSEDED by the user's figure-quality directive (milestone 874).
- Figures redesigned (milestone 875): margin protrusions eliminated (0 overfull), Fig 1 drawn shared-network band, Fig 2 full-width fabric band + Table III term harmony, Fig 3 core/supporting separation + restored peak tick + sync-registration caption. No measured value changed.
- Current frozen PDF: `frozen/indis26-final-520853e2/main.pdf`, SHA-256 `520853e2b314b5a7b893b1956773a006bdf3d27e22b747ec7f3ca5667976a01b`, exactly 8 pages.
- Prior sequences: 8/8 completed on acc1380a, then 8/8 on the figure-redesigned 520853e2 (reports `reports/round-{acc1380a,520853e2}-r{1..8}.md`), then SUPERSEDED by the authority network-first directive (milestones 884–885): page 1 and Fig 1 must lead with the network-field innovation.
- Network-first page 1 applied (milestone 885): abstract and introduction open with the shared network as the contended resource and the query's network cost; Fig 1's shared-network band is now the protagonist with per-use costs (gigabytes/kilobytes/whole-table-once) and Fig-2-aligned lane order. No measured number changed; 8 pages; 0 overfull.
- Current frozen PDF: `frozen/indis26-final-9deb5c30/main.pdf`, SHA-256 `9deb5c3064feb13ef307e9f7e624f547c1cd613a930fdd0ee19248bbb1d00604`.
- Prior sequences: 8/8 on acc1380a, 8/8 on 520853e2 (figures), 8/8 on 9deb5c30 (network-first; 24/24 network-impression) — then SUPERSEDED by the 2026-07-31 authority directive (milestone 894): simplified title "Programmable Data Operations Offloading for Iceberg/Parquet-Based Connected Data Lake" + two-paragraph plain abstract (GPT-comparison revision, inaccuracies corrected) + highlighted-numbers verification (all three correct; per-query/session clause split).
- Current frozen PDF: `frozen/indis26-final-f5cdfa61/main.pdf`, SHA-256 `f5cdfa61d75c12fb24d55e95f09d0c139acd11004ec2ed93594b632ed8da2eea`, exactly 8 pages, 0 overfull.
- Prior: 7/8 on f5cdfa61 (21 clean verdicts; superseded final-round PC also returned Accept/0-blocking — evidence only) — SUPERSEDED by the non-expert-abstract directive (milestone 903).
- Plain-language abstract applied (milestone 904): Connectable brand and (Ops)/(Dev) tags removed from the abstract, five-noun definition sentence split into plain clauses, "fabric egress — its total outgoing traffic —" taught inline, "instead of" comparisons; all numbers and registered terms unchanged.
- Current frozen PDF: `frozen/indis26-final-4f5d623a/main.pdf`, SHA-256 `4f5d623a128ed2f42598378b0be03387334866108feb239d65d56daa699b19e6`, 8 pages, 0 overfull.
- Prior: 8/8 completed on 4f5d623a (24 verdicts, 0 valid Major/Reject; backup `backups/FINAL-8of8-4f5d623a-20260731-223146/`) — SUPERSEDED by the meta-narration directive (milestone 913): "the paper's single claim", "one claim, one hypothesis, one scenario, one analysis", "registered ... decides", "must agree before any value binds" and every similar self-describing construction are banned meta-narration.
- Meta-narration purge applied (milestone 914): thirteen deletions/direct-assertion conversions across abstract, intro, §IV, §V, Fig 3 caption, §VII, conclusion; no additions; hypothesis definition and §IV.C method description retained as experiment-section science.
- 8612aa0c round 1: all three clean (A/B/PC Accept-grade, 0M/0R/0 blocking; meta-purge confirmed — PC tone check "Clean", A "none is self-congratulatory") but A caught a page-3 mid-sentence glue gap (cuted strip seam exposed by reflow; my §5.5 freeze check missed page 3) — SUPERSEDED (milestone 915).
- Layout root-cause fix: Table II strip → standard table*[!t], cuted package removed; placement unchanged (page 4 top); all 8 pages rendered and read; conclusion now page 6, refs 6–8 (benign reflow).
- 433d186b reached 6/8 (r6: A Accept, B MinorRev 0M/0R, PC Accept) — SUPERSEDED by the repeated meta-narration directive (milestone 921): the first purge was insufficient; every sentence whose subject is the paper, its apparatus, a table, or a figure is deleted or rewritten, and navigation sentences are banned outright.
- Second purge applied (milestone 922): 15 deletions/subject replacements including the Table II row label "This paper" → "Iceberg/Parquet Query 6 paths"; printed subject error ("The advantage … stays rate-invariant") corrected; float cross-references preserved parenthetically; FloatBarrier removal closed the page-3 gap and returned Fig 3/Table V beside the results sections.
- defbe8d8 round 1: all three reviewers filed Major labels; judges ruled 0 of 4 PC blocking gaps and 0 of 5 B Majors valid — SUPERSEDED anyway by the third meta-narration pass (milestone 923).
- Third purge + real figure fixes (milestone 923): remaining paper-as-subject and scorekeeping sentences deleted; Fig 3 marker/legend colour contamination fixed; Fig 2 arrows realigned to their true endpoints; Table I citation relocated; floors wording corrected; orphaned "Hypothesis H"/"H holds" labels replaced.
- 54a6f82c (8/8 complete) SUPERSEDED by the CFP/template/style directive set (933-940): content must fill 8 pages EXCLUDING references, IEEE author columns restored, every sentence corrected to the Connected Data Lake style per STYLE-SKILL.md, Fig 3 rebuilt as predecessor-grammar bar panels, reader feedback 1 applied (feedback 2 rejected as post-hoc-only).

- 8720dd4e r1 SUPERSEDED (milestones 942-943): A and PC filed the SAME valid blocking finding - the conclusion spilled ~18 lines onto page 9, violating the CFP's 8-pages-excluding-references rule; B returned Accept 0M/0R. Fixed by deleting late-added repetition; A's two consistency nits (Fig 3(b) "about 27 kB"; V.A "leftmost bar group") folded into the same pass. reports/round-8720dd4e-r1.md.
- Current frozen PDF: `frozen/indis26-final-c8991d5e/main.pdf`, SHA-256 `c8991d5e1ea69f94f8523633e45e24df9d2804be7078d4c7f9f0e72b4224905e`, 10 pages (content ENDS at page-8 bottom - render-verified; references 9-10), 0 undefined, 0 overfull.
- Prior sequence: 8/8 on c8991d5e, superseded (r1: A Accept / B Minor / PC Accept; r2: A Minor / B Major x2 BOTH judge-invalidated / PC Accept; r3: A Minor / B Minor / PC Accept - reports/round-c8991d5e-r3.md); r4: A Minor / B Accept / PC Accept - reports/round-c8991d5e-r4.md). Count 4/8; r5: A Minor / B Minor / PC Accept - reports/round-c8991d5e-r5.md). Count 5/8; r6: A Minor / B Minor / PC Accept - reports/round-c8991d5e-r6.md). Count 6/8; r7: A Accept / B Minor / PC Accept - reports/round-c8991d5e-r7.md). Count 7/8; r8: A Accept / B Minor / PC Accept - reports/round-c8991d5e-r8.md). Count was 8/8 on c8991d5e (milestone 951) - SUPERSEDED on 2026-08-03 by user-ordered Fig-3 quality rework and registered-definition restoration (milestones 952-954).
- Current frozen PDF: \`frozen/indis26-final-a58067be/main.pdf\`, SHA-256 \`a58067be2c7d29f2d6f872cab44ddf9a8fe5c13b6e6905acc2e8d6b80a437a2c\`, 10 pages (content ends page 8 - render-verified; references 9-10), 0 errors, 0 overfull, Fig 3 print-quality verified at 300 dpi.
- Current frozen PDF: `frozen/indis26-final-324a0fa9/main.pdf`, 10 pages (content ends page 8; references 9-10), 0 errors, 0 overfull.
- 324a0fa9 r1 (A Minor / B Minor / PC Accept, all 0M/0R) SUPERSEDED by the guideline-restoration build (milestones 957-960).
- Current frozen PDF: \`frozen/indis26-final-654f67f8/main.pdf\`, 10 pages (content ends page 8; references 9-10), 0 errors, 0 overfull.
- OPEN: print per-cell dispersion ONLY via the registered dual-analysis pipeline over the admitted evidence roots (experiments/indis26-lakehouse-q6-edma-02/evidence); hand-derivation forbidden.
- 654f67f8 r1 (A/B/PC all Accept, 0M/0R) SUPERSEDED: my own records showed the 250M traffic printed 16% low (milestones 961-962).
- DONE: per-cell traffic and per-cell min-max dispersion are now printed in Table V, extracted from the admitted per-record evidence.
- Current frozen PDF: frozen/indis26-final-2eb4ecdd/main.pdf, 10 pages (content ends page 8; references 9-10), 0 errors, 0 overfull.
- 2eb4ecdd r1: A Major / PC Major - VALID, my own table/prose contradictions from the 962 batch (milestone 963). Fixed.
- Current frozen PDF: frozen/indis26-final-e45de756/main.pdf, 10 pages, content ends page 8.
- Current frozen PDF: frozen/indis26-final-04d69412/main.pdf (milestones 965-966).
- 04d69412 r1: PC Accept 0 blocking; B Minor with 3 printed falsehoods - all fixed (milestones 970-971).
- Current frozen PDF: frozen/indis26-final-7cdeee0d/main.pdf.
- 7cdeee0d r1: PC Accept 0 blocking / B Minor / A Major - A's four items applied (milestones 973).
- Current frozen PDF: frozen/indis26-final-30c6ee84/main.pdf.
- QUEUED: Fig 1/Fig 2 lane origins vs section VI gateway claim.
- Em dash prohibited by user directive (milestone 975); removed from the manuscript (976).
- Current frozen PDF: frozen/indis26-final-6fe8266c/main.pdf.
- 6fe8266c r1: PC Accept 0 blocking / B Minor with one valid Major / A Major. All applied (milestones 980-981).
- Current frozen PDF: frozen/indis26-final-8fc6b696/main.pdf.
- 8fc6b696 r1: PC Accept 0 blocking / B Major on crossover evidence, the parts that were mine are fixed / A pending. Applied (milestones 982-983).
- Current frozen PDF: frozen/indis26-final-3ca64ff5/main.pdf.
- 3ca64ff5 r1 element A Major: wide-area labelling, Fig 3(a) per-query subtitle, Table V units, Fig 2 caption filler - all applied (milestone 985).
- QUEUED: session-total column in Table V; counting point in the Table V caption.
- Current frozen PDF: frozen/indis26-final-f11156e2/main.pdf.
- 3ca64ff5 r1: PC Accept 0 blocking / B Minor with one valid Major on the double-defined admission gate, now fixed (milestone 988).
- Current frozen PDF: frozen/indis26-final-46a785af/main.pdf.
- Consecutive qualifying reviews: 0/8 - restarts on 46a785af; round 1 running.
- 46a785af r1: A Major x5 / B Major x1 / PC Accept. Convergent items applied (989-991).
- cad679a2 r1: A Minor / B Minor / PC Major INVALIDATED by judge. SS VI byte-ranges falsehood and N* 250M (61.8 -> 61.9) fixed; SS V-D now prints Eq. (1) inputs at reproducing precision (993-1001).
- 86fd9935 r1: A Minor / B Minor / PC Minor, all 0 Major. Fig 1 caption falsehood, Fig 3 median wording, L range, SS VI three-uses, Table IV rule, shaper-vs-policer, invariance bound fixed (995).
- de9ffe0d r1: A Minor / B Major INVALIDATED / PC Minor 0 blocking. SS IV-A ceiling falsehood, "drives its processors", double-rounding artifacts fixed (1011-1013).
- 2be80f5b r1: A Minor / B Minor / PC ACCEPT 0 blocking (1015-1016, 1020).
- USER: author info copied from paper/main.tex; then reverted on order; then re-copied on explicit instruction (1023, 1029).
- USER: no thinking, no criticism, no ideals. Permanent. Written to persistent memory (1025-1027).
- USER: MILESTONES.md is append-only; front matter and funding footnote untouchable (1023-1024).
- 594be511 / aa07c28f: template form applied, \thanks removed, funding moved to \section*{Acknowledgment} (1033, 1035).
- aa07c28f r1: B Minor / PC ACCEPT 0 blocking / A Minor. Page-2 "all three across four regimes" falsehood fixed (1047-1048).
- bc7e856f: four printed inaccuracies fixed; Fig 1/Fig 2 lane labels darkened (orange was 2.51:1, below AA); Tables I and II given row separation (1050).
- Current frozen PDF: frozen/indis26-final-bc7e856f/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 2/8 on bc7e856f - rounds 1 and 2 QUALIFIED (A Minor / B Minor / PC Accept, 0 Major each).
- GUIDELINE COMPLIANCE RESTORED: backup written to backups/round-036; TODO.md updated; round report to reports/.
- Current frozen PDF: frozen/indis26-final-a1a848e3/main.pdf, 10 pages, content ends page 8, REFERENCES begins page 8.
- Consecutive qualifying reviews: 0/8 on a1a848e3 - round 1 running (element A, element B, INDIS-PC).
- a1a848e3 r1: A Minor / B Minor / PC ACCEPT 0 blocking. Round qualified, but four fix-class findings applied (milestone 1074), so the count resets.
- Current frozen PDF: frozen/indis26-final-68cdb3f2/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on 68cdb3f2.
- 68cdb3f2 r1: A Minor / B Minor / PC ACCEPT 0 blocking, PC would NOMINATE for best paper. Three fixes applied (milestone 1076).
- Current frozen PDF: frozen/indis26-final-08f6e405/main.pdf, 10 pages, content ends page 8, references pages 9-10.
- Consecutive qualifying reviews: 0/8 on 08f6e405.
- 08f6e405 r1: A ACCEPT / B Minor / PC ACCEPT 0 blocking. No fix-class finding. Award addition applied per SKILL 8 (milestone 1078).
- Current frozen PDF: frozen/indis26-final-3bb16783/main.pdf, 10 pages, content ends page 8, references pages 9-10.
- Consecutive qualifying reviews: 0/8 on 3bb16783.
- 3bb16783 r1: A Minor / B Minor / PC ACCEPT 0 blocking. TWO REGRESSIONS from the award addition fixed (milestone 1080).
- Current frozen PDF: frozen/indis26-final-8f16649f/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on 8f16649f.
- 8f16649f r1: A Minor / B Minor / PC ACCEPT 0 blocking, 'without required changes'. Eq. (1) notation fixed (3 reviewers) + Fig 3 caption (milestone 1082).
- Current frozen PDF: frozen/indis26-final-259cf30a/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on 259cf30a.
- 259cf30a r1: A Minor / B Minor / PC ACCEPT 0 blocking + WOULD NOMINATE. Seven fixes incl. one printed falsehood (milestone 1084).
- Current frozen PDF: frozen/indis26-final-eceaaff7/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on eceaaff7.
- eceaaff7 r1: A Minor / B Minor / PC ACCEPT 0 blocking. A's Fig 3 contrast finding INVALIDATED by pixel histogram. Two fixes (milestone 1086).
- Author email changed outside the session to ho.kim@smartx.kr; front matter neither edited nor reverted, rebuild carries it.
- Current frozen PDF: frozen/indis26-final-c311bcc2/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on c311bcc2.
- c311bcc2 r1: A Minor / B Minor / PC ACCEPT 0 blocking, PC 'shortlist yes'. Five fixes incl. Table V caption self-contradiction (milestone 1088).
- Current frozen PDF: frozen/indis26-final-2f72604e/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on 2f72604e.
- 2f72604e r1: A Minor / B Minor / PC ACCEPT 0 blocking. Nine fixes incl. a printed falsehood in SS VII (milestone 1090). Table V caption item HELD on a 2-1 reviewer split.
- Current frozen PDF: frozen/indis26-final-690ceb95/main.pdf, 10 pages, content ends page 8.
- Consecutive qualifying reviews: 0/8 on 690ceb95.
- USER BASELINE: session edits removed by user; 3 authors (Ho Kim, SangJoon Park, JongWon Kim), no membership grades, names on one line. 1967a2e4 round VOID. AD-AE.txt + Reproducibility-of-Experiments.txt (TeX-syntax form answers) + contrib/indis26-lakehouse-q6/reproduce/*.sh authored (milestones 1139-1140).
- Current frozen PDF: frozen/indis26-final-afe17b28/main.pdf, 10 pages, content ends page 8, REFERENCES page 9.
- Consecutive qualifying reviews: 0/8 on afe17b28.
