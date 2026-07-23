# INDIS 2026 Paper Milestones

This file governs the active replacement candidate. Status values are `Satisfied`, `In progress`, and `Pending final audit`. Every guideline remains separate. The documentary candidate, its milestone assertions, and its former eight-round sequence are preserved only under `retired/documentary-candidate/` and do not qualify this candidate.

## G01 — Expert readership

Satisfied. The paper assumes data-systems and networked-storage expertise, uses both predecessor architectures, and compares verified primary systems literature.

## G02 — Scientific core claim

Satisfied. One frozen four-condition block tests whether the same correct client-facing behavior described by Result Return identifies the preceding scheduled connection state when Data Source selection changes; one matched counterexample rejects that identification within the disclosed role-level construction.

## G03 — Anticipated reviewer attacks

Satisfied. The paper directly fixes the predecessor boundary, measurement boundary, physical topology, correctness oracle, novelty exclusions, and exact guarantee scope.

## G04 — Intuitive and readable writing

Satisfied. One summary figure and five full-width tables carry the lineage, related-work boundary, environment, exact result, and matched comparisons.

## G05 — No claim beyond evidence

Satisfied. The claim covers one workload, one complete four-condition block, two named application-data connections, and the disclosed topology.

## G06 — Paper rather than technical documentation

Satisfied. The manuscript states factors, controls, observations, and decision rules without source files, functions, commands, or procedural implementation detail.

## G07 — No deceptive or meta-self-promotional prose

Satisfied. The paper distinguishes predecessor statements, present definitions, measured observations, and bounded conclusions.

## G08 — Restrained abbreviations

Satisfied. Abbreviations are limited to predecessor labels, cited-system names, and the experimental-environment table, with definitions in `NOMENCLATURE.md`.

## G09 — Visuals alone communicate the result

Satisfied. Figure 1 shows all four exact connection outcomes; Tables I–V independently state lineage, priority boundary, environment, values, and matched comparisons.

## G10 — Visuals avoid prose-as-layout

Satisfied. Figure 1 uses physical roles, operation markers, Data Source color, and short byte labels; no prose block is embedded in the diagram.

## G11 — Concise abstract

Satisfied. The abstract is a single 291-word paragraph by manuscript-token count.

## G12 — No reading instructions

Satisfied. The introduction contains only a conventional forward reference to the lineage section.

## G13 — Paragraph length

Satisfied. Paragraphs are coherent academic units; the abstract and contribution list are the permitted structural exceptions.

## G14 — Abstract consistency and 250–300 words

Satisfied. The 291-word abstract follows the body, tables, figure, and conclusion exactly.

## G15 — Concise sentences

Satisfied. The final rendered reading found no sentence requiring structural repair.

## G16 — Limit discussion serves claim testing

Satisfied. Scope appears only where it defines the measured quantity or exact decision, not as a generic defense section.

## G17 — Plain academic style

Satisfied. The manuscript uses plain academic prose without aphorism or promotional language.

## G18 — Follow-up independence and predecessor distinction

Satisfied. Section II distinguishes Connectable readiness, the earlier relocation meaning of Connected, the later independent-but-complementary layers, and the present experiment.

## G19 — Short general section titles

Satisfied. The eight titles are Introduction, Research Lineage, Related Work, Analysis Boundaries, Network Transfer Volume, Storage Placement, Discussion, and Conclusion.

## G20 — Foundational or integrated contribution stated

Satisfied. The introduction explicitly identifies the contribution as foundational.

## G21 — No unused implementation features

Satisfied. No implementation feature appears in the manuscript.

## G22 — Avoid unnecessary abbreviations

Satisfied. Common words and physical roles are written out; specialist abbreviations are confined and defined.

## G23 — Top-to-bottom rendered-format review

Satisfied. All eight pages of the current PDF were rendered and inspected in order at page resolution and as a contact sheet.

## G24 — Self-reference uses “paper” consistently

Satisfied. Editable self-reference uses `paper`; `experiment` denotes the experiment and cited titles remain unchanged.

## G25 — Detailed experimental environment

Satisfied. Table III states systems, processors, logical CPUs, memory, operating systems, kernels, drive and interface models, capacity, link rate, MTU, congestion control, runtime, library, transport, deadlines, and licenses.

## G26 — Venue-appropriate style

Satisfied. The candidate uses the IEEE conference layout and exactly eight letter-size pages for the INDIS 2026 network-plus-data workshop scope.

## G27 — Consistent terminology and numbered coins

Satisfied. No numbered experimental coin is used; predecessor and present-paper terms are governed by `NOMENCLATURE.md` and remain consistent.

## G28 — No difficult sentence in full reading

Satisfied. The complete PDF was read from title through reference 24 without a materially ambiguous or structurally difficult sentence.

## G29 — Tables fill their declared column width

Satisfied. Tables I, IV, and V use `tabularx` at `\columnwidth`; Tables II and III use `tabularx` at `\textwidth`.

## G30 — Academic terminology over technical jargon

Satisfied. Technical identifiers occur only where required by predecessor reproduction, cited-system comparison, or the experimental environment.

## G31 — No implementation detail in the paper

Satisfied. The paper contains no crate, function, source path, command, wire format, or code procedure.

## G32 — Open-source link only in an introduction endnote

Satisfied by omission. The paper makes no open-source release claim or repository link.

## G33 — Nomenclature file complete

Satisfied. `NOMENCLATURE.md` records predecessor terms, experimental terms, cited names, abbreviations, units, environment-only names, immutable author-block exceptions, and prohibited claims.

## G34 — First-use expansion of nonstandard terms

Satisfied. Nonstandard abbreviations are expanded at first use or defined as cited system names in standalone captions.

## G35 — Every visual defines its terms

Satisfied. Each figure or table caption defines its factor levels, specialist labels, abbreviations, and units needed for independent reading.

## G36 — Abstract order

Satisfied. The abstract proceeds from predecessor relation and gap, through approach, to exact result and bounded contribution.

## G37 — Introduction lists proven contributions

Satisfied. The introduction lists three contributions that correspond to the lineage boundary, identification test, and complete role-level counterexample, without attributing an observation to either predecessor implementation.

## G38 — One-paragraph predecessor distinction in introduction

Satisfied. One introduction paragraph states the distinct predecessor evaluation boundaries and points to Section II.

## G39 — Contributions stay within guarantee scope

Satisfied. No result is generalized beyond the fixed workload, topology, block, and two named application-data connections.

## G40 — Author, affiliation, funding, and formatting unchanged

Satisfied. The author, affiliation, corresponding-author, and funding block are byte-identical to the preserved predecessor candidate; the title text is unchanged and only its line wrapping is automatic.

## G41 — No generic Limitations section or defensive prose

Satisfied. There is no Limitations section; exclusions occur only in the measurement definition and captions needed to identify the reported quantity.

## G42 — Clear simple evaluation and new approach

Satisfied. The evaluation crosses two fixed-copy Data Source selections with two operation locations and uses one exact matched counterexample to decide the stated identification question.

## G43 — Evaluation purpose, hypothesis, result, and scope are sufficient

Satisfied. Sections IV–VI state the exact identification question, predicted identities, integrity criteria, counterexample decision, four observations, decisive matched pair, and role-level guarantee scope.

## G44 — Deconstruct rather than combine concepts

Satisfied. The paper separates the client-facing consequence of Result Return from input movement induced by the physical location of the Data Source.

## G45 — Avoid sprawling component combinations

Satisfied. No protocol or multi-component system is proposed; the experiment has two binary factors and two observed connections.

## G46 — Approach valuable before experiment execution

Satisfied. The source-grounded separation of Result Return, Data Source, physical location, and the two predecessor boundaries defines a falsifiable identification question and its counterexample decision before measurement.

## G47 — Any code is Rust under dependency restrictions

Satisfied. This round changed no code. The frozen executable is Rust, standard-library-only, and its environment and license are disclosed.

## G48 — Scope is narrow and conclusions follow

Satisfied. Exact observed byte identities directly entail the workload- and topology-bounded conclusion.

## G49 — Practical experiment conditions

Satisfied by classification. The four-condition block is the core falsification experiment, not a separate practicality experiment, and the paper makes no practicality claim.

## G50 — Core claim attacks an assumption rather than combining common ideas

Satisfied. The decisive matched pair rejects identification of the preceding scheduled connection by the client-facing filtered-data behavior described by Result Return, only within the disclosed role-level construction.

## G51 — No code or implementation detail in paper

Satisfied. Reproducibility is expressed as factors, controls, state, digests, endpoint identities, environment, and acceptance criteria.

## U01 — Git is permanently prohibited

Satisfied. No Git command, staging action, branch action, or `.git` access is used.

## U02 — Connectable source basis is the master branch

Satisfied as a user-supplied fact. The materialized source tree is used without any branch operation.

## U03 — Earlier request not to add an experiment

Superseded by the later explicit request to conduct the core-concept experiment and discard the inherited experiment and analysis.

## U04 — Preserve the paper’s large structure and refine expressions

Satisfied. The exact title core, immutable author/funding block, eight major sections, one figure, and five-table skeleton are preserved.

## U05 — Two 2026 predecessor papers control terminology

Satisfied. The final independent line-by-line audit against both supplied 2026 predecessor PDFs reports zero Reject, Major, and Minor source-grounding findings.

## U06 — Broad related work and no duplicate novelty claim

Satisfied. Twenty-four cited primary works comprise the two supplied predecessors, twenty systems studies, and two dataset studies; sixteen nonpredecessor works are dated 2023–2026, and the closest boundaries are stated explicitly.

## U07 — INDIS 2026, network plus data, eight-page paper

Satisfied. The PDF is exactly eight pages and centers network transfer volume, Data Source, and physical storage placement.

## U08 — Exact author and funding block

Satisfied. The preserved extracts have matching SHA-256 digests.

## U09 — Replace inherited experiment and analysis with a core-concept experiment

Satisfied. The inherited documentary result is retired. The new single-block experiment supplies all four exact Data Source by operation-location outcomes and independent evidence validation.

## U10 — Complete the paper and repeat eight adversarial PDF reviews

Satisfied. The completed paper passed exactly eight consecutive qualifying adversarial rounds on one immutable PDF SHA, with two PDF-only reviewers and separate adjudication in every round.

## T01 — Final PDF freeze

Satisfied. After all manuscript, experiment, source, static, and rendered-page audits closed, the exact eight-page PDF was frozen at `2026-07-22T17:05:54Z` with SHA-256 `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`.

## T02 — Eight consecutive same-SHA PDF review rounds

Satisfied. Final sequence: `8/8` on frozen PDF SHA-256 `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`; no ninth round was started.

## T03 — Per-round combined coding and experiment limit

Satisfied. Session `indis26-core-oneblock-02` used `0 s` coding and `2551 s` total charged preparation, experiment, collection, and validation, leaving `1049 s` below the user-clarified `3600 s` combined limit.

## T04 — Multiple independent PDF-only reviewers in every counted round

Satisfied. Rounds 01–08 each used two independent reviewers who received only the immutable PDF, expected SHA, round number, and fixed element list.

## T05 — Element-wise labels and no overall verdict or score

Satisfied. Every reviewer in Rounds 01–08 labeled all 19 fixed elements and supplied no overall verdict or score.

## T06 — Complete evidence for every non-Accept finding

Satisfied. Every non-`Accept` finding in Rounds 01–08 states a PDF page and element locator, premise, and reproducible counterexample or failure chain.

## T07 — Separate independent adjudication

Satisfied. Rounds 01–08 each received separate adjudication against only the PDF, frozen evidence, and that round's reports; invalidation was limited to directly refuted counterexamples or demonstrably inaccurate auxiliary text.

## T08 — Qualifying-round threshold and exact eight-round stop

Satisfied. Rounds 01–08 each have zero valid `Major Revision` and zero valid `Reject` findings, all share one SHA, and the process stopped exactly at `8/8`.

## T09 — Markdown reports

Satisfied. Rounds 01–08 each have two reviews, adjudication, milestone audit, and code-time ledger under `reports/` as Markdown, together with a final sequence audit.

## T10 — Backup after every counted round

Satisfied. Round 01–08 numbered backups each contain the frozen PDF, frozen paper records, updated milestone state, frozen evidence, two reviews, adjudication, milestone audit, and zero-time ledger; every backup PDF hash matches the frozen SHA.

## T11 — Applicable SKILL.md compliance

Satisfied. No task-specific `SKILL.md` exists in the workspace and no available system skill applies to local academic-manuscript revision, PDF audit, or evidence verification; no conflicting skill instruction was bypassed.

## T12 — Independent milestone verification in every round

Satisfied. Rounds 01–08 each independently rechecked and separately labeled all 75 milestones G01–G51, U01–U10, and T01–T14.

## T13 — H2 milestone records and numbered modification history

Satisfied. Every condition has its own level-two heading and every active-candidate modification is recorded below with a monotonically increasing number.

## T14 — Later user requirements recorded before disposition

Satisfied. The user-specified Git prohibition, master-branch source basis, structure preservation, predecessor-controlled wording, current related work, replacement experiment, exact eight-page target, eight-round review, and combined one-hour bound are recorded separately as U and T milestones.

## Modification History

Historical entries 1–90 are preserved in the retired documentary candidate. The active replacement history continues below.

91. Started a new zero-code, pre-frozen four-condition core-experiment round at `2026-07-22T14:12:02Z` with a combined one-hour deadline.
92. Replaced the documentary abstract, introduction, and Figure 1 with the Data Source by operation-location experiment while preserving the exact title, author/funding block, and eight-section structure.
93. Rewrote Research Lineage to distinguish Connectable's original active-synchronization/relocation meaning from the later independent-but-complementary Ops-centric and Dev-centric layers.
94. Corrected related-work claims against primary sources and expanded the current 2023–2026 comparison to twenty systems.
95. Replaced the inherited method with the fixed physical experiment, two named application-data connections, exact digest rule, and three-node environment.
96. Replaced the inherited Network Transfer Volume, Storage Placement, Discussion, and Conclusion analyses with the four exact connection-byte identities.
97. Rebuilt `NOMENCLATURE.md` around predecessor terms and the new experiment and prohibited every retired selected-instance, two-check, machine-coin, and path-sum term.
98. Built a preliminary exact eight-page PDF and reset the replacement review sequence to `0/8`.
99. Completed the zero-code four-condition campaign at `2026-07-22T14:53:15Z` and final validation at `2026-07-22T14:54:33Z`; the charged interval was `2551 s`.
100. Independently verified all four schedule rows, sender/receiver payload, wire, and frame identities, input and result digests, conservation checks, completion markers, and artifact hashes.
101. Completed the final predecessor source-grounding audit with zero Major and zero Minor findings.
102. Added exact drive and network-interface models, completed visual-caption definitions, and reduced repeated defensive prose while retaining the measurement boundary.
103. Moved the old documentary draft, source-evidence note, experiment design, reports, and backups to `retired/documentary-candidate/`; no retired review counts toward this candidate.
104. Rebuilt an exact eight-page, 293-word-abstract PDF with embedded Type 1 fonts, balanced final references, no undefined reference, and no overfull box; final freeze remains pending the independent pre-freeze audits.
105. Resolved all six guideline-audit Minors: balanced the title, separated Figure 1 row labels, restored five-sentence paragraphs, split dense related-work prose, reconciled nomenclature scopes, and defined Group B and API at first use.
106. Recast Table II around the closest control and observation boundaries, fixed replica availability while defining Data Source by the physical copy read, and added frozen executable, schedule, and physical-role-manifest digests.
107. Corrected the server-local storage-node--server-node state from a numeric transfer observation to `N/A`: no connection opens and the associated role counters remain zero.
108. Packaged the frozen executable, schedule, physical-role manifest, separate endpoint records, completion markers, and checksums as the submitted companion artifact with archive digest `ed51bc73490a70da2e4ef74c4c61198ae84473ee15fdd087f2404139dfb785c7`.
109. Reconstructed the central gap from Connected Figure 8, Table 6, Group B execution placement, Result Return, and its one network-transfer-volume result per condition; propagated that source-grounded boundary through the abstract, introduction, lineage, Network Transfer Volume, and Discussion sections.
110. Re-read all 51 guideline conditions and the termination protocol from the beginning, rebuilt the candidate as exactly eight pages with a 298-word abstract and embedded Type 1 fonts, and inspected all pages top-to-bottom at rendered resolution.
111. Stated the exact experimental question in Analysis Boundaries and identified the evidence bundle as the submitted companion artifact; no code or experiment was added.
112. Corrected Connectable attribution to its Data Pond provisioning, synchronization, allocation, reference, movement, and readiness expressions; attributed the physical/logical Ops-centric characterization to Connected and removed any implication that Connectable measured transfer volume.
113. Completed an independent line-by-line audit against both supplied predecessor PDFs with zero Reject, Major, and Minor source-grounding findings; rebuilt the candidate as eight pages with a 296-word abstract.
114. Split every termination-protocol duty into independent T04--T14 milestones covering PDF-only reviewers, element labels, finding evidence, adjudication, counting threshold, reports, backups, applicable skills, per-round milestone verification, H2 records, and later user requirements.
115. An independent PDF-only pre-freeze review and a separate predecessor source audit of candidate `bcaaafef...` found no Reject or Major Revision; their valid Minor findings concerned title scope, correctness-oracle provenance, repetition, and the source meaning of `whole-network`.
116. Replaced all three unsupported `whole-network` attributions with Connected's evidenced `reported condition-level network transfer volume` wording while preserving the exact title and major structure.
117. Stated that a pre-campaign C-locale literal evaluation independent of the frozen executable produced the 6,966,888-byte result oracle and recorded that experimental term in `NOMENCLATURE.md`.
118. Rebuilt the candidate as exactly eight letter-size pages with 293 abstract words, 24 rendered references, and embedded Type 1 fonts; the consecutive frozen-PDF count remains `0/8` pending final pre-freeze closure.
119. Re-extracted Supplementary Artifact 1 in a clean temporary directory and verified every per-condition checksum plus the frozen executable, schedule, and physical-role-manifest digests; no experiment or code work was added.
120. Two PDF-only reviews of candidate `b1c2cdaf...` produced valid Major concerns that the role-level construction could be read as an implementation-level system claim and that its predetermined paths weakened the stated contribution; the count remained `0/8`.
121. Recast the scientific question as identification by client-facing Result Return behavior and the decisive matched pair as a role-level counterexample, while explicitly forbidding inference about either predecessor implementation.
122. Added digest-pass state to every opened connection in Table IV while retaining the exact numeric aliases in its self-contained caption; no new code or experiment was added.
123. Rebuilt the unchanged-title, unchanged-section candidate as exactly eight letter-size pages and dispatched it for another independent PDF-only and predecessor-source pre-freeze audit; the count remains `0/8` until freeze.
124. Two PDF-only audits of candidate `13960e03...` reported zero Reject and zero Major Revision, while a source audit found one ambiguous possessive in the abstract; replaced `Connected's predecessor Group B evaluation` with the source-unambiguous `Connected's Group B evaluation` before freeze.
125. The exact-SHA freeze gate for candidate `becd8f64...` exposed one precise payload-versus-behavior scope issue and a broader risk that predeclared transfer identities could be read as implementation discoveries; no gate review was counted.
126. Defined the work as validation of a predeclared endpoint-accounting protocol, narrowed identification to the Result Return payload's byte count and digest, and stated that its transfer identities are design expectations rather than discoveries about either predecessor implementation.
127. Retitled Table II internally from closest controls to selected related mechanisms and observation boundaries; no cited work is presented as an executed control or same-estimand tracing novelty.
128. Two PDF-only freeze-gate reviews of candidate `b8c70ce0...` each reported zero Reject and zero Major Revision; a separate exact-SHA predecessor source gate also reported zero Minor, Major, and Reject.
129. Completed the final eight-page rendered inspection, static checks, immutable author/funding comparison, and clean-extraction artifact verification, then froze PDF SHA-256 `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce` at `2026-07-22T17:05:54Z`; the required sequence begins at `0/8` on this SHA.
130. Round 01 used two independent all-page PDF-only reviews, separate finding adjudication, all-75-milestone verification, a zero-second code/experiment ledger, and a same-SHA numbered backup; valid Major Revision and Reject counts were both zero, advancing the frozen sequence to `1/8`.
131. Round 02 repeated the two independent all-page PDF-only reviews with no prior-report hints, separately adjudicated every finding, rechecked all 75 milestones, recorded zero code/experiment seconds, and produced a same-SHA numbered backup; valid Major Revision and Reject counts were both zero, advancing the sequence to `2/8`.
132. Round 03 repeated the no-hint all-page reviews and retained the source-attributed dataset-provisioning logic criticism as a valid Minor rather than dismissing it; separate adjudication, all-75-milestone verification, zero-second ledger, and same-SHA backup left valid Major Revision and Reject counts at zero and advanced the sequence to `3/8`.
133. Round 04 retained both the provisioning-logic and artifact-discoverability criticisms as valid Minors after distinguishing public location from frozen digest integrity; two all-page reviews, separate adjudication, 75-item audit, zero-second ledger, and same-SHA backup yielded zero valid Major Revision and Reject findings and advanced the sequence to `4/8`.
134. Round 05 independently reproduced the same bounded title, provisioning-logic, artifact-discoverability, formatting, abstract-density, and readability Minors without any valid Major Revision or Reject; its two all-page reviews, adjudication, 75-item audit, zero-second ledger, and same-SHA backup advanced the sequence to `5/8`.
135. Round 06 again yielded only bounded Minors; adjudication also identified inaccurate explanatory text attached to two `Accept` table labels without treating it as an adverse finding. Two all-page reviews, 75-item audit, zero-second ledger, and same-SHA backup left valid Major Revision and Reject at zero and advanced the sequence to `6/8`.
136. Round 07 produced the same bounded Minor set with no valid Major Revision or Reject; adjudication separately marked a nonexistent-equation phrase inside a Format `Accept` rationale as invalid auxiliary text. Two all-page reviews, 75-item audit, zero-second ledger, and same-SHA backup advanced the sequence to `7/8`.
137. Round 08 completed the final two all-page PDF-only reviews, separate strict adjudication, 75-item audit, and zero-second ledger with zero valid Major Revision and Reject findings, completing exactly `8/8` qualifying rounds on frozen SHA `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`; no ninth round was started.
138. The final sequence audit verified all 40 round reports, eight independent 75-label milestone audits, eight zero-second ledgers, eight complete numbered backups, immutable PDF/source/bibliography/nomenclature identities, and the absence of any Round 09 record; the process terminates at exactly `8/8`.
