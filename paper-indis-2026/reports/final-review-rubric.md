# Final frozen-PDF review rubric

This rubric is the only material supplied to a PDF-only reviewer besides the
frozen PDF itself. It contains requirement statements only. It asserts nothing
about whether the paper satisfies any requirement.

Label every numbered milestone and every paper element separately with exactly
one of `Accept`, `Minor Revision`, `Major Revision`, or `Reject`. Do not give
any overall verdict, score, or summary judgment. For every non-`Accept` label,
give the exact PDF page and the visible section, table, figure, equation, or
quoted text; the requirement violated; and a reproducible counterexample or a
logical failure chain. The absence of a required claim, contribution,
hypothesis, design element, measurement, result, or conclusion must be labeled
at its actual severity, never `Accept` merely because it is absent. For a
milestone marked `[process]`, judge only what the PDF itself shows or
contradicts, state that the label does not certify external process
compliance, and use `Accept` to mean only that the PDF exhibits no visible
violation.

## Guideline milestones

- G01: The paper must satisfy expert readers of the field.
- G02: The paper must deliver its core claim by scientific method.
- G03: The paper must by itself withstand anticipated reviewer attack scenarios.
- G04: The paper must be intuitive and easy to read without wasting expert time.
- G05: The paper must claim nothing beyond what its evidence proves, with an explicitly constrained guarantee scope.
- G06: The paper must read as human academic prose, not as technical documentation.
- G07: The paper must not deceive the reader and must contain no meta-narration or self-referential self-promotion.
- G08: The paper must avoid abbreviation overuse.
- G09: The visual materials alone must convey the core result.
- G10: Visuals must encode information visually rather than serving as prose layout.
- G11: The abstract must be concise.
- G12: The paper must not instruct the reader how to read it; a conventional introduction-ending outline is permitted only if it aids readability.
- G13: Body paragraphs should run five to seven sentences; the abstract at most two paragraphs, ideally one.
- G14: The paper must be internally consistent; the abstract should stay within roughly 250–300 words.
- G15: Sentences must be short and readable rather than comma-chained.
- G16: Any residual limitation discussion must serve claim testing, not honesty display.
- G17: The paper must use plain academic style with no aphorism or epigram.
- G18: As follow-up work, the paper must be independent of its predecessors to the point that relatedness doubts never arise, with the distinction carried in a dedicated space and implied from the introduction.
- G19: Section titles must be short, general, academic terms.
- G20: The introduction must state whether the core contribution is foundational or integrated and summarize the work near its end.
- G21: No unused or irrelevant implementation feature may appear.
- G22: Nonstandard abbreviations must be avoided unless well established.
- G23: Readability must hold when the rendered PDF is read top to bottom.
- G24: Self-reference must consistently use one term, preferably "paper".
- G25: The experimental environment must be described in detail — hardware, operating system and kernel, resources, package versions and licenses, and network/transport parameters — preferably in a table.
- G26: The style must match the venue's customary direct style.
- G27: Terminology and numbered coinages must be used consistently, with natural first appearances.
- G28: A full top-to-bottom reading must encounter no obscure sentence.
- G29: Every table must span the full width of its declared column layout.
- G30: Outside the experiment sections, professional academic wording must replace technical jargon.
- G31: Any open-source release link must appear as an endnote cited only from the introduction.
- G32: Every abbreviation or symbol used must be governed by a nomenclature register; experiment-only terms must stay inside the experiment sections.
- G33: Every nonstandard abbreviation or coined term must be defined at first use.
- G34: Every figure, table, or algorithm must redefine its abbreviations and coined terms in its own caption while staying concise.
- G35: The abstract must follow problem, prior limit, approach, key result, contribution order.
- G36: The introduction must list the contributions the paper clearly proves.
- G37: As follow-up work, the introduction may state predecessor differentiation in at most one paragraph, deferring detail to its dedicated place.
- G38: Every statement of contribution anywhere must stay within the guaranteed scope; generalization beyond it is prohibited.
- G39: The author, affiliation, and funding block must be preserved exactly, including any typo.
- G40: There must be no limitations section and no defensive narrative; experiment-related limits must be resolved by the experiment itself.
- G41: The experiment must be clear, simple, and contain a new approach.
- G42: The experiment's purpose, hypothesis, results, and analysis must suffice to reconstruct the paper and delimit its guarantee scope.
- G43: The paper must interrogate and deconstruct an existing concept rather than combine existing concepts.
- G44: The paper must avoid sprawling multi-concept artifacts whose contribution is ambiguous.
- G45: The approach and hypothesis must hold recognizable value even before execution.
- G47: Content must be narrow enough that every claim is provable and results are readily accepted.
- G48: Any practicality-oriented evaluation must be novel, practical, aligned with the core claim, non-obvious, free of limitation caveats, and distinct from the core-hypothesis test.
- G49: The core claim and experiment must pursue a counter-intuitive deconstructive question yielding performance decomposition or improvement, not a combination of familiar ideas.
- G50: The paper must contain no code, crate, command, digest, log, file, function, CLI, hash value, or procedure-centric implementation detail; reproducibility must rest on abstract interfaces, state transitions, premises, variables, controls, decision criteria, and environment.

## User-requirement milestones

- U01 [process]: No version-control operation may be used; the PDF must not depend on any.
- U02 [process]: The work must rest on the designated predecessor source basis.
- U03 [process]: A historical instruction phase excluded added experiments; later instructions superseded it.
- U04: The paper must preserve its large structure — eight sections, one main figure, five tables — while refining expressions.
- U05: Terminology must follow the two 2026 predecessor papers, including their layer and offloading vocabulary.
- U06: Related work must be broad and must not duplicate the predecessors' novelty claims as new.
- U07: The paper must fit the INDIS network-and-data workshop as an eight-page paper.
- U08: The exact author and funding block must be preserved.
- U09: The paper's evaluation must be a core-concept experiment replacing any inherited experiment.
- U10 [process]: The finished paper must pass repeated adversarial PDF-only review.
- U11 [process]: Only the authorized experiment resource may be used.
- U12 [process]: Each experiment round is time-limited.
- U13: A network-bandwidth-over-time plot must be the main experimental visual.
- U14: A measured performance improvement must be the primary result.
- U15: The evaluation must not center on assistant-invented byte-level analysis; it must use the registered practical campaign.
- U16: The evaluation must not merely repeat a prior compute-pulls-data question already answered by the predecessors.
- U17: The experimental presentation must serve the reader, not the operator.
- U18: The experimental question must be the predecessor's explicitly stated follow-up question.
- U19 [process]: The experiment must run on newly provisioned isolated storage.
- U20 [process]: The experiment must run on the designated cluster access path.
- U21: The manuscript must stay focused on its positive measured result.
- U22 [process]: The work must proceed without deferring decisions to the user.
- U23: Every paper component must serve the network-performance-improvement claim, with storage provisioning as the fixed control.
- U24: No network-driver or firmware identifier may appear.
- U25: Standard network and object-storage terms such as S3, GET, HTTP, TCP, and TLS remain unexpanded.
- U26: The abstract must be self-contained for readers who know neither predecessor.
- U27: The abstract and introduction must explain eDMA as the predecessor's abstraction layer between a WebAssembly storage application and flexible host input/output backends.
- U28: The abstract must open from the field-standard controlled network-performance problem, not project chronology.
- U29: A standalone background section must serve readers unfamiliar with both predecessors.
- U30: The background must attribute and explain the predecessor's Ops–Dev dual-layer separation as the enabling contribution.
- U31: The background must be complete and accessible for workshop readers.
- U32 [process]: Checklist governance stays external to the PDF.
- U33: The abstract must contain no significance test, p-value, corrected threshold, or effect-size statistic.
- U34: The paper must contain no defensive limitation, missing-capability, reviewer-response, or outlier-analysis narrative.
- U35: The paper must argue a direct counter-hypothesis and knowledge contribution, not self-defense or documentation.
- U36: The paper must challenge an established expectation and contribute new knowledge.
- U37: Reviewer-anticipating defensive text must stay out of the manuscript.
- U38: The manuscript must remain discovery-centered without outlier-analysis narrative.
- U39: The paper must demonstrate acceleration of a practical data-lake operation through WebAssembly-based offloading with the predecessor's input/output abstraction.
- U40: The demonstration must use a practical open-source data-lake or lakehouse stack — an Apache Iceberg table backed by Parquet, an official analytical-engine integration, and the filtering–projection–aggregation structure of TPC-H Query 6 — with the reference engine characterized only as a recognizable open-source engine.
- U41 [process]: One guideline item concerning implementation language is excluded for this paper.
- U42 [process]: Implementation artifacts stay outside the paper in a contributions tree; round boundaries are enforced.
- U43 [process]: Cluster access uses only the designated context.
- U44 [process]: Desktop-class nodes are excluded from every workload.
- U45 [process]: Same-rack control-plane hosts are admissible.
- U46 [process]: Work continues across rounds toward completion.
- U47 [process]: The task ends only after eight consecutive qualifying reviews.
- U48: The final PDF must contain no intentional blank region, empty visual, empty table, or empty section, and must fill its eight pages with substantive content.
- U49 [process]: Experiment runtime is exempt from coding-time limits.
- U50 [process]: Reviews cannot validate a substantively incomplete paper.
- U51: Every distinction from prior work must live only in the Related Work taxonomy, with no comparison, boundary, defense, or limitation language elsewhere.

## Termination-protocol milestones

- T01 [process]: The reviewed PDF must be a frozen, hash-identified artifact.
- T02 [process]: Eight consecutive same-hash review rounds are required.
- T03 [process]: Per-round coding time is capped; experiment runtime is exempt.
- T04 [process]: Every attempt uses multiple independent PDF-only reviewers.
- T05: Reviews must label each element separately with no overall verdict or score.
- T06: Every non-Accept finding must carry exact location, violated premise, and a reproducible counterexample or failure chain.
- T07 [process]: A separate independent adjudication validates findings.
- T08 [process]: A qualifying round has zero valid Major Revision and zero valid Reject labels; exactly eight consecutive qualifying rounds stop the process.
- T09 [process]: Reports are kept in Markdown.
- T10 [process]: Every attempt has a numbered backup.
- T11 [process]: Applicable skill guidance must be followed.
- T12 [process]: Every round independently verifies all milestones.
- T13 [process]: Milestone records and numbered modification history are maintained.
- T14 [process]: Later user requirements are recorded before disposition.

## Paper elements

Label each of the following separately: title; abstract; core claim;
integrated contribution; hypothesis; experimental design; treatment and
controls; statistical rule; results; main figure; each of the five tables
individually; related work; discussion; conclusion; page count; format; visual
readability; terminology; citations; prose readability.
