# STYLE-SKILL.md — Connected Data Lake 문체 교정 스킬

Source of truth: the published predecessor paper — H. Kim and J. Kim, "From
Ops to Dev: A Dual-Layer Programmable Data Lake With Kubernetes and
WebAssembly-Based Offloading," IEEE Access, vol. 14, 2026
(`kubecon_jp_2026/assets/paper-connected-data-lake.pdf`, 27 pages, read in
full on 2026-08-02). Every sentence of the INDIS manuscript is corrected to
THIS paper's prose style. Authority: MILESTONES 936. This skill governs
style only; facts, registered terms, and measured numbers never change.

## A. What the predecessor's style IS (observed, with citations to its text)

1. **Agentive academic voice.** "This paper" and "we" act as grammatical
   subjects freely and unapologetically: "This paper presents a dual-layer
   integration approach…", "we design a WebAssembly-based 'Connected Data
   Lake' framework…", "We evaluated our prototype in two complementary
   experiments." Sections open with purpose statements: "This section
   describes the experimental environment shown in Figure 7." / "In this
   section, we evaluate the proposed Connected Data Lake… by quantitatively
   measuring…".
2. **Problem-first didactic narration.** A broad observation, then a
   concrete walk-through: "To illustrate this systemic limitation, consider
   a typical real-world data pipeline scenario: filtering specific error
   events from gigabytes of log files…". The reader is guided, never
   assumed to know.
3. **Connective spine.** Sentences advance one idea each and are linked
   with explicit connectives: Consequently / Therefore / However /
   Although / In particular / Furthermore / In addition / To address this /
   As a result / Building on this. Em-dash chains are rare; commas plus
   connectives carry the flow.
4. **The "This …" consequence pair.** A fact sentence is followed by a
   sentence whose subject is "This", stating what the fact enables or
   means: "…encapsulating user-submitted logic within a WebAssembly (Wasm)
   sandbox. … This allows the sandboxed modules to perform asynchronous,
   zero-copy I/O operations directly against the storage backend…" /
   "…the correctness of the filtered output is verified by comparing the
   SHA-256 hash… This ensures that all experimental conditions produce
   identical filtered outputs and that no data are lost or corrupted."
5. **Definition pattern.** A new term appears in quotes at first use, with
   an appositive definition and a purpose clause: 'we introduce "eDMA," an
   abstraction layer mapped to Linux's high-performance "io_uring".'
   Acronyms expand at first use: "WebAssembly (Wasm)", "Service Level
   Objective (SLO)".
6. **Enumeration as exposition.** Contributions, workflow steps, metrics,
   and semantic properties are numbered lists whose items are label +
   colon + full sentences: "1) Duration: The system-clock time measured
   from the moment…"; "Step 1: Storage Provisioning (Ops): The operator
   uses…"; "The key contributions of this paper are summarized as
   follows: 1) We identify… 2) We introduce…".
7. **Roadmap paragraph.** The introduction ends with "The remainder of
   this paper is organized as follows. Section II introduces… Finally,
   Section XI concludes the paper."
8. **Method rationale is stated, plainly.** "Separation into two hardware
   utilization patterns is deliberate. Group A provides an isolated
   measurement of…; Group B provides an end-to-end evaluation of…" /
   "The choice of 'grep' as the baseline in Group A is intentional: it
   represents…, providing a conservative lower bound…".
9. **Results narrated from the exhibits.** Figures and tables are
   legitimate sentence subjects: "Figure 9 reports the processing duration
   for both groups and Table 7 reports the pairwise statistics." /
   "Table 7 consolidates the statistical results; the prose below
   summarizes only the qualitative interpretation…". Numbers are woven
   with their interpretation attached: "…reduced the network transfer from
   29.61 GiB to approximately 6.64 MiB — a roughly 4,566-fold (more than
   three-order-of-magnitude) reduction (Figure 11)."
10. **Interpretive closers.** Result paragraphs end with measured-scope
    interpretation: "This pattern suggests that…", "These results show
    that…", "The stability of B2 and B3 confirms that…", "Together, these
    characteristics suggest a leaner execution model in which…".
11. **Analysis run-in headings.** In analysis subsections, a bold run-in
    topic then exposition: "**Small-to-medium object advantage.** Connected
    Data Lake's most pronounced advantage occurred at…".
12. **Quiet typography.** Single quotes around product names at first use
    ('MinIO', 'io_uring', 'warp'); parenthetical exemplification
    "(e.g., …)"; captions that state the takeaway in full sentences.

## B. Rules to apply to every sentence of the INDIS manuscript

R1. Give sentences agents in the predecessor's register. "This paper
    measures…", "This section describes…", section-purpose openers, and
    figure/table-as-subject reporting sentences are the house style and
    are REQUIRED where the predecessor would use them.
R2. One idea per sentence; join ideas with the connective spine (rule A3),
    not with stacked em-dashes or semicolon chains. Unfold every
    compressed multi-clause sentence into two or three connected ones.
R3. After any load-bearing fact, add the "This …" consequence sentence
    that says what the fact means or guarantees (rule A4) — restating the
    same fact's meaning, never adding a new fact.
R4. Define at first use with an appositive plus a purpose clause (rule
    A5). eDMA, Result Return, compute-pulls-data, service path, paired
    session: each first use carries its gloss.
R5. Enumerate the registered responses, the cells' roles, and the
    procedure steps as label-colon-sentence lists (rule A6).
R6. Introduction ends with the enumerated key results ("The key results of
    this paper are summarized as follows:") and then the roadmap paragraph
    (rule A7).
R7. State design rationale in the predecessor's plain form (rule A8):
    "Separation into one core cell and three supporting cells is
    deliberate. The core cell…, while the supporting cells…".
R8. Open Section V with the exhibit-consolidation sentence (rule A9) and
    narrate each cell from Table V / Fig. 3, numbers with interpretation
    attached.
R9. Close each results subsection with a measured-scope interpretive
    sentence (rule A10) — "These results show that…" bounded strictly to
    what the grid prints.
R10. Keep the two-paragraph abstract (standing directive), but give it the
     predecessor's agentive spine: "This paper measures the alternative
     that moves neither: programmable data operation offloading."
R11. Typography follows rule A12; percent-style, unit spacing, and name
     usage stay consistent everywhere.
R12. Rhythm target: paragraphs of 5–7 sentences (guideline 13), sentences
     averaging 18–28 words, no sentence above ~45 words.

## C. What is NOT imported from the predecessor (standing prohibitions win)

X1. No limitation/threats prose and no hedged self-deprecation — the
    predecessor's Sections IX.C–IX.D exist in a 27-page journal register;
    the standing directive (G03/G40/U34) bans limitation narratives here.
X2. No swagger coinages: "the paper's single claim", "one claim, one
    hypothesis, one scenario, one analysis", gate-scorekeeping slogans
    ("H holds") stay deleted. Predecessor-style self-reference is
    conventional and sanctioned; registration-swagger is not.
X3. No new facts, measurements, or derived analyses (MILESTONES 935):
    style may restate meaning, never extend it.
X4. No implementation identifiers beyond what the manuscript already
    prints (G50 stands): the predecessor names crates and tools; the
    workshop paper does not.
X5. Immutables stay immutable: title, funding block text, registered
    terms, all measured numbers and macros.


## E. What the predecessor NEVER does — the negative catalogue (banned practices)

Practices verified ABSENT from all 27 pages of the Connected Data Lake
paper. None of them may appear in the manuscript.

N1. **Stacked em-dash chains.** At most one dash-pair apposition per
    sentence (the predecessor writes "its building blocks—WebAssembly,
    io\_uring, and Kubernetes—are established technologies"); two or more
    dash insertions in one sentence never occur. Prefer commas,
    parentheses "(e.g., …)", or a second sentence.
N2. **Verbless slogan fragments.** Every sentence has a subject and a
    finite verb. Nothing like "One claim, one hypothesis, one scenario,
    one analysis." exists anywhere in the predecessor.
N3. **Registration scorekeeping and swagger.** The predecessor names its
    hypothesis once, plainly ("the central hypothesis of the paper: that
    executing data operations within the storage node reduces both
    processing time and network transfer volume") and never writes
    gate-ledger prose ("H holds", "the gate passed", "the paper's single
    claim").
N4. **Unexpanded or unintroduced coinages.** Every new term or acronym is
    introduced with quotes, an appositive definition, and usually a
    citation at first use; no term is dropped on the reader bare.
N5. **Bare numbers.** A number never stands without its attached
    interpretation or comparison ("a 99.978% reduction", "45.5% faster…
    despite incurring a 65.9% sandbox overhead"). Never a numeral wall
    without connective meaning.
N6. **Aphoristic or poetic flourishes.** No metaphors, no zingers, no
    rhetorical inversions ("…has nothing left to squeeze", "the fabric's
    dividend"). The register is sober, concrete, and technical.
N7. **Rhetorical questions.** None occur in 27 pages.
N8. **Telegraphic compression.** Articles and prepositions are never
    dropped; no headline style ("Pull pays per query" is out; "The pull
    path pays per query" is the register).
N9. **Abrupt paragraph openings.** Paragraphs open with a topic or
    linking phrase (However / In addition / To address this / Building on
    this); the predecessor never jump-cuts between topics without a
    connective.
N10. **Unreferenced or fragment-captioned exhibits.** Every figure and
     table is cited in the body, and every caption is one or more full
     sentences that state the takeaway.
N11. **Novelty trumpeting.** No "first ever", no "revolutionary", no
     unsupported superlatives; strong claims are tied to a measurement or
     a citation in the same sentence.
N12. **Contractions and colloquialisms.** None appear; the register is
     formal throughout.
N13. **Second-person address.** The reader is never addressed as "you";
     conventional imperatives ("consider…", "note that…") appear only
     sparingly and only to introduce an example.
N14. **Sentence-length excess.** No sentence runs past roughly 45 words;
     long material is split and reconnected with the connective spine.
N15. **Ambiguous referents.** "It/this/that" always has an unmistakable
     antecedent; conditions and systems carry stable names (B1/B2/B3,
     Connected Data Lake, MinIO) rather than shifting descriptions.

## D. Application checklist (run after the rewrite, before freezing)

- [ ] Every section and subsection opens with a purpose or topic sentence
      in the predecessor register.
- [ ] Introduction carries the key-results enumeration and the roadmap.
- [ ] Every first-use term carries its definition pattern.
- [ ] Every results paragraph: exhibit-subject reporting sentence, numbers
      with interpretation, interpretive closer.
- [ ] No sentence exceeds ~45 words; no stacked em-dash chains remain.
- [ ] All X1–X5 prohibitions verified intact.
- [ ] Every sentence checked against the negative catalogue N1–N15.
- [ ] Content fills pages 1–8 completely; references begin after page 8
      (INDIS CFP: full papers are 8 pages excluding references).
