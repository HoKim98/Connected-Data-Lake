# SKILL.md — Complete governing process for the INDIS 2026 paper

Self-contained. Follow it in order, every step, without exception. It embeds
the paper guideline, the authority feedback, the single-scenario conditions,
and every milestone, so nothing outside it must be recalled from memory.

RE-READ TRIGGER (mandatory): whenever context/memory compression or
summarization occurs — or at the start of any new context window — re-read this
entire SKILL.md, top to bottom, before taking any further action. Do not rely
on a summary of it; open and read the file itself.

---

## 0. Prime directive and termination condition

- The ONE task is a finished paper that passes review. Not coding, not
  experiments, not infrastructure. Those serve the paper only.
- THE ONLY termination condition: eight consecutive qualifying PDF-only
  adversarial review rounds on ONE unchanged SHA-256 frozen PDF, each with zero
  valid Major Revision and zero valid Reject. There is no other way to stop.
  Any byte change resets to 0/8 and re-freezes. Waiting for the user, hitting
  an obstacle, or "a good stopping point" are NOT valid stops.

- MILESTONE-INFECTION CASCADE (all-or-nothing). The guidelines, milestones,
  every user command/instruction, and the authority (SC) feedback are ONE
  indivisible set. If ANY single one is broken, EVERY other one is thereby
  considered broken as well, and ALL must be re-verified INDEPENDENTLY, from
  scratch, against the rendered PDF. No item may carry a completion label while
  any one is unmet, and one fix can break another, so each round re-verifies the
  entire set independently. There is no partial credit and no "still fulfilled
  from last round". The set explicitly includes: the fifty guideline items
  (§2), every G##/U## and G-CORE milestone (§4), every user instruction, and
  each authority feedback item (§3).
- A round counts only if every valid element's lowest verdict is Accept or
  Minor Revision and valid Major/Reject are each zero. Every non-Accept must
  cite the exact PDF page/section/table/figure/equation, the violated
  premise/milestone, and a reproducible counterexample or failure chain. A
  separate judge validates each; only provable hallucination or a reading the
  PDF/frozen evidence plainly refutes may be excluded. Valid critique cannot be
  discarded for being inconvenient or costly.
- The primary objective is the paper, not coding. Each round allows at most
  3600 s of code writing/modifying/debugging; record UTC start before the first
  code action and accumulate at each stop; when spent, stop coding safely and
  switch to manuscript/evidence/PDF/review. Experiment runtime and read-only
  verification are exempt but must not disguise code work. Back up every round.
  Reports go to `reports/` as Markdown. Milestone compliance is disclosed each
  round; milestones cannot be merged.

## 1. Before every work step (mandatory, each time)

0. For ANY prose edit to the manuscript, first re-read `STYLE-SKILL.md`
   (repository root): every sentence follows the Connected Data Lake
   paper's style as codified there (MILESTONES 936).
1. Read `paper-indis-2026/MILESTONES.md` — the governing checklist, not a log.
2. Read `paper-indis-2026/TODO.md` and keep the live todo list current.
3. Restate what the user last ordered and its priority. Do the ordered thing
   first; never substitute your own idea ("니 생각은 관심 없다").
4. A new user requirement is recorded in `MILESTONES.md` FIRST (guideline 63),
   then acted on.
5. Verify milestones against the RENDERED PDF read top to bottom, never against
   source intent. Every round re-verifies every milestone (guideline 61); an
   edit can break an earlier one, so status is never assumed.

## 2. PAPER-GUIDELINE.md — all conditions (each is a milestone)

1. Satisfy an expert reader.
2. Convey the core claim by the scientific method.
3. Defend against reviewers' anticipated attacks, yet write NO defensive or
   limitation prose.
4. It is prose; write intuitively and readably to save an expert's time.
5. Claim nothing beyond what the experiment scenario proves; bound the scope.
6. Not a technical document; write as a person writes.
7. Do not deceive the expert reader; no meta or self-expressive prose.
8. Prose; avoid abbreviating expressions; abbreviation spam wastes time.
9. Visual materials ALONE must convey the whole core (for time-pressed
   readers) — a visual-only summary.
10. Visuals avoid text/prose-as-layout; a visual carries what language cannot,
    not free-placed text.
11. Abstract is concise.
12. Do not teach the reader how to read the paper (self-expression); a table of
    contents at the end of the introduction is allowed if it aids readability.
13. Paragraphs of 5–7 sentences (academic convention); abstract ≤2 paragraphs,
    ideally 1.
14. All content coherent; target 250–300 words where applicable.
15. Sentences not verbose; split instead of comma-chaining; readers breathe.
16. Limitation prose need not be honest; write it only to defend against
    reviewers, never to boast — but item 40 removes most of it.
17. Write plain; no aphoristic/epigrammatic style.
18. If a follow-up, the distinction from prior work must be so clear the two are
    fundamentally independent; a ~0.5-page section states it and the intro
    foreshadows it; leave no doubt about the relation.
19. Section titles: generalized academic terms, short and intuitive.
20. State in the introduction whether the core contribution is foundational or
    integrated; summarize the work later in the introduction.
21. No implementation feature unused by / unrelated to the paper.
22. Avoid abbreviations except well-known ones.
23. Verify readability by reading the finished PDF top to bottom, in order.
24. One self-reference term only (article/paper/study/work); prefer "paper".
25. Describe experiment hardware in full: OS and kernel versions, resources,
    related programs and open-source package versions and licenses; for
    networks, the TCP/HTTP parameters used; tables preferred.
26. Style follows the target venue's usual intuitive style.
27. Verify terminology consistency; for numbered coins (A1, VM1) check first
    appearance and natural narration on a top-to-bottom read.
28. On a full top-to-bottom read, no difficult sentence or expression.
29. Tables must expand to the full width of their column (1- or 2-column).
30. Avoid technical jargon; use refined academic terms; experiment section
    excepted.
31. If open-sourcing, link it in an endnote; endnote citations only in the
    introduction.
32. Keep `NOMENCLATURE.md` listing every abbreviation/coin, its definition, and
    whether it is experiment-section-only or global; anything not there, or an
    "experiment-only" term appearing outside the experiment section, is removed
    or replaced. Even common ones like OS go in the glossary.
33. Define every nonstandard/uncommon abbreviation (e.g. Wasm) and every coin
    (A1) at first appearance.
34. In figures/tables/algorithms, re-define appearing abbreviations/coins in the
    caption every time (partial-viewers exist); keep titles short, so avoid
    abbreviations.
35. Abstract order: problem → prior limitation → approach → key result →
    contribution.
36. Introduction lists the clearly proven core contributions.
37. If a follow-up, the intro states the distinction from prior work within one
    paragraph and may point to the dedicated section.
38. Every contribution statement (abstract/intro/discussion/conclusion) stays
    within the guaranteed scope; no over-generalization.
39. Bio, acknowledgements, author info (and their formatting) are immutable even
    if they contain typos.
40. Remove all Limitations; do not state source/native limits (reviewers know
    them); resolve experiment-related limits by strengthening or adding
    experiments. Academic honesty means signalling lack of time, not excusing.
    Research attacks common sense; allow no defensive prose.
41. The experiment is clear, simple, and includes a new approach.
42. The experiment's purpose introduces the paper clearly; hypothesis, results,
    and analysis alone suffice to write the paper, its scope, and its limits.
43. Do not combine existing concepts; break an existing concept apart, analyze
    it, and pose a question.
44. Do not use QUIC-like tangles of many combined units with unclear
    contribution; go the opposite way.
45. The approach and hypothesis have value even before running the experiment.
46. EXCLUDED for this paper by the user's directive; never evaluated.
47. Not too broad; readers must accept the conclusion as obvious from results;
    delete hard-to-prove content (a positive: leaves follow-ups for others).
48. A practicality experiment must be: (1) novel, (2) practical, (3) coherent
    with the core claim, (4) non-obvious in result, (5) free of Limitations,
    (6) NOT the experiment that proves the core hypothesis.
49. Core claim/hypothesis/experiment allow only deconstructive,
    counter-common-sense approaches and the performance decomposition/gain they
    yield; combination is forbidden. Do not combine common sense.
50. No code or implementation detail in the paper: no functions, files, crates,
    CLIs, log formats, source layout, hash values, concrete API identifiers, or
    procedure-centric description. Express reproducibility as academic abstract
    interfaces, state transitions, theorem premises, and experiment
    variables/controls/decision-criteria/environment.

Termination clauses (guideline 52–63): every condition must hold or the paper
does not qualify; the task repeats until the 8-round condition in §0 is met;
each round writes and independently verifies; the loop runs to the end without
stopping; back up each round; comply with this SKILL.md; new user requirements
go to `MILESTONES.md` first; milestone status is managed there as headings with
a numbered modification history.

## 3. TOP-PRIORITY milestone — authority (SC) feedback and the single scenario

Authority feedback (highest priority):
1. Begin by clearly assuming/emphasising the network-connected state of the
   Connected Data Lake.
2. Frame it as data operation offloading that raises efficiency for a
   connected, jointly used data lake.
3. In its current state the paper is hard to grasp — fix readability, proven by
   the item-9 check: the paper must read smoothly from page 1 plus the figures
   and tables ALONE.
4. Title pivot (fixed): "Offloading Programmable Data Operation for Accelerated
   Networking of Iceberg/Parquet-based Connected DataLake".

The one core experiment scenario must, in a SINGLE scenario, satisfy ALL of:
- hit and maximally use the 100 Gbit/s bandwidth ceiling (ceiling use
  mandatory);
- maximise CPU and other resource utilisation;
- genuinely use the Connected Data Lake in its network-connected state;
- in a real-case scenario, of {bandwidth, latency, total elapsed time} reach
  relative superiority on at least two and equal-or-superior on at least one;
- thereby prove the Connected Data Lake's practicality, as the paper's ONLY
  core claim → main hypothesis → experiment design → analysis, one thread;
- prove data offloading that raises efficiency for the connected, jointly used
  lake.
Violate any one and the experiment is void and must be re-planned from scratch.

## 4. All milestones (verify each against the rendered PDF every round)

Guideline milestones G01–G50 map one-to-one to §2's fifty items (G46 excluded).
User milestones:
- U01 Git permanently prohibited (no command, staging, branch, or `.git` read).
- U02 Connectable source basis is master.
- U03 The later explicit bandwidth-experiment instruction overrides the earlier
  "no experiment" request.
- U04 Preserve the large structure: exact title, immutable author/funding
  block, eight sections, one figure, five-table skeleton.
- U05 The two 2026 predecessor papers (Connectable, Connected) control
  terminology.
- U06 Broad related work (~46 sources); no duplicate novelty claim; differences
  only in the Related Work taxonomy.
- U07 INDIS 2026, network+data, eight pages.
- U08 Exact author/funding block.
- U09 Replace inherited experiment/analysis with a core-concept experiment.
- U10 Complete the paper; repeat eight adversarial PDF-only reviews.
- U11 The authorized SSH host is an experiment resource; discarded-session
  results excluded.
- U12 One-hour coding allocation per round; UTC+monotonic ledger; runtime
  exempt; background results collected only in a later backed round.
- U13 Network-bandwidth plot is the main experiment figure.
- U14 Performance improvement is the primary result.
- U15 Discard all assistant-designed experiments and byte-centered analysis.
- U16 Do not repeat an old compute-pulls-data question; follow Connected §IX-A's
  I/O-vs-compute dichotomy.
- U17 Reader-centered presentation; no byte-centered exposition.
- U18 Use only Connected's explicit future work as the experimental question.
- U19 Isolated namespace and experiment-only PVC.
- U20/U43 Use only `/home/h/.kube/config` with the `mobilex` context, specified
  explicitly on every access.
- U21 Keep the manuscript on the positive result; no implementation-result
  material.
- U22 Proceed without asking the user to choose question or direction.
- U23 Every component focuses on network-performance improvement; storage
  provisioning is the fixed Ops control.
- U24 No network-driver or firmware identifiers in the paper.
- U25 Keep standard net/object-storage terms abbreviated (S3, GET, HTTP, TCP,
  TLS unexpanded).
- U26 Abstract self-contained for readers new to both predecessors.
- U27 Explain eDMA's role in abstract and introduction.
- U28 Ground the abstract in field-standard scientific framing.
- U29/U31 Standalone, complete, accessible Background for workshop readers.
- U30 Present Ops–Dev dual-layer separation as Connected's background
  contribution.
- U32 All-or-nothing compliance; no milestone/TODO carries completion until all
  pass.
- U33 No statistical-significance terms in the abstract.
- U34 No limitation narratives.
- U35 Argumentative research paper, not defensive documentation.
- U36 Challenge established expectations; contribute new knowledge grounded in
  primary literature.
- U37 Reviewer defense stays outside the manuscript.
- U38 Discovery-centered; no outlier-analysis narrative.
- U39 Accelerate a practical data-lake operation with Wasm and eDMA.
- U40 Practical open-source stack: Apache Iceberg + Parquet + DataFusion, TPC-H
  Query 6 structure at scale factor 100.
- U41 Guideline item 46 excluded.
- U42 Implementation under `contrib/`; 3600 s coding/round; runtime exempt.
- U44 Exclude desktop nodes; run only on A100/A10/storage/admitted Control
  Plane; fail closed.
- U45 Admit same-rack Control Plane; client host
  `00000000-0000-0000-0000-ac1f6bc7c432` (100 Gbit/s) to the A100.
- U46 Every round continues toward paper completion; a round boundary is not a
  handoff or termination.
- U47 Terminate only after eight consecutive qualifying reviews; any byte change
  resets to 0/8.
- U48 No intentional blank space in the eight pages.
- U49 Experiment runtime exempt; manuscript work continues meanwhile.
- U50 Eight reviews cannot validate an incomplete paper.
- U51 Confine every prior-work distinction to the Related Work taxonomy.
- G-CORE Single core scenario per §3; all conditions hold.

## 5. The paper-completion loop (repeat until 8/8)

1. Back up `paper-indis-2026/` before edits.
2. Bind only independently reproduced measured values into
   `experiment-results.tex`; no placeholder, no fabrication.
3. Revise `main.tex` so the single claim is one consistent thread: title →
   abstract → introduction → design → analysis → discussion → conclusion, with
   the §3 framing invariants held.
4. `pdflatex` twice; fix every `!` and every three-digit `Overfull \hbox`. The
   PDF is EXACTLY eight pages including references, no blank region (U48).
5. Render every page to PNG and READ them as images, top to bottom.
6. Item-9 visual-only audit: confirm the core reads from page 1 (title +
   abstract + Fig. 1) plus the figures and tables ALONE.
7. Verify EVERY milestone (§2 + §4 + §3) against the rendered PDF; fix
   violations, especially G50 (no implementation detail: no sampler, observer,
   host process, crate, command, hash, or procedure).
8. When every milestone passes on the eight-page PDF, freeze: record SHA-256,
   copy to `frozen/indis26-final-<sha8>/`, write a numbered backup.
9. Run the review round: independent PDF-only adversarial reviewers judge every
   milestone/element (Accept/Minor/Major/Reject) with PDF-located evidence;
   adjudicate; apply the held-Minor policy; save the report to `reports/`.
10. If the round qualifies and the PDF is byte-identical to the previous
    qualifying round, increment the count; otherwise reset to 0/8 and re-freeze.
    Continue. Do not stop before 8/8.

## 7. Acceptance target (workshop calibration)

The goal is real acceptance at the INDIS 2026 WORKSHOP — networking for
data-intensive science — not SC-conference level. Judge BOTH content and form,
but at the workshop bar: relevance to real research networks (100 Gbit/s
fabrics, wide-area shares) and data-intensive science, a sound and interesting
measured result, honest scope, and clarity under time pressure. Accept-blocking
= only what a real INDIS workshop reviewer would raise as Major/Reject (printed
factual or internal-consistency error, unsupported or over-generalized claim,
unfair/circular comparison, illegible or misleading visual, format/page
violation, or reading as a generic data-systems paper rather than a network
result). Do not invent conference-grade novelty demands; hold minor polish.

## 8. Award target

Aim beyond acceptance for a best-paper-level result at INDIS 2026, justified by
the strong infrastructure and foundational technology — without over-claiming or
expanding scope. Award quality means, within the workshop bar: the non-obvious
insight is foregrounded (line-rate offloading is compute-placement, not
bandwidth saving; the finite synchronize-vs-offload crossover N* is an
actionable operator rule); the network relevance is central (line-rate-saturated
fabric plus wide-area shares; wide-area collaborators get fabric-class analytics
without fabric-class provisioning); the evaluation is visibly rigorous and
reproducible; and every visual is elegant and self-summarizing. In adjudication,
also ask per element whether it is award-quality, and close any accept-to-award
gap that stays strictly within the measured scope.
