# Plain-abstract sequence, review round 4 on frozen PDF 4f5d623a — QUALIFIES (4/8)

Frozen PDF: `frozen/indis26-final-4f5d623a/main.pdf` (byte-identical to rounds 1–3)
SHA-256: `4f5d623a128ed2f42598378b0be03387334866108feb239d65d56daa699b19e6`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Network impression | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | **yes** | **qualified yes** |
| Element B | Minor Revision | 0 | 0 | — | **yes** | **no** (adjudicated below) |
| INDIS-PC gap | Accept | — | — | 0 | **yes** (title-only caveat) | **mostly passes** |

Qualifies under SKILL.md §0. All three recomputed the grid; all pass
("the measurements are sound" — B; "numerical self-consistency is
exceptional" — A).

## Adjudication — all findings held

- **B-7 ("the session completes in" wording)** — new phrasing. The paper
  defines the registered response in §IV.A as "total elapsed time (the
  session sum)" before any result is reported, and the abstract's sentence
  uses that defined term with the correct printed sums (B's own recompute:
  6×18.8 = 112.8 ≈ 113.1; 6×77.6 = 465.6 ≈ 467.0; paired design, fresh
  clients, warm-up exclusion all printed). A defined-term usage backed by the
  printed definition is not a falsehood; the verb-choice preference and the
  response-coupling observation address the frozen registration's design
  taste. HELD.
- **B-2 (§IV.A "drives its processors")** — third appearance; ruling
  unchanged (structural design-section description; "in tension with" is the
  reviewer's inference about time budget, not a printed contradiction). HELD.
- **B non-expert "no"** — first negative in twelve assessments across four
  rounds. Its stated premise — eDMA and Result Return "both used undefined in
  the abstract" — is refuted by the printed appositions ("eDMA, the lake's
  asynchronous storage-access interface"; "Result Return carries back only
  the finished answer"), which the same round's A and PC reviewers quote as
  the glosses that rescue those terms. The residual stall (the 96.3/43.0
  service-path clause) is the catalogued abstract-density Minor. The
  directive's evidence base stands at 11/12 affirmations; recorded as a
  minority opinion, HELD.
- Remaining findings all map to the held catalogue: Fig 1 body citation
  (A-1); N* unrounded last digit (A-2, B-1, PC); dispersion (A-3, B-3,
  PC-3); RTT scoping (A-4, B-5, PC-4); "one analysis" wording (A-5); headline
  repetition (A-6); eDMA expansion + result-size boundary (A-7, B-6, PC-1);
  idle-sync/pull bottleneck attribution paragraph and utilization reporting
  (A-8, B-2, PC-2/5); Fig 3 right x-axis title (A-9); funding block (A-10 —
  immutable U08); refs [23]/[28] (A-11, PC-6); title plural/network word
  (A-12, PC-6 — title immutable); service-ceiling precision (B-4, PC-5);
  26.9/27.0 kB (B-8).

## Non-expert abstract test

Three of three rounds 1–3 plus A and PC this round affirm one-pass
readability (11/12 total); B-R4's "no" rests on a premise the print refutes
(see adjudication). Directive of milestone 903 remains satisfied.

Consecutive qualifying count: **4/8** on 4f5d623a. Round 5 launches on the
byte-identical frozen PDF.
