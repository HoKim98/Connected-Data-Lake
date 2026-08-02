# De-meta-3 sequence, review round 4 on frozen PDF 54a6f82c — QUALIFIES (4/8)

Frozen PDF: `frozen/indis26-final-54a6f82c/main.pdf` (byte-identical to rounds 1–3)
SHA-256: `54a6f82c69e5772817e4d3379f9e09611c932778622ae2fc35b8168b96f4654f`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Meta/tone | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | "Essentially clean" | **passes in one pass** |
| Element B | Accept | 0 | 0 | — | — | mostly one-pass (two stalls) |
| INDIS-PC gap | Accept | — | — | 0 | TONE CHECK "Clean" | **pass** |

All three recomputed the grid; all pass (B: "the whole grid is mutually
coherent in a way that is hard to fake; the wire-tight cells sit above,
never below, the minimum").

## Adjudication — all findings held

Two new-phrased wording items examined:
- **A-6 / PC sub-nit ("the crossover is finite in every cell" while the
  core cell runs no sync arm).** The sentence's own colon immediately
  enumerates exactly the three sync-bearing cells (idle, 1G, 250M), and PC
  itself notes "the sentence then enumerates exactly the three sync cells";
  Table V prints the core-cell dash. Wording imprecision, no number
  misstated; HELD (wording-nit class).
- **A-7 ("Two thresholds" heading a list that includes two floors plus the
  invariance bound).** Readable as two threshold families (elapsed-ratio
  floors; rate invariance); Table IV prints each cell's gates correctly and
  no measured value is misstated. Count-wording ambiguity, reviewer-classed
  Minor; HELD (wording-nit class).

All other findings map to the held catalogue: result-size scoping (A-1,
B-7, PC-1 — limitation prose barred); N* rounding provenance (A-2, B-1,
PC); funding block (A-3 — immutable U08); eDMA/"service path"/"paired"/
"cell" gloss timing (A-4, B, PC); gateway-name drift (A-5); % spacing
(A-7); refs + URL breaks + page-8 balance (A-8, A-9, PC-7); Connected/
Connectable + Table II phrase (A-10); hypothesis-heading note (A-11);
Fig 2 collaborators-box connection (A-12); service-ceiling precision (B-2,
PC); gate median-vs-throughout wording (B-3); dispersion (B-4, PC-2);
hardware-asymmetry sentence + hypothetical 1G wire-limited 2.1× (B-5,
PC-3 — unmeasured-configuration inference, catalogued); RTT statement
(B-6, PC-4); sync-at-peak + snapshot-churn note (B-7, PC-5); 26.9/27.0 kB
(B-8); Fig 3 annotation proximity + right-panel decade + tick abbreviation
(A figure nits — catalogued); title (PC-6 — immutable).

## Non-expert abstract test

A passes; B mostly; PC pass — 12/12 affirmations on 54a6f82c.

Consecutive qualifying count: **4/8** on 54a6f82c. Round 5 launches on the
byte-identical frozen PDF.
