# De-meta + layout-fixed sequence, review round 2 on frozen PDF 433d186b — QUALIFIES (2/8)

Frozen PDF: `frozen/indis26-final-433d186b/main.pdf` (byte-identical to round 1)
SHA-256: `433d186b4b2bfb7c758b5a4d4231d066b361c1c86487bc8482112869eb95298d`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Meta/tone | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | "Essentially none found... no fix needed" | **passes in one pass** |
| Element B | Accept | 0 | 0 | — | — | mostly passes (two stalls) |
| INDIS-PC gap | Accept | — | — | 0 | TONE CHECK "Clean" | mostly passes |

All three recomputed the grid; all pass ("the only arithmetic blemish found
in the entire paper is the rounding item" — A; "No printed time is faster
than its wire allows in any cell... L is share-invariant (6.0–6.2) as
physics requires" — B). B states the printed claims "remain true as
measured" while deriving the read-path attribution as its own inference —
the print/inference distinction correctly applied.

## Adjudication — all findings held

All findings map to the held catalogue: pull-path attribution paragraph
(B-1, PC-2); dispersion (A-3, B-2, PC-3); RTT statement (B-3, PC-4 — B
itself notes the floors are "direction-conservative"); result-size scoping
(A-4, B-4, PC-1 — limitation prose barred); service-ceiling precision
(B-5); N* provenance (A-1, B-6, PC); decimal-GB byte counts (B-7 — reviewer
confirms the paper's unit discipline supports the decimal reading); eDMA
expansion (A-2); float placement after reflow (A-5 — "standard LaTeX float
behavior", results Fig/Table on p. 7, refs beginning p. 6; polish class);
funding block (A-6 — immutable U08); terminology nits incl. "bandwidth"
response name, processors/cores, gateway-name drift, floors bullet, Table
IV gate row, lone subsection III-A (A-7 — catalogued); idle-sync throughput
clause (A-8, PC-2); refs [23]/[28] + URL breaks (A-9, PC-7); abstract
subject-shift garden path (A-10 — catalogued density class); page-8
whitespace (PC-1 observation — references end naturally; U48 bans
intentional blank regions only; held across all sequences); sync-at-peak
justification + living-table caveat (PC-5 — held); artifact pointer (PC-6);
title network word (PC-7 — immutable).

## Non-expert abstract test

A: passes in one pass; B: mostly passes; PC: mostly passes. Sequence tally
6/6 affirmations on 433d186b.

Consecutive qualifying count: **2/8** on 433d186b. Round 3 launches on the
byte-identical frozen PDF.
