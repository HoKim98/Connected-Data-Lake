# De-meta + layout-fixed sequence, review round 5 on frozen PDF 433d186b — QUALIFIES (5/8)

Frozen PDF: `frozen/indis26-final-433d186b/main.pdf` (byte-identical to rounds 1–4)
SHA-256: `433d186b4b2bfb7c758b5a4d4231d066b361c1c86487bc8482112869eb95298d`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Meta/tone | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | "density is low; most flagged sentences double as protocol description" | **yes, one pass** (three stalls) |
| Element B | Accept | 0 | 0 | — | — | **mostly one pass** |
| INDIS-PC gap | Accept | — | — | 0 | TONE CHECK "Clean" | **mostly yes** |

All three recomputed the grid; all pass (B: "No unsound measurement found";
constrained-cell times also exceed their unconstrained software floors —
64.1 > 60.4, 208.1 > 81.6).

## Adjudication — all findings held

One new-phrased item examined: **A-7 (Fig 2 caption "supporting cells
instead constrain the client link to the wide-area shares" overgeneralizes
— the 100G-idle supporting cell constrains nothing).** Ruling: caption-
wording imprecision, not a printed falsehood — no number or result is
misstated, and the idle cell's unshaped treatment is printed correctly in
Table IV ("Unshaped 100 Gbit/s"), Table V, and Fig 3's own axis ("100G
idle"). Reviewer classification Minor; HELD (added to the caption-nit
class).

All other findings map to the held catalogue: dispersion (A-1, B-3, PC-2);
result-size scoping (A-2, B — best-case workload, PC-1 — limitation prose
barred); pull/sync bottleneck attribution incl. §IV.A sentence reading
(A-3, B-5 — catalogued, repeatedly judge-adjudicated); N* rounding (A-4,
B-1, PC); eDMA expansion (A-5); funding block (A-6 — immutable U08); refs +
URL breaks (A-8, A-10, PC-5); "Hypothesis H" naming + Table IV gate row
(A-9); Table II Connectable-row phrasing (A-11); service-ceiling precision
(B-2); RTT sentence (B-4, PC-3 — B: real RTT "likely breaking the specific
0.6% figure while preserving the 10% gate" concerns an unprinted
extrapolation; every printed instance is rate-scoped, per the round-1 judge
ruling); 26.9/27.0 kB (B-6); sync-at-peak reason + warm-cache note (B-7);
sample-size statement (PC-2 — derivable from the printed "six cycles";
held); artifact pointer (PC-4); title + hypothesis two-of-three naming
(PC-5 — moot since all three passed, as PC notes).

## Non-expert abstract test

A yes; B mostly; PC mostly — 14/15 affirmations across five rounds.

Consecutive qualifying count: **5/8** on 433d186b. Round 6 launches on the
byte-identical frozen PDF.
