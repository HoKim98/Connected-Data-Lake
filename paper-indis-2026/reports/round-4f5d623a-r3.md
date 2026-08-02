# Plain-abstract sequence, review round 3 on frozen PDF 4f5d623a — QUALIFIES (3/8)

Frozen PDF: `frozen/indis26-final-4f5d623a/main.pdf` (byte-identical to rounds 1–2)
SHA-256: `4f5d623a128ed2f42598378b0be03387334866108feb239d65d56daa699b19e6`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Network impression | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | **yes** | **borderline yes** (one pass; stalls listed) |
| Element B | Accept | 0 | 0 | — | **yes** ("network-cost measurement paper, not a storage paper wearing a network hat") | **mostly passes** |
| INDIS-PC gap | Accept | — | — | 0 | **yes** (title caveat, held) | **mostly passes** |

All three recomputed the grid; all pass. PC explicitly rules the N* last digit
"inside the rounding interval... not a discrepancy." B notes the two 94%-of-
shaped-rate cells are "mutually consistent across independent paths, which
supports rather than undermines credibility."

## Adjudication — all findings held

Every finding maps to the established held catalogue: N* unrounded last digit
(A-1, B-2); dispersion/IQR (A-2, B-1, PC-2); eDMA expansion (A-3); service
ceiling "≈50" precision (A-4, B-3); sync-at-peak clause (A-5, B item, PC);
headline repetition (A-6); floors shorthand (A-7); funding block (A-8 —
immutable U08); gateway-name drift Fig 1 vs Fig 2 (A-9 — catalogued);
refs [23]/[28]/URL breaks (A-10); result-size scoping sentence (A-11, B-6,
PC-1 — limitation prose barred); artifact/registry pointer (A-12, B, PC-4);
§V title + idle-sync bottleneck clause (A-13, B, PC-5); RTT scoping of the
Discussion sentence (B-4, PC); client-class dependence of latency ratios
(B-5, PC-3 — B's hypothetical "arbitrarily fast client" 2.07× figure concerns
a different, unmeasured configuration, not a printed claim; the floors are
registered for the disclosed configuration; held); 26.9/27.0 kB (B-7);
"paired six-query session" gloss (B-8, A, PC). A's observation that the
network is "measured, not modified" is context for the workshop fit, not a
defect claim — INDIS's scope includes measurement studies (SKILL.md §7).

## Non-expert abstract test

Third consecutive unanimous pass (A "borderline yes", B "mostly passes",
PC "mostly passes"); same recurring stall set; same held ruling.

Consecutive qualifying count: **3/8** on 4f5d623a. Round 4 launches on the
byte-identical frozen PDF.
