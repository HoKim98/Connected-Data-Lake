# Review round 4 on frozen PDF acc1380a — QUALIFIES (4/8)

Frozen PDF: `frozen/indis26-final-acc1380a/main.pdf` (byte-identical to rounds 1–3)
SHA-256: `acc1380aea85b35d7b0738eaed5bf7d8b764d471c3ccf1bd7a01b3a4b5054334`
Reviewers: three fresh independent, PDF-only, no memory of prior rounds.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — |
| Element B | Accept | 0 | 0 | — |
| INDIS-PC gap | Accept | — | — | 0 |

INDIS-PC formalized the N* rounding intervals (16.0 ∈ [16.00,16.26];
61.8 ∈ [61.4,62.4]) and noted the honest offload-compute-penalty printing
"argues against cherry-picking." Element B pre-refuted the host-asymmetry
objection from the paper's own L=6.0–6.2 s local-execution numbers.

## Adjudication of Minors — all held

Established set unchanged (N* rounding provenance, dispersion, result-size
sweep, artifact, sync-at-peak, idle-S clause, Fig 3 axis, repetition,
funding block U08, ref [28], title fixed, "≈50" precision).
This round's new judgment calls, held: §VI ceiling clause wording (A: "or its
store"; B: "the node's processors" — B concedes node-level truth, and rounds
2–3 reviewers endorsed the clause as number-backed; split opinion, no printed
contradiction); saturation-recipe stream counts (G50 forbids implementation
detail); §IV.A client-idle sentence (true per measurement; repeat single-
reviewer flag); eDMA expansion (functionally defined per predecessor
terminology, U05/U27).

## Consequence

Zero valid Major, zero valid Reject on the byte-identical PDF.
Consecutive qualifying count: **4/8** on acc1380a. Round 5 launches.
