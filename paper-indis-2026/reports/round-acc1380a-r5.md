# Review round 5 on frozen PDF acc1380a — QUALIFIES (5/8)

Frozen PDF: `frozen/indis26-final-acc1380a/main.pdf` (byte-identical to rounds 1–4)
SHA-256: `acc1380aea85b35d7b0738eaed5bf7d8b764d471c3ccf1bd7a01b3a4b5054334`
Reviewers: three fresh independent, PDF-only, no memory of prior rounds.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — |
| Element B | Accept | 0 | 0 | — |
| INDIS-PC gap | Accept | — | — | 0 |

Element B proved the printed units must be (and are) decimal GB for physical
consistency. INDIS-PC sanity-checked the registered scalar against TPC-H Q6
scale-factor arithmetic.

## Evidence-checked adjudication

A-2/B-5 both touched the egress-gate quantifier (§IV "egress median ≥90%" vs
§IV.B "≥90% throughout the records"). Verified against the frozen
PRE-REGISTRATION-R12.md: the registered gate is "median storage-host fabric
egress across the record window ≥ 11.25 GB/s (90%)", a MANDATORY PER-RECORD
admission gate ("Missing any mandatory gate (line-rate median, ...)"), passed
by all 12 admitted records. Both sentences are therefore true statements of
the same enforced gate (the statistic; its per-record enforcement). No printed
falsehood — style-alignment Minor, held.

## Other Minors — all held (stable set)

N* unrounded-median provenance, 27.0-vs-26.9 kB per-cell measurements,
idle-cell explanation sentences, result-size scoping sentence, client-idle
sentence (catalogued always-held recurring Minor), dispersion, Fig 3 axis,
ref [28], funding block (U08), title (fixed by authority feedback).

## Consequence

Zero valid Major, zero valid Reject on the byte-identical PDF.
Consecutive qualifying count: **5/8** on acc1380a. Round 6 launches.
