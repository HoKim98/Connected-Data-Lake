# Review round 1 on frozen PDF acc1380a — QUALIFIES (1/8)

Frozen PDF: `frozen/indis26-final-acc1380a/main.pdf`
SHA-256: `acc1380aea85b35d7b0738eaed5bf7d8b764d471c3ccf1bd7a01b3a4b5054334`
Reviewers: three independent, PDF-only (rendered PNGs), no memory of prior rounds.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — |
| Element B | Accept | 0 | 0 | — |
| INDIS-PC gap | Accept | — | — | 0 |

All three independently recomputed every ratio, decomposition, session sum, gate,
and per-direction token-bucket feasibility floor; every printed number survived.
Readability (page 1 + visuals alone) passed for all three.

## Adjudication of Minors — all held

- N* last digit (16.0/61.8 vs 16.1/61.9 from rounded inputs): computed from
  unrounded medians; every reviewer accepts as rounding-consistent. Held.
- Dispersion / IQR / error bars; result-size sweep; second query; WAN path;
  offload-time decomposition; artifact/DOI: new experiments or data releases —
  outside the single-registered-scenario mandate. Held.
- Added-prose suggestions (sync-at-peak note, host-asymmetry sentence,
  idle-sync S explanation, N* footnote, caption notes, "soften" hedges):
  forbidden by the no-defensive/limitation/unnecessary-prose directive. Held.
- Funding-block typos/repetition: immutable block (U08). Held.
- Bibliography venue additions ([23]/[24]/[28]): not verifiable here; no
  fabrication. Held.
- "not its processors or its store" (§VI), floors-label shorthand (§V.C/p.2),
  Fig 2 "256-core host" vs Table III "256 processors": single-reviewer
  judgment Minors; no printed measurement contradicted. Held; re-fix only if a
  future round escalates with validated evidence.

## Award notes (non-blocking, stable across reviewers)

Best-case single scalar query (no result-size boundary), medians-only
reporting, no public artifact, sync absent at peak, Fig 3 categorical axis.
All require new experiments/releases; held under the workshop calibration.

## Consequence

Zero valid Major, zero valid Reject → the round QUALIFIES.
Consecutive qualifying count: **1/8** on acc1380a.
Round 2 launches on the byte-identical frozen PDF.
