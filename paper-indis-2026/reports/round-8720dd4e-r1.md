# Style-corrected sequence, round 1 on frozen PDF 8720dd4e — VALID BLOCKING FINDING; superseded by the page-boundary fix

Frozen PDF: `frozen/indis26-final-8720dd4e/main.pdf`
SHA-256: `8720dd4e69a995bd642a921c1636bc0890afbddd4c0fbe86732376b448a87436`

## Verdicts

| Reviewer | Verdict | Major/Blocking | Notes |
|---|---|---|---|
| Element A | Major Revision | 1 (valid) | Conclusion spills ~20 lines onto page 9 — CFP format violation; STYLE CHECK "none found"; readability/network/abstract all yes |
| Element B | Accept | 0 | full recomputation passes; "the offload win cannot come from the bigger storage host" |
| INDIS-PC | Minor Revision | 1 (valid, same) | same page-9 spill; TEMPLATE & PAGE CHECK otherwise conforms; CONSISTENCY & GATES and PLAUSIBILITY pass |

## Adjudication

The page-9 content spill is a REAL printed format violation under the CFP's
"8 pages (excluding references)" — a valid accept-blocking finding, dually
confirmed by A and PC, directly verifiable from the render (no judge
needed). My freeze verification had checked only where the references
START (page 9), not where the content ENDS; that gap is recorded and the
freeze checklist now includes a content-must-end-on-page-8 render check.

FIXED BY DELETION of late-added repetition, per the PC's own observation
that the spilled paragraph largely repeats abstract numbers verbatim:

- §VIII: the three per-response sentences merged into one sentence carrying
  the same four numbers; "And it returned the identical registered scalar…"
  folded into that sentence.
- §VIII: "The superiority holds simultaneously… every constrained share…"
  deleted outright (it also carried the reviewer-flagged over-reach).
- §VIII: the dual-layer linking sentence and the Table V/Fig. 3 record
  closer deleted; the introduction-answer wrapper shortened to its core
  clause.
- §VII: three late displacement sentences deleted ("This rule prices both
  layers…", "Together, the two readings cover…", "The same ordering holds
  in every supporting cell…", "The measured ratios … price the conventional
  path…", "This is the direct consequence of exchanging kilobytes…").

Element A's two post-redesign consistency nits were fixed in the same pass:

- Fig. 3(b) caption: "every offloaded query moves 27.0 kB" → "about 27 kB"
  (the shaped cells print 26.9 kB in Table V).
- §V.A exhibit pointer: "the isolated pair of points left of the divider" →
  "the leftmost bar group, left of the divider" (matches the bar redesign).

All other A/PC findings map to the held catalogue (funding typography is
immutable; refs [23]/[24]/[28] venue class; label-consistency class; title
wording immutable; median-only dispersion class; single-query-shape scope
class; N* rounding provenance class).

Round 1 on 8720dd4e is superseded by the byte change. The count stays 0/8
and re-freezes on the corrected build `c8991d5e` (content verified by
render to end at the bottom of page 8; references begin on page 9).
