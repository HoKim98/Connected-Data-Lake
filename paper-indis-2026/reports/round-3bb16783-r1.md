# Review round 1 on frozen PDF 3bb16783 — QUALIFIES, superseded by two regression fixes

Frozen PDF: `frozen/indis26-final-3bb16783/main.pdf`
SHA-256: `3bb16783959b2293aadcb3d9011401a476627ce9bc4ebad4992df67a1fd6aa14`
Pages rendered to `scratchpad/rev-3bb16783/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A (presentation) | Minor Revision | 0 | 0 | — |
| Element B (measurement rigor) | Minor Revision | 0 | 0 | — |
| INDIS-PC (gap analysis) | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. The round qualifies on its verdicts.

## The award addition verified

All three reviewers independently recomputed the three interpretations added to
the Discussion in the previous round, and all three passed:

- 780.074/81.570 = 9.563 → "9.6-fold", against a 400-fold link narrowing.
- 780.074/208.115 = 3.7483 → "3.75-fold", against a fourfold narrowing.
- offload/local = 3.03 to 3.17 → "three times" (element B rated this
  in-envelope rather than exact; the true range is 3.0 to 3.2).

Element B validated the inference itself: "the idle copy was never bound by the
link" is sound. Element A called the two-crossover result award-quality and the
INDIS-PC called it "the memorable one ... exactly the kind of operator-facing
finding an INDIS audience should carry out of the room."

Element B recomputed 36 derived quantities with zero FAIL and wrote: "I set out
to break the measurement and could not." Element A recomputed 25 of 25.

## Two regressions found, both introduced by the previous round's edits

**1. Section VI, filed by ALL THREE reviewers.** To buy page space the previous
round compressed "Under the core scenario's peak, the same node carries all of
it simultaneously: the line-rate egress, the loaded service share, and the
offloaded executions" down to "Under the core scenario's peak it carries all
three at once." The shortened form takes its antecedent from the preceding
sentence's three serving roles, whose third member is the sync full-table
transfer. Element A placed this under a heading it used for nothing else,
"Printed falsehood -- one, on the natural reading," and showed it refuted three
times by the paper's own print: Table V's core row prints "not registered",
Table IV's core row registers only 6x(pull, offload), and Section I says "The
saturated cell compares the two per-query paths." Element B filed the same under
scope of claims; the INDIS-PC filed it as its top non-blocking item and as "the
one sentence a stricter reviewer could call an internal-consistency failure."

Fixed by deleting the sentence. The paragraph's own interpretive closer already
states the measured triple correctly.

**2. Fig. 3 panel alignment, a USER-DIRECTED requirement.** The previous round
reduced the figure height from 0.325 to 0.312 of the text width to buy page
space. That invalidated the empirically tuned anchor offset. Element A measured
the consequence: panel (a) at rows 179-385 against panels (b) and (c) at
181-388, and the (a)/(b)/(c) labels no longer on one baseline. Earlier rounds
had measured all three sharing a frame top and bottom exactly. This reproduces
the exact defect the user reported directly this session.

Fixed by retuning the anchor from yshift=-21.05pt to yshift=-19.85pt at the
0.312 height. Re-measured after the fix: all three panel frames span rows
179-409 exactly, and the labels sit within 1 px of one baseline, which matches
the spread earlier rounds certified.

## Held

Element A: the "Two thresholds" count against three registered bounds, the
abstract's 55-word sentence and its unglossed terms, the "below" polysemy in
Section V-D, number-style split between prose and tables, heading title case,
Table I column wrapping, the off-centre legend, the Eq. (1) accent clearance,
"Its mean rate therefore stays under every share except 250 Mbit/s" (filed as
loose, not false, and explicitly excluded from A's falsehood section), and
references [23] and [28].

Element B: the GB/GiB convention, gate dispersion, the 50.4 Gbit/s ceiling
provenance, traffic dispersion, N* significant figures, the 16.4 versus 2.6
percent counted-byte overhead, and "96.3 Gbit/s, at the line rate" (raised and
held three times now).

INDIS-PC: its remaining eight non-blocking items.

Ruled INVALID for the fourth time: the tone finding against "Separation into one
core cell and three supporting cells is deliberate," required verbatim by
STYLE-SKILL R7 and A8. The INDIS-PC again conceded both flagged passages "earn
their place."

## Award additions NOT taken this round

Element A and the INDIS-PC each named a further in-scope addition: bounding the
remote-read component of the idle pull using the already-printed L, and
splitting Fig. 3(a)'s sync bars into their S and L segments. Both were held.
The previous round's addition is what produced the two regressions repaired
here, so no new addition was stacked on top of an unverified repair.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends on page 8; REFERENCES begins on
page 9. Pages 1-9 fill both columns to rows 1492-1496 of 1650. Equation (1)
reproduces at 6.379, 16.038, 61.871. All 46 citations remain, "regimes" appears
nowhere, and zero \thanks remain.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-8f16649f/main.pdf`,
SHA-256 `8f16649f287159d19c783c8d3d7e1f5ece6b827faed09a36a6f1c8813e150106`.
