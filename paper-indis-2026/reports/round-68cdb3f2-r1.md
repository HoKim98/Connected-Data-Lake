# Review round 1 on frozen PDF 68cdb3f2 — QUALIFIES, superseded by three fixes

Frozen PDF: `frozen/indis26-final-68cdb3f2/main.pdf`
SHA-256: `68cdb3f27bb2b9c8e540b26eeb34f5f8080678b26b273214d987645aec612848`
Pages rendered to `scratchpad/rev-68cdb3f2/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A (presentation) | Minor Revision | 0 | 0 | — |
| Element B (measurement rigor) | Minor Revision | 0 | 0 | — |
| INDIS-PC (gap analysis) | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. The round qualifies on its verdicts.

**The INDIS-PC answered the award question YES this round** and would nominate
for best paper, naming the admission-gate protocol on a contended fabric, the
two-dimensional crossover, and the SS V-D self-refuting executor control. On
the previous freeze the same role declined to nominate.

## Independent verification the reviewers performed

- Element A recomputed every derived value in the paper and states plainly:
  "I found no printed falsehood." It measured all seventeen Fig. 3 bars against
  their log axes (84.0, 23.0, 88.0 px per decade) and found every bar within
  1 px of its printed label; the three panels share frame rows 181 and 400
  exactly and one label baseline at row 163; Table V's numeric columns are
  decimal-registered. Contrast sampled: every coloured label clears WCAG AA,
  two clear AAA.
- Element B recomputed 24 of 24 derived quantities, all PASS. One session
  total, the peak offload 113.1, is unreachable from Table V's one-decimal
  values alone (maximum attainable 113.0) but closes once SS V-C's three-decimal
  median 18.843 is used, so it is a rounding-presentation artifact and not an
  inconsistency. Wire feasibility passes in both directions for all nine paths.
- INDIS-PC verified Fig. 3 geometrically, checked the workload against the
  TPC-H specification (registered scalar is 100.13 percent of 100 times the SF1
  validation answer), and found a cross-check the authors could have failed:
  sync at 250 Mbit/s independently reproduces 94 percent of share, 235.9
  Mbit/s, beside the pull's 235.5.
- Pages 1-9 fill both columns to rows 1491-1496 of 1650. U48 holds.

## Adjudication

Three fixes applied, each an objective printed defect confirmed against the
print, two of them named independently by two reviewers:

1. **SS V-C, refuted by Table V's own record ranges.** Printed: "so the share
   binds the pull only at 250 Mbit/s." Table V prints the idle pull at 60.4 s
   (60.0-61.8) and the 1 Gbit/s pull at 64.1 s (62.7-64.8). The ranges are
   disjoint, 61.8 below 62.7, and the median grows 6.1 percent, so the 1 Gbit/s
   share does bind the pull. Filed by element B (scope item 1) and the INDIS-PC
   (non-blocking item 7). Now split into two sentences: "... and 610 Mbit/s at
   the 1 Gbit/s share. Its mean rate therefore stays under every share except
   250 Mbit/s, where the offered rate meets the bound, and the peak's penalty is
   priced at the storage host's shared egress." The mean-rate claim is exactly
   what the printed rates support: 646, 504, and 610 Mbit/s all sit under their
   shares, while the 250 Mbit/s cell offers 274.1 Mbit/s against a 250 Mbit/s
   bound.

2. **SS III-A, unmeasured generality in a reviewer-facing register.** Printed:
   "and the first two hold for any storage-side offload mechanism." Element B
   filed it as "a claim about method reusability, not about results; harmless
   but unmeasured"; the INDIS-PC tone check filed it as "an unmeasured
   generality assertion inserted to widen the contribution ... written for a
   reviewer, not a reader," which is a G03/G40/U34 violation. The clause is
   deleted. The sentence now reads "These are properties of the measurement,
   not of the frameworks."

3. **SS VII, garbled predication inverting the Discussion takeaway.** Printed:
   "and holds it against synchronization until the crossover." In ordinary
   English "hold it against" means to resent or to blame, so the paper's
   one-sentence takeaway read backwards. Filed by element A as garbled
   predication; G28 and G04. Now: "and that exchange stays ahead of
   synchronization until the crossover."

Held: element A's four over-length sentences, the regimes/cells terminology
drift, the five names for the core cell, the "arm" coinage, eDMA never
expanded, the unanchored Fig. 3 legend, the orange arrow stroke at 2.69:1,
Fig. 2's "4.9 GB/query" rounding, Table I's third row, prose-versus-table
number style, and the two references without a venue. Element B's gate
temporal scope, the 50.4 Gbit/s ceiling provenance, counting-point repetition
in Table V and the Fig. 3 caption, S(idle) not being fabric-limited, N*
significant figures, the three-decimal median in Table V, and the drop
asymmetry. The INDIS-PC's remaining eight non-blocking items.

Ruled INVALID: the INDIS-PC tone check's second item, "Separation into one
core cell and three supporting cells is deliberate," called a defensive tell.
That sentence form is required verbatim by the predecessor prose rules
(STYLE-SKILL R7/A8), which name it as the house pattern for design rationale.

## Layout consequence

The three edits net about +27 characters, which moved the REFERENCES head off
page 8. Content (Sections I-VIII plus the Acknowledgment) now ends at the
bottom of page 8 and references occupy pages 9-10 in full. This is the
CFP-ideal layout and matches what earlier completed sequences certified.

## Outcome

The round qualified on verdicts, but three fixes were applied, so the count
resets to 0/8. Re-frozen as `frozen/indis26-final-08f6e405/main.pdf`, SHA-256
`08f6e40504f4a69acbab70076d41168919a77d1ed66dfb3a44235effe624a1d3`.
