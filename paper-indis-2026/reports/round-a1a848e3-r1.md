# Review round 1 on frozen PDF a1a848e3 — QUALIFIES, but superseded by fixes

Frozen PDF: `frozen/indis26-final-a1a848e3/main.pdf`
SHA-256: `a1a848e353460b7a79c6492bceb5636f8b7021393a43cabda7d4e7e9b4977341`
Pages rendered to `scratchpad/rev-a1a848e3/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A (presentation) | Minor Revision | 0 | 0 | — |
| Element B (measurement rigor) | Minor Revision | 0 | 0 | — |
| INDIS-PC (gap analysis) | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. The round qualifies on its verdicts.

## Independent verification the reviewers performed

- Element B recomputed ~40 derived quantities: three crossovers, three sync
  decompositions, five ratios, four delivered rates, two gate percentages, the
  byte break-even, the invariance figure, all eight session-total envelopes.
  All PASS. Wire feasibility tested in both directions for all seven
  transferring cells; all feasible. The 250 Mbit/s pull's offered 274.1 Mbit/s
  decomposes as delivered 235.5 + dropped 38.6, and 0.80 GB / 5.68 GB = 14.1%
  matches 38.6 / 274.1 = 14.1%. The SF100 Query 6 scalar checks against the
  TPC-H validation answer to 0.13%.
- Element A measured all 17 bars in Fig. 3 against their log axes: every bar
  encodes its printed value to within 1-2 px. The three panels share frame top
  y=181 and bottom y=400 exactly, one label baseline at y=163, and one x-tick
  baseline at y=423. Contrast sampled, not eyeballed: every coloured label
  clears AA (6.1:1 worst case), and grayscale separation is 41-44 levels.
- INDIS-PC verified the same geometry independently and confirmed every
  enumeration promise, every gate denominator, and that no claim exceeds its
  registered records.
- Pages 1-9 fill both columns to y=1495-1496 of 1650. U48 holds.

## Adjudication

Fix-class under the standing hold policy (valid Major/Reject, or a printed
falsehood: a number contradicting a table, or a claim the text elsewhere
refutes). Four found, all applied:

1. **Fig. 1 caption, refuted by the paper's own SS IV-B.** Printed: "The lanes
   carry different volumes because the operation runs in a different place."
   The synchronization client executes the same plan locally, in the same place
   as the pull client, yet the lanes carry different volumes. Filed by element A.
   Now: "The lanes carry different volumes because of where the operation runs
   and how often the transfer is paid."

2. **SS III-A universal quantifier, refuted by the paper's own Eq. (1).**
   Printed: "These are properties of the measurement, not of the frameworks,
   and hold for any storage-side offload mechanism." Eq. (1) is defined only
   when the offload round trip is slower than local execution; a mechanism with
   a faster round trip has no finite crossover. Filed by element B (M6) and by
   the INDIS-PC (non-blocking item 8) independently. Now: "... and the first two
   hold for any storage-side offload mechanism."

3. **SS V-C unqualified binding claim, refuted by Table V.** Printed: "so the
   client link binds only at 250 Mbit/s." The synchronization arm delivers
   23.2 GB in 208.115 s at the 1 Gbit/s share, 891.8 Mbit/s or 89 percent of
   the share, a 2.55x slowdown against the idle 81.570 s. The 1 Gbit/s bucket
   binds sync. Filed by element B (M5). Now: "so the share binds the pull only
   at 250 Mbit/s."

4. **SS V-D order-of-magnitude characterization, wrong for one cell.** Printed:
   "four orders of magnitude above the elapsed-time crossover." Per cell the
   ratio is 851,852/6.379 = 1.34e5 on the idle fabric and 877,323/61.871 =
   1.42e4 at 250 Mbit/s, so the span is four to five orders. Filed
   independently by all three reviewers (A item 1, B in-envelope note, PC
   non-blocking item 7). Now: "four to five orders of magnitude above the
   elapsed-time crossover."

Held (Minor, count would continue on them): element A's "at the line rate" for
a measured 96.3 Gbit/s (the paper's consistent register, number printed
adjacent in the abstract and SS V-A), processors/cores unit drift, Table II's
network-response column wording, panel (a) label size, legend centring,
Table V within-cell ragged left edge, Fig. 2's "4.9 GB/query" rounding.
Element B's M1 (per-record gates verified by a median), M2, M3, M4 ("rate
invariance" verified on response times), M7 (N* significant figures), M8
(no dispersion on traffic), M9 (median convention), M10 (responses 2 and 3
correlate to 1 percent), artifact statement. The INDIS-PC's thirteen
non-blocking items.

## Award assessment recorded

INDIS-PC: would not nominate as it stands. Award-quality in the print: the
admission-gate discipline with both denominators printed, the SS V-D control
that prints the offload executor as 3x slower than the client's own local
execution, traffic accounting consistent with the printed shaper placement and
burst size, and N*(R) re-derivable from printed three-decimal inputs. The one
addition that would most raise it: a second query whose result is not a scalar.
Element A reached the same conclusion independently and named the same cap.
Both note this needs new measurement and is not closable in print.

## Outcome

The round qualified on verdicts, but four fix-class findings were applied, so
the PDF changed and the count resets to 0/8. Re-frozen as
`frozen/indis26-final-68cdb3f2/main.pdf`, SHA-256
`68cdb3f27bb2b9c8e540b26eeb34f5f8080678b26b273214d987645aec612848`.
