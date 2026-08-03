# Review round 1 on frozen PDF c311bcc2 — QUALIFIES, superseded by five fixes

Frozen PDF: `frozen/indis26-final-c311bcc2/main.pdf`
SHA-256: `c311bcc2494dcae6dee8c81dc32c0af368452b29f851cbd8d276cd528d2b7ce5`
Pages rendered to `scratchpad/rev-c311bcc2/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | — |
| Element B | Minor Revision | 0 | 0 | — |
| INDIS-PC | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. The INDIS-PC's award position was the
strongest yet: "Shortlist yes; first place not as it stands."

## Prior-round work verified

- Both fixes from the previous round confirmed. Element B recomputed the new
  offered rate at 274.07 Mbit/s and confirmed it clears the 250 bound; all three
  reviewers found the notation now declared.
- **The invalidated contrast finding is settled.** Element A, instructed this
  round to separate colour families by pixel count before measuring, reported
  label-glyph contrasts of 11.51, 15.24, 8.29 and 7.34:1 -- "all four pass WCAG
  AA and all four pass AAA" -- matching the assistant's own histogram and the
  four earlier rounds. It added a detail not previously checked: the orange fill
  is edged in its own 8.29:1 label colour, so the 3:1 non-text criterion is met
  by the outline.

## New evidence of measurement soundness

Element B ran a four-way consistency test the paper never states and it holds
without exception. Pre-shaper byte overhead against the unshaped baselines is
+0.20% (peak pull), +0.20% (1G pull), +16.39% (250M pull), +0.87% (1G sync),
+2.61% (250M sync). Every path whose offered rate sits below its bound shows
0-3% overhead; the only path whose offered rate exceeds its bound (274.1 against
250) is the only one with double-digit overhead. Element B: "I attempted to
break this measurement and could not."

The INDIS-PC rejected a candidate blocker with an argument worth recording: the
offload's storage-side reads are incurred identically by the pull path, and
Section VI states all paths read from the same physical node, so the difference
the placement decision turns on is exactly the client-link leg.

## Five fixes

**1. Table V's caption contradicted itself.** It opened "Every value is the cell
median over the registered records" and closed "The session column sums the six
paired queries." Element A: the opening sentence "is false about two of six
columns and is retracted three sentences later," with 467.0 against 6 x 77.6 =
465.6 as proof. Now "The elapsed-time and traffic entries are cell medians over
the registered records."

**2. The Conclusion named the wrong link for its own number.** It printed "while
on the shared link synchronization does not break even until roughly 8.5x10^5
queries," but Section V-D derives that figure as "the client link breaks even",
Section IV-A registers the response as client-link bytes, and Fig. 3(b) is
titled "Client-link traffic". Element B: in this paper "shared link" denotes a
different counting point, the storage-host fabric egress measured at 96.3
Gbit/s. The INDIS-PC independently flagged the parallel generalization in the
abstract. Now "on the client link".

**3. A false connective in Section V-D, introduced two rounds ago.** "Offloading
is therefore slower than the client's own execution" does not follow from the
preceding sentence about the two crossovers; element A notes it is the premise
that makes the crossover finite, not a consequence, and that the next sentence
opens with "therefore" as well. The connective is removed.

**4 and 5. Two defects in one Discussion sentence, both in text added in an
earlier round.** "The offloaded round trip stays three times the client's own
local execution" equated a duration to a process (element A), and element B
rated "three times" in-envelope rather than PASS because the span is 3.03-3.17.
"what offloading saves is the bytes" took a singular verb with a plural
complement (element A). The sentence is now "The offloaded round trip stays
about three times the client's own local execution time, so offloading saves
link bytes rather than time."

Also applied, on element A and element B convergence for a third consecutive
round: the tilde convention now states that cell medians are "written at the
cell's link share R in the rule below," which covers the offload median's
argument in Eq. (1).

## Held

Element A: the "bandwidth" label for a byte-count response, the panel (a)
annotation placement, undeclared log axes on panels (a) and (c), Table II's
missing midrule, the enumeration-format split, two over-length sentences,
range-separator style, references [23] and [24], and the absent limitations
paragraph.

Element B: gate median versus per-record minimum, the unstated decimal byte
convention, the saturation-load generator, the 50.4 Gbit/s ceiling provenance,
Eq. (1)'s R not being injective over the grid, unused T-tilde notation, and the
abstract's closing sentence.

INDIS-PC: the word "only" in the crossover sentence, "The network then moves
kilobytes" in the abstract and Fig. 1, and the pull-versus-sync achieved-rate
paragraph, which it has now named for four consecutive rounds as the one
in-scope addition that would move the paper to first place.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends page 8; REFERENCES begins page 9.
No page 1-9 column underfilled. Fig. 3 frames span rows 179-409 in all three
panels. Equation (1) reproduces at 6.379, 16.038, 61.871; offered rate 274.1;
S-tilde ratios 9.563 and 3.7483; offload/local span 3.03 to 3.17, which the new
"about three times" now covers. All 46 citations, zero \thanks, zero em dashes.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-2f72604e/main.pdf`,
SHA-256 `2f72604e4e6eca5942bbe54d90dd28fb7a0a12e0ccd802b5f35fb476c560d45f`.
