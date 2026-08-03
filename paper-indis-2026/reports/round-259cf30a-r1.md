# Review round 1 on frozen PDF 259cf30a — QUALIFIES, superseded by seven fixes

Frozen PDF: `frozen/indis26-final-259cf30a/main.pdf`
SHA-256: `259cf30a845b7ac6ecef6f54626ca00cb1f92b6d8bb69f327e7717cb76b5b008`
Pages rendered to `scratchpad/rev-259cf30a/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | — |
| Element B | Minor Revision | 0 | 0 | — |
| INDIS-PC | **Accept, and WOULD NOMINATE for best paper** | — | — | 0 |

Zero valid Major, zero valid Reject. The INDIS-PC answered the award question
YES for the second time in the sequence.

## The Eq. (1) repair verified by all three

Element B: "Equation notation -- consistent with its evaluation." Element A
confirmed Eq. (1) is the correct solution of S~ + N L~ = N E~_offload with the
denominator condition stated. The INDIS-PC verified the derivation from first
principles and spot-checked it at N = 6.4 (sync 120.9 s vs offload 121.2 s).

Element B established something no prior round had: **the gates clear at the
printed extremes, not only at the medians** -- worst-case 1 Gbit/s ratio
62.7/19.4 = 3.23 against a 2.5 floor, worst-case 250 Mbit/s 164.8/18.9 = 8.72
against a 6 floor, worst-case latency superiority 74.8 percent against a 5
percent floor.

Element B's summary: "I attacked this from every direction I have and found no
arithmetic error, no infeasible transfer, and no figure that misrepresents its
number." Element A: "no accept-blocking defect and no printed falsehood."

## Adjudication: seven fixes

**1. A printed falsehood, named as false by element B and verified.** Section
IV-B printed "All quantities in the rule are measured on the same client link as
the other two paths." The rule's quantities are S~(R), E~_offload(R) and L~(R),
and L is the local execution interval -- the client answering from its already
synchronized local copy, which moves zero client-link bytes, as Section V-D
itself describes. Now "measured at the same client as the other two paths."

**2. A non sequitur in the Discussion, filed by element A AND element B.**
"The offloaded round trip stays three times the client's own local execution,
so offloading wins on the bytes that never cross." Element A: the sentence
"supports two incompatible parses," since "wins on X" elsewhere means "is the
better choice." Element B: "the premise does not entail the conclusion as
phrased." Now "so what offloading saves is the bytes that never cross rather
than execution time."

**3. Residual notation split, filed by element A AND element B.** After the
Eq. (1) repair, Section V-D still printed "a synchronization interval S(R) and a
local execution interval L" -- one symbol with an argument, one without, neither
with a tilde -- and Section VII printed bare "S grows 9.6-fold" for a quantity
that is S~. Both now carry the tilde and the share argument, matching Eq. (1).

**4. The admission rule stated two ways, filed by element A AND element B.**
Section IV-A prints a per-record filter ("Records taken while either gate fails
do not enter the grid") while Section IV-C printed a cell-level condition
("throughout the records"). Element A: "as printed the paper states its
admission rule two ways." Now "throughout the admitted records," which makes the
second a consequence of the first rather than a second procedure.

**5. A directionally inverted comparison, element A in two consecutive rounds.**
"This ordering also places the offloaded execution below the client's own"
followed by numbers showing 18.9 s against 6.2 s. Element A: "'below' is
directionally inverted," and the same paragraph had just used "below" to mean a
smaller numeric value. Now "Offloading is therefore slower than the client's own
execution."

**6. The "Two thresholds" miscount, element A in two consecutive rounds.** Two
kinds follow but three numeric bounds are named (2.5, 6, 10 percent), and
Table IV registers three. Now "Two kinds of threshold."

**7. Section V-C's share sentence, element A and the INDIS-PC on different
aspects.** Element A: "stays under every share except 250 Mbit/s" is loose
because two of the four cells are unshaped and have no share. INDIS-PC: at
250 Mbit/s the offered rate is 274.1 Mbit/s, so it "exceeds" rather than "meets"
the bound. Now "stays below the 1 Gbit/s share, and only at 250 Mbit/s does the
offered rate exceed the bound."

## Held

The abstract's closing sentence (element B this round, INDIS-PC last round, on
different grounds and neither calling it false); "the measurement gateway"
without a printed antecedent; the 1 Gbit/s floor sitting below the idle
baseline; "at the line-rate ceiling" for 96.3 (element B: "self-correcting since
96.3 is always printed alongside"); gate median versus per-record minimum; the
50.4 Gbit/s ceiling method; traffic dispersion; N* significant figures; eDMA
never expanded; "the grid" undefined; the circular opening sentence; eight
over-length sentences; references [23] and [24]; and the Section IV roadmap
split over which part carries the decision rule.

Award additions held again: the storage-side price per cell, the gate telemetry,
and the pull-path decomposition.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends page 8; REFERENCES begins page 9.
No page 1-9 column underfilled. Fig. 3 frames still span rows 179-409 in all
three panels, so the alignment repair survived seven edits. Equation (1)
reproduces at 6.379, 16.038, 61.871; S ratios 9.563 and 3.7483. All 46
citations remain. Seven new strings present exactly once, five stale strings
absent.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-eceaaff7/main.pdf`,
SHA-256 `eceaaff74ed758baadfa92ac38f82e06eb16774c2e81b87dbb92f4ff87aa942e`.
