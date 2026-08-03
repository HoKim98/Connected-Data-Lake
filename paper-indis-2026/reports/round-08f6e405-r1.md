# Review round 1 on frozen PDF 08f6e405 — QUALIFIES, superseded by the award addition

Frozen PDF: `frozen/indis26-final-08f6e405/main.pdf`
SHA-256: `08f6e40504f4a69acbab70076d41168919a77d1ed66dfb3a44235effe624a1d3`
Pages rendered to `scratchpad/rev-08f6e405/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A (presentation) | **Accept** | 0 | 0 | — |
| Element B (measurement rigor) | Minor Revision | 0 | 0 | — |
| INDIS-PC (gap analysis) | **Accept** | — | — | 0 |

Zero valid Major, zero valid Reject. **No fix-class finding from any reviewer.**
All three state independently that they found no printed falsehood:

- Element A: "I found no printed falsehood." Twenty-one derived values recomputed,
  twenty-one reproduce. Every bar in Fig. 3 within 1.5 px on a correct log axis.
  Every coloured label clears 6.2:1 contrast. Frames, label baselines and Table V
  digit registration all exact.
- Element B: "no printed number is false." 31 checks, 0 arithmetic failures. Five
  of ten confounds ruled out outright by the printed design controls.
- INDIS-PC: "There is no printed falsehood, no internal-consistency failure, no
  unsupported headline, no unfair comparison, no misleading visual, and no format
  violation."

Element B and the INDIS-PC each independently found the same unprinted
cross-check and confirmed it passes: at the 250 Mbit/s share the pull delivers
235.5 Mbit/s and the sync delivers 235.9 Mbit/s, two independent paths through
the same token bucket agreeing to 0.17 percent.

## Adjudication: no fixes, one award action

Nothing filed this round met the fix trigger. All held: element B's seven
reporting-gap Minors (gate evidence as median, ceiling provenance, traffic
dispersion, N* significant figures, "rate invariance" wording, the Conclusion's
byte-crossover phrasing, the scalar-result caveat) and the INDIS-PC's ten
non-blocking items.

Ruled INVALID again: the INDIS-PC tone check's "Separation into one core cell
and three supporting cells is deliberate," required verbatim by STYLE-SKILL
R7/A8. The PC itself concedes Section III-A is "genuinely informative in
content, not a plea."

**The award action.** Element A and the INDIS-PC converged on one
accept-to-award gap and both stated it is closable with no new runs. Element A:
"Section VII Discussion is forty words ... A paper that produces a
pre-registered grid, a closed-form placement rule, and a counter-intuitive
ordering result, and then declines to interpret any of it, is not a best paper.
This is the whole distance between where the paper is and the award." SKILL.md
section 8 directs that such a gap be closed. Three interpretations were added,
each arithmetic on values already printed:

1. **The two crossovers disagree.** Elapsed time turns over at 6.4 to 61.9
   repeated queries; the client link does not turn over until roughly
   8.5x10^5. An operator who prices the analyst's wait therefore reaches a
   different decision from one who prices the shared fabric. Named by both
   reviewers.
2. **Where the share begins to bind.** From the idle fabric to the 250 Mbit/s
   share the client link narrows 400-fold while S grows 9.6-fold
   (780.074/81.570 = 9.563), so the idle copy was never bound by the link. From
   1 Gbit/s to 250 Mbit/s the link narrows fourfold and S grows 3.75-fold
   (780.074/208.115 = 3.748), so there the share does bind it. Element A called
   this "the sharpest network statement available in this measurement."
3. **The win is transport, not compute.** The offloaded round trip stays three
   times the client's own local execution (18.832/6.224 = 3.03 to
   18.949/5.973 = 3.17), so offloading wins on the bytes that never cross.
   Named by both reviewers.

## Paying for it in page budget

Page 8 had no headroom, and the addition initially pushed eight lines of the
immutable Acknowledgment onto page 9, a format violation. Space was recovered
only from material reviewers had themselves flagged as redundant or defective:

- The duplicate ePipe and Roadrunner descriptions in the Serverless paragraph,
  flagged by element A as "each described twice in consecutive paragraphs with
  the same content." Both citations survive elsewhere.
- The duplicate DoCeph description in the storage-path paragraph. Citation
  survives in the network-storage paragraph.
- The Section III roadmap sentence, which taught the reader how to read the
  section (guideline 12).
- The Section VI restatement that the node "carries all of it simultaneously,"
  which the section's own interpretive closer repeats.
- The Section I 69-word sentence, flagged twice by element A as the worst
  sentence in the paper and as using "regimes" in two senses eight words apart
  while every other part of the paper says "cells." Rewritten as two sentences
  of 40 and 15 words, and the word "regimes" now appears nowhere in the paper.
- Fig. 3 height reduced from 0.325 to 0.312 of the text width. Re-rendered and
  re-read at magnification: no clipping, no overlap, all labels legible,
  "786.3" still clears the right spine.

All 46 citations remain, and the reference list still ends at [46].

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends on page 8; REFERENCES begins on
page 9. Pages 1-9 fill both columns to rows 1492-1496 of 1650. Equation (1)
reproduces at 6.379, 16.038, 61.871; sync decompositions at 87.718, 214.088,
786.298. Five new Discussion strings present exactly once; four stale strings
absent.

## Outcome

The round qualified on verdicts with no fix-class finding, but the award
addition changed the PDF, so the count resets to 0/8. Re-frozen as
`frozen/indis26-final-3bb16783/main.pdf`, SHA-256
`3bb16783959b2293aadcb3d9011401a476627ce9bc4ebad4992df67a1fd6aa14`.
