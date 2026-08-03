# Review round 1 on frozen PDF 8f16649f — QUALIFIES, superseded by the Eq. (1) notation fix

Frozen PDF: `frozen/indis26-final-8f16649f/main.pdf`
SHA-256: `8f16649f287159d19c783c8d3d7e1f5ece6b827faed09a36a6f1c8813e150106`
Pages rendered to `scratchpad/rev-8f16649f/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A (presentation) | Minor Revision | 0 | 0 | — |
| Element B (measurement rigor) | Minor Revision | 0 | 0 | — |
| INDIS-PC (gap analysis) | **Accept, "without required changes"** | — | — | 0 |

Zero valid Major, zero valid Reject.

## Both prior regressions confirmed repaired

- Element B on scope: "I found no claim that extends past the cells registered
  and measured," and it explicitly traced three back-references to their true
  antecedents. The Section VI antecedent collision is gone.
- Element A measured Fig. 3: all three panel frame tops at y=179 identical to
  the pixel, frame bottoms within 1 px (0.48 pt, rasterisation rounding), the
  (a)/(b)/(c) label baselines within 1 px, sub-captions centred to half a pixel,
  and all 17 bars faithful to within 1 px. The INDIS-PC measured the same
  independently and got a worst-case bar error of 0.3 px in panel (a).

## Recomputation

- Element B: **39 of 39 derived quantities PASS, zero FAIL, none reachable only
  under favourable rounding.** It also found an unprinted cross-check that
  passes: the session ratios reproduce the per-query ratios in all four cells.
- Element A: every derived value reproduces across 27 repeated quantities;
  "I found no printed falsehood and no two printed statements of the same
  quantity that disagree."
- INDIS-PC: every derived value checks; TPC-H Q6's substitution parameters are
  the canonical reference triple (1994-01-01, 0.06, 24); at N=6 the sync arm
  costs 118.5/243.9/817.4 s against offload's 113.5/114.1/113.0 s, exactly as
  N* > 6 requires.

The INDIS-PC also noted that panel (b)'s log baseline understates the authors'
own 180,000x advantage, so the figure's one visual liberty runs against them.

## Adjudication

**Fixed: Eq. (1) notation, filed by ALL THREE reviewers.** Section IV-B
establishes the tilde as the cell-median mark ("The cell medians are written
T~ and E~"), but the equation printed `S(R)/(E~_offload - L)` with S and L bare
and no share argument on E~_offload, while Section V-D evaluates all three
symbols as per-cell medians (81.570/6.148/18.935 and so on). Element A: "As
printed, the equation does not match how it is evaluated ... the central formal
object of the paper needs S~(R) and L~(R)." Element B: "The formula's notation
is therefore not equivalent to the computation it labels." The INDIS-PC filed
the missing cell argument on E~_offload. All three noted there is no numeric
consequence, and all three N* still reproduce at 6.379, 16.038, 61.871.

Applied: the convention sentence generalized to "A tilde marks a cell median,
as in T~_{p,r} and E~_{p,r}"; the cost model to "costs S~ + N L~"; Eq. (1) to
N*(R) = S~(R) / (E~_offload(R) - L~(R)); and the domain condition to
E~_offload(R) > L~(R).

**Also fixed: the Fig. 3 caption's "the measured per-cell traffic of all three
paths."** Table V's core row prints sync as "not registered," so all three paths
appear only in the three supporting cells. Element A filed this as a caption
over-reach. It is the same defect class three reviewers confirmed in Section VI
last round, and the fix is one phrase: "of each registered path."

## Held

Element A: the "bandwidth" label for a byte-count response (single reviewer;
the response is explicitly defined in Section IV-A and both other reviewers
accepted it), the abstract omitting 4.1x, eDMA never expanded, Fig. 2's
host-level versus container-level processor labels, three sentences over 45
words, the "below" polysemy, the panel (c) gray fill, the p3 predication, and
the twelve path aliases.

Element B: gate median versus minimum, "rate invariance" name versus statistic,
N* significant figures, traffic dispersion, "at the line rate" without a number
in the Conclusion, and "its 23.0 GB" in Section VI.

INDIS-PC: all seven of its non-blocking items.

**"its 23.0 GB" was raised by two reviewers and still held**, because both
explicitly declined to call it false. Element B: "small drift." INDIS-PC: "Loose,
not false." The fix trigger requires a printed falsehood or a valid Major.

Ruled INVALID for the fifth time: the tone finding against "Separation into one
core cell and three supporting cells is deliberate," required verbatim by
STYLE-SKILL R7 and A8.

## Award additions NOT taken

Element A and the INDIS-PC again named the pull-path decomposition from the
printed L as the highest-value in-scope addition, and element A added three
more (per-record gate minima, the session-level invariance of 113.0-114.1 s
across all four cells, and moving the 3.8-core figure into Section VI). All
held. Element A measured that the paper is "at the limit with zero slack --
every addition must be paid for by a deletion," and the last addition paid for
that way produced two regressions.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends page 8; REFERENCES begins page 9.
Pages 1-9 fill both columns to rows 1492-1496. Fig. 3 frames still span rows
179-409 in all three panels. Equation (1) reproduces at 6.379, 16.038, 61.871.
All 46 citations remain.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-259cf30a/main.pdf`,
SHA-256 `259cf30a845b7ac6ecef6f54626ca00cb1f92b6d8bb69f327e7717cb76b5b008`.
