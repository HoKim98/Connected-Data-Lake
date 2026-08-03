# Review round 1 on frozen PDF bc7e856f

Frozen PDF: `frozen/indis26-final-bc7e856f/main.pdf`
SHA-256: `bc7e856f2ea2dacc5a34db9017dc4261191e1081ae88b6f46308f1cbf5456b87`

## Build verification

10 pages; content fills pages 1-8 and ends at the bottom of page 8 with no
reference entry on it; page 9 opens with REFERENCES; references occupy pages
9-10. 0 errors, 0 overfull, 0 undefined.

## What changed since the previous freeze

Four printed inaccuracies, each named by an independent reviewer:

- "Client-link traffic sits where the four properties meet, at the intersection
  of data access, operation placement, and storage control" announced four and
  named three. Flagged independently by element A and element B. Clause removed.
- "The serving side's ceiling is its service path" is a category error. Now
  "is set by its service path".
- "Table II arranges the reviewed systems along four properties" promised
  coverage the table does not deliver; Section III reviews about forty systems
  and Table II holds four. Now "four representative systems".
- "which is 4.1x faster" attaches grammatically to 77.6 seconds. Now
  "a 4.1x speedup".

One measured visual defect, raised by no previous reviewer: Fig 1 and Fig 2 lane
labels used the undarkened series colours while Fig 3 darkens its label colours.
Measured WCAG contrast was orange 2.51:1, failing AA and the 3:1 large-text
floor, and red 4.34:1, below AA. All six lane labels now use the darkened
variants. Verified by render at 300 and 200 dpi.

Tables I and II had no inter-row separation while Tables III to V do. Five
independent element A reviews flagged it. addlinespace added to 4 rows in
Table I and 8 in Table II. Verified by render.

## Round status

Element A, element B and INDIS-PC launched on the frozen PDF. Count 0/8.

## Element B verdict: MINOR REVISION, no Major

"I decline to file a Major." Every ratio, sum, decomposition, percentage,
crossover and session total recomputed passes, and none depends on favorable
rounding. Service gate verified robust across its entire rounding envelope:
worst case 42.95/50.45 = 85.134 percent, still clearing 85.

Independent cross-validation it identified and called the most convincing
measurement result in the paper: at the 250 Mbit/s share the two data-moving
paths land at 94.19 and 94.35 percent of the share, from completely different
byte volumes (4.88 GB against 23.0 GB) and completely different elapsed times
(165.8 s against 780.1 s). Two independent paths agreeing on the delivered
fraction of the policer to within 0.16 pp corroborates both the shaper and the
counting point.

Dispersion verified sufficient for the paired arms: pull min exceeds offload max
in every cell (75.0 > 18.9, 60.0 > 19.0, 62.7 > 19.4, 164.8 > 18.9), so the
ordering of the medians is not in question.

Minors filed, all HELD under the policy:
- B-1 the service gate is registered as a floor holding throughout the records
  but evidenced by a per-cell median 0.32 pp above it; print the minimum egress
  and minimum service share, and the service share per arm.
- B-2 Table IV drops the service gate's denominator.
- B-3 the 0.7 percent invariance is a median-to-median spread; the record-level
  spread inside the 1G cell is 3.19 percent.
- the storage-side page cache is uncontrolled for the crossover.
- SS5.1 "practical under sustained fabric contention"; SS5.2 SS VI's "not by its
  processors or its store" is a negative causal attribution with no printed
  utilization evidence.
- the 50.4 Gbit/s ceiling's provenance and the collaborator stream count.
- artifact statement; N* over-precision at three significant figures from n=3.

## INDIS-PC verdict: ACCEPT, 0 accept-blocking gaps

"I went looking for a blocker and did not find one."

All 17 Fig 3 bars verified in pixels, within 1 px of the position their printed
label demands, across all three panels. Panel (a) 89.0 px/decade uniform, panel
(b) 24.5 uniform, panel (c) 93.5. No truncated baseline, no distorted axis.

TPC-H verified at the qualification parameters, and the expected value
12,330,426,888.4637 is 0.13 percent off exact linear scaling from the SF-1
qualification answer, which is the expected dbgen non-linearity. Sizing checked
independently: 23 GB Parquet for SF100 lineitem is about 38 bytes per row over
600M rows, and the 4.88 GB pruned scan at 21.2 percent of the table is
quantitatively right for four of sixteen columns given l_comment dominates the
rest.

It recorded the same cross-check element B did, independently, and called it
something a fabricated table would not produce: pull and sync landing at 94
percent of the 250 Mbit/s share from different paths and different table rows.

Its stated reason for accepting: "The paper also repeatedly points at its own
less flattering numbers, the 5.68 GB worst case in a caption, the absent
core-cell sync record, no cell registered the narrow share and the peak
together. That is the behavior of a measurement paper that intends to be
checked."

Thirteen non-blocking gaps, all held. Its top two: the absent network/compute
time decomposition (the post-hoc class) and the unreported gate-exclusion counts
and minima, which element B filed as B-1.

## Round status

Element B MINOR / 0 Major. INDIS-PC ACCEPT / 0 accept-blocking. Element A still
running.

## Element A verdict: MINOR REVISION, no Major

"Everything reproduces. I found no printed falsehood."

It confirmed the contrast fix from this freeze landed. Sampled and converted
every coloured label: red 9.61, blue 13.72, orange 6.47, gray 7.34 against
white. "Lowest text contrast is 6.47 (the orange 23.0 GB), comfortably above
WCAG AA and above AAA for large text." The previous freeze measured that same
orange at 2.51.

Alignment measured again and clean: all three panel frames share top spine
y=184 and bottom y=416 to the pixel; the (a)/(b)/(c) labels share baseline row
y=162; each title centred on its panel within 1 px. Table V's sync column
verified as correct right-alignment, with "=" at x=649-657 and "+" at x=715-723
in all three rows.

It checked every enumeration promise in the paper against what is listed:
three functions, five stages, three parts, three registered responses, five
elements, three serving roles, four representative systems along four properties
with three closing rows, four registered regimes, two admission gates. All
correct. One soft case remains: p6's "Two thresholds are fixed in advance for
the constrained-share cells" is followed by three registered gates in Table IV.

Held Minors: row separation still not visible in Tables II, III and IV by its
measurement; the "Bandwidth" response name against a byte count; eDMA never
expanded; "cell", "arm", "grid" used before definition; eight sentences over 45
words; the Section III orphan subsection; references [23] and [24] without
venues; the Discussion's brevity.

# ROUND 1 RESULT: QUALIFIES

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | - |
| Element B | Minor Revision | 0 | 0 | - |
| INDIS-PC | ACCEPT | - | - | 0 |

Zero filed Major, zero filed Reject, zero accept-blocking gaps. No judge needed.

Consecutive qualifying rounds on bc7e856f: **1/8**.
