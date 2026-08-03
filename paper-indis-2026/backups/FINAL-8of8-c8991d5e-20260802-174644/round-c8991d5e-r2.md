# Page-fixed sequence, review round 2 on frozen PDF c8991d5e — QUALIFIES (2/8)

Frozen PDF: `frozen/indis26-final-c8991d5e/main.pdf` (byte-identical to round 1)
SHA-256: `c8991d5e1ea69f94f8523633e45e24df9d2804be7078d4c7f9f0e72b4224905e`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Notes |
|---|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | — | page/template PASS; recomputation clean ("no impossible number found"); award assessment "competitive" |
| Element B | Major Revision | 2 filed — BOTH JUDGE-INVALIDATED | 0 | — | 21/21 recomputation checks pass except the catalogued N* rounding class; registration apparatus "well above the workshop norm" |
| INDIS-PC | Accept | — | — | 0 | ordered question (a) YES; (b) best paper no (breadth ceiling); "no sub-floor impossibilities" |

## Judge adjudication of B's two filed Majors

B filed: (1) the idle pull median 60.4 s is "quantitatively contradicted"
by composing the sync path's bulk-download rate with the local-execution
time L; (2) the idle sync at an effective 2.25 Gbit/s is unexplained and
N*(idle) = 6.4 is an artifact of it. An independent judge, reading only the
print, ruled BOTH INVALID:

- Major 1 INVALID — the chain equates quantities the print itself
  distinguishes: the pull is printed as "remote Parquet reads" whose
  "projected data crosses the link"; the sync is "downloads every validated
  data file … to its local scratch" with S printed as "the
  synchronization-and-registration interval"; L is a local scan of the
  synchronized copy. "Receive and decode" is a qualitative load statement
  with no printed time or rate to falsify; the 1 Gbit/s floor argument
  rests on a hypothetical pull finishing "39–45 s" rather than the printed
  64.1 s; the printed 3.4× floor clearance is exact arithmetic on printed
  medians. (This reproduces the four-times-ruled precedent class from the
  prior sequences, and round-1 B examined the identical seam and found "no
  contradiction".)
- Major 2 INVALID — "2.25 Gbit/s" appears nowhere in print; no printed
  sentence claims the sync is transfer-optimal; the ≈50 Gbit/s ceiling is
  printed as a multi-stream aggregate from a separate host, distinguished
  from one client's single sync into its 48 GiB scratch; N* = 6.4 is
  printed strictly as "the measured crossover" under the registered stack.
  The finding's force is a counterfactual ("if the copy ran at 10% of the
  fabric") and a demand for unpromised attribution/sensitivity bounds.

With both filed Majors invalidated: zero VALID Major, zero VALID Reject
across all three reviewers. Round 2 QUALIFIES.

## Held minors (all catalogued classes; no byte changes)

N* rounding provenance; dispersion exhibits; service-ceiling precision
(≈50); scalar-result/limitation bounding clauses (banned additive prose);
processor-budget coupling sentence (banned additive prose; also the
user-ruled post-hoc 피드백 2 adjacency); 26.9/27.0 kB clause; eDMA
expansion; cell-name drift; title plural (immutable); funding footnote
(immutable); refs [23]/[24]/[28]; Fig. 1 annotation punctuation; Table V
header wraps; Fig. 3 label size; orphaned scalar at a column break; §VII
cadence flags; abstract sentence length.

## Count

Consecutive qualifying rounds on c8991d5e: **2/8**. Round 3 launches on the
byte-identical frozen PDF with the identical harness.
