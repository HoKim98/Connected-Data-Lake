# Review round 2 on frozen PDF bc7e856f

Frozen PDF: `frozen/indis26-final-bc7e856f/main.pdf` (byte-identical to round 1)
SHA-256: `bc7e856f2ea2dacc5a34db9017dc4261191e1081ae88b6f46308f1cbf5456b87`

## INDIS-PC verdict: ACCEPT, 0 accept-blocking gaps

It measured the ink block at x in [102,1173] of 1275 px and y in [108,1496] of
1650 px on every page, and verified all 46 references are cited and every float
is referenced before it appears.

It defused the resource-asymmetry objection with arithmetic no previous reviewer
had done: the offload consumed a median 3.8 cores, so the two arms cost
18.8 x 3.8 = 71 core-seconds against the client's local 6.1 x 10 = 61
core-seconds for the same scan. That is about 17 percent Wasm OVERHEAD, not a
compute advantage.

It also explained the offload's rate invariance from the printed burst size: a
10 ms burst at 250 Mbit/s is 312 kB, so a 27 kB exchange never touches the
bucket. The 100-byte drift between cells is TCP header and ACK noise, not a
contradiction with the counting rule.

All eleven Fig 3(a) bar tops measured sub-pixel; drawn pull/offload ratios
4.15, 3.20, 3.46, 8.79 against printed 4.1, 3.2, 3.4, 8.8.

TPC-H verified a legal instantiation: DATE=1994-01-01, DISCOUNT=0.06 +/- 0.01,
QUANTITY=24, all inside the specified substitution ranges, with the registered
scalar at 100.13x the SF=1 validation answer.

Ten non-blocking items, all held. Its top item is the unreconciled pull-versus-
sync gateway rate, which it calls "a missing analysis, not a printed error".

## Element B verdict: MINOR REVISION, no Major

"Every derived quantity in the paper recomputes correctly, and not one of them
depends on a favorable rounding assumption."

New verification no previous reviewer performed: it showed the unit convention
is load-bearing and that the paper uses the only self-consistent one. Under a
GiB reading the 250M pull would deliver 252.8 Mbit/s through a 250 Mbit/s
shaper, which is impossible.

It also credited the "235 to 236 Mbit/s" band as correct practice rather than
vagueness: the two-value range is exactly the interval induced by rounding
"4.88 GB" (4.875 gives 235.22, 4.885 gives 235.71), and both map to 94 percent.
"This is the correct way to report a rate derived from a rounded input."

It bounded N* from the printed envelope by attributing the entire sync total
spread to S: idle 6.30-6.46, 1G 15.67-16.31, 250M 61.43-62.08, about plus or
minus 2 percent. Its conclusion: the three-figure precision of 6.4 / 16.0 / 61.9
is defensible from the printed envelope; the paper simply does not show it.

It ran an exact paired sign test: with complete arm separation in every cell at
n=6, one-sided p = 1/64, the floor attainable at that n.

It stress-tested the service gate at worst-case rounding, 42.95/50.449 = 85.14
percent, still clearing.

It recorded that the engine and execution-site confounds "cut toward the paper,
not against it, because the print supplies the internal controls that refute
them."

Eight Minors, all held.

## Element A verdict: MINOR REVISION, no Major

"No printed falsehood, no failed recomputation, no format violation, no figure
that misrepresents its data, no clipped or illegible element, no contrast
failure, no broken enumeration promise."

It re-verified the contrast fix independently and in more detail than round 1:
Fig 3 label inks measured 11.5:1, 15.2:1, 8.3:1 and 7.3:1; Fig 1 8.7 to 12.8:1
with the weakest at 6.0:1; Fig 2 6.5 to 19.9:1. "No contrast defect anywhere."

It checked every enumeration promise in the paper and found all kept: two
summary items, sections II-VIII named, three functions, five stages, four
representative systems along four properties, final three rows, three parts,
three registered responses, two admission gates, three roles, five fixed
elements, three serving roles, three figure panels. "Nothing over- or
under-delivered."

Alignment re-measured: frames share top y=184 and bottom y=416 exactly, the
(a)/(b)/(c) labels occupy rows 152-164 in all three panels "one baseline, to the
pixel". Table V numeric registration verified column by column and called
"carefully typeset".

Held Minors: the Section III lone subsection; a 2 px box overlap in Fig 2;
Table II row separation still thin at 6 to 10 px; six sentences over 45 words;
five undefined terms in the abstract; four instances of garbled predication; the
unsourced "3.8 cores"; the Discussion restating rather than discussing.

# ROUND 2 RESULT: QUALIFIES

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | - |
| Element B | Minor Revision | 0 | 0 | - |
| INDIS-PC | ACCEPT | - | - | 0 |

Consecutive qualifying rounds on bc7e856f: **2/8**.
