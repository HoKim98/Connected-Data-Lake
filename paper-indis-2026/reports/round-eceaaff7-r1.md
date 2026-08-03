# Review round 1 on frozen PDF eceaaff7 — QUALIFIES, superseded

Frozen PDF: `frozen/indis26-final-eceaaff7/main.pdf`
SHA-256: `eceaaff74ed758baadfa92ac38f82e06eb16774c2e81b87dbb92f4ff87aa942e`
Pages rendered to `scratchpad/rev-eceaaff7/pg-01..10.png` at 150 dpi. PDF-only.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | — |
| Element B | Minor Revision | 0 | 0 | — |
| INDIS-PC | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. All seven fixes from the previous round
verified. Element A: "No printed falsehood found. No two printed statements of
the same quantity disagree." Element B: "I found no arithmetic to break."
INDIS-PC: "I found zero factual errors. That is a stronger consistency record
than most papers I see at this bar."

Element B verified the equation repair holds ("the derivation immediately above
Eq. (1) does carry the tildes"), and confirmed a non-trivial internal check: the
114.1 s offload session total at 1 Gbit/s is exactly what the single 19.4 s
record in that row predicts. The INDIS-PC measured Fig. 3 to within 0.7 px in
panel (a) and 0.2 px in panel (c).

## One finding INVALIDATED

Element A reported that Fig. 3's orange value labels print at RGB (224,137,61),
a contrast of 2.69:1, failing WCAG AA and the 3:1 large-text floor, and called
them "the least legible text in the paper." **This is refuted by the print.**
A colour histogram of the Fig. 3 region separates two families by pixel count:

| Colour | Pixels | Role | Contrast |
|---|---|---|---|
| (224,137,61) | 8427 | orange bar fill | 2.69:1 |
| (112,68,30) | 1089 | orange label text | 8.29:1 |
| (194,79,74) | 7699 | red bar fill | 4.66:1 |
| (97,39,37) | 1010 | red label text | 11.51:1 |
| (137,137,137) | 9193 | grey bar fill | 3.50:1 |
| (86,86,86) | 799 | grey label text | 7.34:1 |
| (31,78,121) | 1886 | blue bar fill | 8.66:1 |
| (15,39,61) | 371 | blue label text | 15.24:1 |

Thousands of pixels are solid bar fills; the 371-1089 pixel families are the
thin glyph strokes of the value labels. Element A sampled the fills and reported
them as label colours. The labels use darkened variants throughout and clear
WCAG AA comfortably, exactly as four earlier rounds independently measured. No
change made.

## Two fixes applied, both converged by element A and element B

**1. An asserted rate that was never printed.** Section V-C said "only at
250 Mbit/s does the offered rate exceed the bound," but the offered rate
(5.68 GB over 165.8 s = 274.1 Mbit/s) appeared nowhere, while the rate that IS
printed for that cell, 235.5 Mbit/s, is below 250 and reads as contradicting the
sentence. Element A: "One clause would fix it." Element B: "a reader
recomputing straight from the 250M row hits an apparent impossibility and must
find the explanation two paragraphs away." Now the sentence prints the number:
"the offered rate, 274 Mbit/s counted ahead of the shaper, exceed the bound."

**2. Residual equation notation, second consecutive round.** Element A: S̃ and L̃
are never formally declared, R is never linked to the cell index r, and page 8
drops the argument. Element B: the same r-versus-R drift, and "The sync records
decompose into a synchronization interval S̃(R)" has plural records decomposing
into medians. Applied: the declaring sentence now reads "with cell medians S̃(R)
and L̃(R) at link share R"; Section V-D now reads "Each sync record decomposes
into a synchronization interval and a local execution interval, with medians
S̃(R) and L̃(R)"; and Section VII now writes S̃(R) with its argument.

Space for these came from the Section V-C 63-word sentence element A has flagged
as the paper's longest in three consecutive rounds. It is now two sentences, and
its "counted at the interface ahead of the shaped share" clause was dropped as
redundant with the new 274 Mbit/s clause two sentences later and with the
Section IV-A statement of the counting point.

## Front matter changed outside this session

The first author's email in the author block changed to `ho.kim@smartx.kr`. Per
the standing rule the front matter is never edited by the assistant and was
neither altered nor reverted; the rebuild simply carries it.

## Held

Element A: the unvisualised third response, absent whiskers on Fig. 3(a), the
55-word abstract sentence, list formatting, number style, eDMA unexpanded, the
"Total elapsed time" versus "Median elapsed time" terminology hazard, and
references [23], [24], [28].

Element B: gate temporal scope, the 43.0 Gbit/s composition, the unprinted MTU
and counting layer, N* significant figures, traffic dispersion, and the
abstract's closing sentence.

INDIS-PC: the unmeasured offload setup cost (which it marks explicitly as NOT
closable in print), promoting the byte crossover to the abstract and Fig. 3(c),
and the Figs. 1-2 gateway routing.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends page 8; REFERENCES begins page 9.
No page 1-9 column underfilled. Fig. 3 frames still span rows 179-409 in all
three panels. Equation (1) reproduces at 6.379, 16.038, 61.871; the printed
offered rate verifies at 274.1 Mbit/s. All 46 citations remain.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-c311bcc2/main.pdf`,
SHA-256 `c311bcc2494dcae6dee8c81dc32c0af368452b29f851cbd8d276cd528d2b7ce5`.
