# Review round 1 on frozen PDF 2f72604e — QUALIFIES, superseded by nine fixes

Frozen PDF: `frozen/indis26-final-2f72604e/main.pdf`
SHA-256: `2f72604e4e6eca5942bbe54d90dd28fb7a0a12e0ccd802b5f35fb476c560d45f`

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking |
|---|---|---|---|---|
| Element A | Minor Revision | 0 | 0 | — |
| Element B | Minor Revision | 0 | 0 | — |
| INDIS-PC | Accept | — | — | 0 |

Zero valid Major, zero valid Reject. INDIS-PC on the award question: "shortlist
yes, win not yet."

## Verification the round produced

- Element B: ~50 derived quantities, zero arithmetic FAILs. It verified the
  crossover at its root: at N = 6.379, sync costs 81.570 + 6.379x6.148 = 120.79 s
  and offload 6.379x18.935 = 120.79 s, exact.
- INDIS-PC: ~45 recomputations, all reproducing, and it retracted its own
  hypothesis after measuring: "my misleading-visual hypothesis about panel (b)
  is disproved." All 11 bars in panel (a) within 0.0-1.6 px, mean +0.43 px.
- Element A: every derived value reproduces; label-glyph contrast 8.29, 11.51,
  7.34 and 15.24 to 1, all clearing AAA. It stated the principle behind the
  earlier invalidation: "A naive audit that sampled the bar fills would have
  reported three failures ... those are area marks, which carry no text-contrast
  requirement."
- Two more unstated cross-checks passed: both 250 Mbit/s paths land at ~94%
  delivered utilization independently (element B), and the sync delivered rates
  2.26 Gbit/s / 892 / 242 predict S growth of 2.53x and 9.03x against measured
  2.55x and 9.56x (INDIS-PC).

## Adjudication

**A printed falsehood, named by element A, in text added the previous round.**
Section VII printed "so offloading saves link bytes rather than time."
Unqualified this is refuted by the paper's own headline: against the pull,
offloading saves 77.6 to 18.8 seconds at the peak and 60.4 to 18.9 idle, and
below N* it also beats synchronization on total time. The clause is true only
against an already-synchronized local copy. Element A: "It is also the most
quotable sentence in the Discussion." Now "so below the crossover it wins on the
transfer avoided, not on speed."

**The registered decision rule did not parse.** Section IV-A and Table IV printed
"equal-or-superior, within five percent, on the third", which read literally
requires the third response to be both superior and within five percent, so a
20 percent win would fail. Element A this round and element B last round both
filed it. Now "no more than five percent worse on the third" and, in Table IV,
"$\leq$5\% worse on the third".

**Link naming, converged by element A and element B.** Section V-D printed "On
the fabric's own budget" to introduce a computation that is entirely
client-link, and "spending that much more of the shared link"; Section VII
printed "one who prices the shared fabric" for a byte crossover counted on the
client link. Now "On the client link's own budget", "of the client link", and
"one who prices the bytes it moves".

**Three further element-A items fixed while recovering page space** (the fixes
above pushed the Acknowledgment onto page 9): the mis-attached relative pronoun
in Section V-B ("which is 3.2x faster", whose nearest antecedent was 27.0 kB) is
now "a 3.2x speedup at roughly 180,000 times less demand"; "attests that exactly
the registered participants" is now "only the registered participants"; and
"without any contention at all" is now "without contention".

## HELD on a 2-1 split

Element B found that Table V's caption promises the gates column "restates each
cell's registered thresholds beside the measured outcomes" while the core row
prints outcomes only ("egress 96.3%, service 85.3%; superior on all three"),
where the supporting rows use "floor 2.5x -> 3.4x" form. The reading is
factually correct and was verified against the source. But element A ran the
same check and reported "Caption/content agreement verified for all five tables
and three figures", and the INDIS-PC reported "Captions match their tables and
figures". Two of three reviewers read the caption's promise as satisfied by the
core row naming its gates. Held, not fixed.

## Also held

Element A: the "bandwidth" label for a byte-count response (third raising),
"at the line rate" for 96.3 (sixth raising), the unused T-tilde symbol, the
Table V 1G rounding artefact (element A: "a rounding artefact, not a falsehood"),
float placement of Fig. 3 and Table V, three over-length sentences, and
references [23] and [24].

Element B: gate median versus per-record minimum, Eq. (1)'s R not being
injective over the grid, the invariance gate scoped three ways, the decimal byte
convention, and N* significant figures.

INDIS-PC: the record rejection ledger. **This is NOT actionable.** The PC calls
it closable in scope on the reasoning that the counts exist in the campaign, but
they are not in the printed paper and not in any evidence held here, so printing
them would mean fabricating measurements. Excluded.

## Verification after the change

0 errors, 0 overfull, 10 pages. Content ends page 8; REFERENCES begins page 9.
No page 1-9 column underfilled. Fig. 3 frames span rows 179-409 in all three
panels. Equation (1) reproduces at 6.379, 16.038, 61.871. All 46 citations.

## Outcome

Count resets to 0/8. Re-frozen as `frozen/indis26-final-690ceb95/main.pdf`,
SHA-256 `690ceb95ad87f96b1e5a4c2969c72e8baa4531bc33bcc3e8035bdc997ca95e8a`.
