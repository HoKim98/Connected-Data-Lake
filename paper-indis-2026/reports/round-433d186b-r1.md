# De-meta + layout-fixed sequence, review round 1 on frozen PDF 433d186b — QUALIFIES (1/8)

Frozen PDF: `frozen/indis26-final-433d186b/main.pdf`
SHA-256: `433d186b4b2bfb7c758b5a4d4231d066b361c1c86487bc8482112869eb95298d`
Sequence context: restarted at 0/8 after the meta-narration purge (913/914)
and the page-3 cuted-seam root-cause fix (915).

## Verdicts

| Reviewer | Label | Major (filed) | Major (valid) | Reject | Accept-blocking | Meta/tone | Non-expert abstract | Layout |
|---|---|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | 0 | — | "sparse and mostly load-bearing; none self-congratulatory" | qualified yes (one pass) | no artifact found (typography inspection instructed) |
| Element B | Major Revision | 2 | **0** (both judge-invalidated) | 0 | — | — | roughly one pass | — |
| INDIS-PC gap | Accept | — | — | — | 0 | TONE CHECK "Clean" | mostly passes | — |

Page-3 fix confirmed: element A was explicitly instructed to inspect every
page for gaps/split sentences and found none.

## Judge adjudication (SKILL.md §0)

B filed two Majors; an independent judge validated both against the PDF only.

**Item 1 (pull-baseline attribution + hardware asymmetry): INVALID AS
MAJOR.** The §IV.A sentence contrasts client ACTIVITY and never attributes
elapsed time to decode capacity — the "contradicted" claim is unprinted; the
paper prints no pull-latency decomposition (6.1 s is the sync arm's L,
printed in §V.D and load-bearing in Eq. 1); the asymmetry is fully disclosed
(Table III, Fig. 2 headers) and the paper itself prints that the small
client runs the plan locally in 6.1 s — the opposite of hiding client
capability; the demanded tuning evidence and sensitivity statement are
additive remedies named Minor-class by the calibration.

**Item 2 (RTT/wide-area escalation): INVALID AS MAJOR.** The emulation is
disclosed at four printed sites (Table III, Table IV, Fig. 2 band, §V.C);
the invariance claim is rate-scoped at EVERY printed instance ("when the
network share shrinks...", "across every rate", "across the measured
wide-area shares", and the §IV.B gate "across all shares"), so the reviewer's
50–150 ms counterfactual "refutes an unprinted claim"; the Discussion
sentence carries its own in-sentence scope anchor ("at every measured
share") and is not even falsified by the counterfactual (sub-second-to-~1 s
RTT against a ~19 s response remains fabric-class next to 165.8 s pull /
786.3 s sync); "add an RTT/loss cell" demands a new experiment, outside the
workshop bar; the alternative remedy is scoping prose — Minor.

With both filed Majors excluded, element B stands at validity-adjusted Minor
Revision (its 8 Minors all catalogued-held; its own audit: "the measurements
are arithmetically sound... fixable largely in text"). The round QUALIFIES
under the governing "zero valid Major Revision and zero valid Reject".

## Remaining findings — all held

All map to the held catalogue: N* rounding provenance (A-4, B-m1, PC);
service-ceiling precision (B-m2, PC-6); gate wording medians-vs-records
(B-m3); dispersion (A-5, B-m4, PC-4); response coupling (B-m5); sync-at-peak
clause (B-m6); 26.9/27.0 kB + counter-basis note (B-m7, PC-6); page-1
emulation disclosure timing + SKU wording (B-m8 — Table III/Fig 2 disclose
by page 5; held); Result Return gloss taste (A-1); result-size scoping
(A-2, PC-1 — limitation prose barred); idle-sync bottleneck (A-3, PC-6);
funding block (A-6 — immutable U08); URL breaks (A-7); eDMA/"paired"/
"service path" (A-8); refs + self-citations (A-9 — U02/U05 predecessors
control terminology); Table IV invariance-gate row (A-10); layer-sentence
near-duplicate (A-11 — U05 predecessor wording); floors bullet + Fig 1 note
(A-12); title network word (PC-7 — immutable); artifact statement (PC-5);
pull-attribution paragraph and RTT scoping residuals (B M1/M2 residuals,
PC-2/3 — held as catalogued Minors).

Consecutive qualifying count: **1/8** on 433d186b. Round 2 launches on the
byte-identical frozen PDF.
