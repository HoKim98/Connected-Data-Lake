# Plain-abstract sequence, review round 6 on frozen PDF 4f5d623a — QUALIFIES (6/8)

Frozen PDF: `frozen/indis26-final-4f5d623a/main.pdf` (byte-identical to rounds 1–5)
SHA-256: `4f5d623a128ed2f42598378b0be03387334866108feb239d65d56daa699b19e6`

## Verdicts

| Reviewer | Verdict | Major (filed) | Major (valid) | Reject | Accept-blocking | Network impression | Non-expert abstract |
|---|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | 0 | — | **yes** | **yes** (one pass, brief stalls, no hard stop) |
| Element B | Minor Revision | 1 | **0** (judge-invalidated) | 0 | — | **yes** | **mostly one pass** |
| INDIS-PC gap | Accept | — | — | — | 0 | **yes** (title caveat) | **mostly passes** |

## Judge adjudication of B's filed Major (SKILL.md §0 separate-judge validation)

B-R6 escalated the recurring §IV.A/pull-attribution class to a Major item
(while itself keeping overall verdict Minor Revision: "correctable in prose
from numbers already printed... the measurements themselves are sound").
An independent judge validated the item against the rendered PDF only.

**RULING: INVALID AS MAJOR (Minor-class).** Judge's grounds, evidence-cited:
1. The §IV.A sentence is an activity contrast (offload client nearly idle vs
   pull client receiving and decoding) and remains literally true under the
   reviewer's own re-attribution — the pull client's processors are what
   drive the remote reads. The paper prints NO pull-latency decomposition;
   the 6.1 s figure is the sync arm's local-execution interval (§V.D), so
   nothing printed is "contradicted by the paper's own printed
   decomposition."
2. The "no artifact of the peak" clause claims the ADVANTAGE persists
   without contention — which the reviewer's analysis (pull slow even idle)
   CONFIRMS rather than refutes; the abstract itself prints the 4.1×/3.2×
   peak/idle pair openly.
3. No printed sentence asserts contention or decode dominates pull latency;
   the only printed causal attribution of a pull slowdown (§V.C, wide-area
   share meeting the fixed 4.89 GB) is arithmetically sound.
4. The "~17 s" counterfactual extrapolates the sync arm's single sequential
   bulk stream to the pull's ranged, projected, multi-request scan — the
   reviewer's own modeling assumption about two different, fully disclosed
   access patterns; no two printed numbers conflict.
5. The requested change — attribution paragraph, tempering, tuning
   discussion — is additive explanatory prose over sound, disclosed
   measurements: Minor-class polish, not accept-blocking.

With the filed Major invalidated, element B stands at Minor Revision with 0
valid Major and 0 Reject. The round qualifies under SKILL.md §0.

## Adjudication of remaining findings — all held

A-2 (abstract crossover range without cell qualifier) — the 6.4–61.8 range
is the printed measured range; no peak-cell crossover is claimed; catalogued
sync-at-peak class, HELD. A-11's "three paragraphs, ~340 words" — refuted by
the render (two paragraphs + Index Terms block; count verified at freeze).
All others map to the held catalogue: N* rounding (A-1, B-1, PC), dispersion
+ sync-record scheduling note (A-3-adjacent, B-2, PC-3), service-ceiling
precision (B-3), decimal-GB/byte-accounting note (B-4 — reviewer concedes
the printed numbers are feasible and corroborating), RTT (B-5, PC-1),
hardware asymmetry + dual-socket note (A-3, B-6), result-size scope +
metadata-accounting question (A-4, B-7, PC-2), sync-at-peak caveat (B-8),
artifact pointer (A-5, PC-4), synthetic-peak representativeness (PC-5 —
composed load is the registered design), naming near-collision (A-6), eDMA
expansion + SF100 (A-7), gateway-name variance (A-8), Fig 3 divider lines
(A-9), Table V arrow notation (A-10), funding block (A-11 — immutable U08),
refs + page-8 whitespace observation (A-12 — U48 verified at freeze: no
intentional blank region; references end the paper), abstract-density
stalls (B-9).

## Non-expert abstract test

A: yes; B: mostly; PC: mostly — 17/18 affirmations across six rounds.

Consecutive qualifying count: **6/8** on 4f5d623a. Round 7 launches on the
byte-identical frozen PDF.
