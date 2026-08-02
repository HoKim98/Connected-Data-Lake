# Plain-abstract sequence, review round 1 on frozen PDF 4f5d623a — QUALIFIES (1/8)

Frozen PDF: `frozen/indis26-final-4f5d623a/main.pdf`
SHA-256: `4f5d623a128ed2f42598378b0be03387334866108feb239d65d56daa699b19e6`
Sequence context: restarted at 0/8 after the non-expert-abstract directive
(milestone 903) superseded f5cdfa61 at 7/8. This round adds the NON-EXPERT
ABSTRACT TEST to PASS 1 of all three reviewers.

## Verdicts

| Reviewer | Verdict | Major | Reject | Accept-blocking | Network impression | Non-expert abstract |
|---|---|---|---|---|---|---|
| Element A | Accept | 0 | 0 | — | **yes** | **qualified yes** (one-pass; ~6 stalls, "none fatal") |
| Element B | Minor Revision | 0 | 0 | — | **yes** | **borderline pass** (gist in one pass) |
| INDIS-PC gap | Accept | — | — | 0 | **yes** (title caveat, held) | **mostly passes** (finishes; re-reads one sentence) |

Qualification rule (SKILL.md §0): "A round counts only if every valid
element's lowest verdict is Accept or Minor Revision and valid Major/Reject
are each zero." Element B's overall label Minor Revision with zero Major and
zero Reject items is explicitly within the qualifying range — the first
non-Accept overall label across all sequences, noted for the record.

All three recomputed the full grid independently; all ratios, decompositions,
gates, and wire-time floors pass. Element A: "No printed falsehood found."
Element B: "every printed number I recomputed checks out."

## Adjudication — all findings held (zero valid Major/Reject, no printed falsehood)

Sharpest new-phrased finding, examined against the print:

- **B-2 (§IV.A attribution)** — claim: printed L=6.1 s implies ~54 s of the
  60.4 s idle pull lies in the remote-read path, so "the pull drives its
  processors to receive and decode the scan" mis-attributes. Ruling: the
  printed sentence contrasts client **activity** (offload client nearly idle
  vs pull client actively receiving/decoding for the duration); it makes no
  claim about which stage dominates elapsed time. Receiving a ranged-read
  scan IS the client's processors' activity during that time. The reviewer's
  own text concedes "the comparisons remain valid as measurements of the
  real stack." Not a falsehood; same class as the catalogued held §IV.A
  finding. HELD.

Remaining findings map to the established held catalogue or its classes:
dispersion/IQR (A-3, B-1, PC-3); N* unrounded last digit (A-1, B-6, PC);
read-path/idle-sync bottleneck attribution paragraph (A-2, B-2, B-9, PC-1);
RTT-only shaping caveat (B-3, PC-2); service-ceiling "~50" precision (A-9,
B-4); hardware-asymmetry / result-size / limitation-sentence requests (A-5,
B-5, B-7, PC-4 — adding limitation prose is barred by the user directive and
G03/G40/U34); sync-at-peak clause (B-8); collaborator-side impact (A-6 — new
measurement, barred); "one analysis" vs two implementations wording (A-7);
Table IV gate-row placement and spacing (A-8); paired-session reading (A-10);
refs [23]/[24]/[28] (A-11, PC-7); funding block (A-12 — immutable U08); Fig 3
categorical segments (A-13); eDMA expansion (A-4); title network-word (A, PC
— title immutable by directive); artifact/DOI pointer (PC-7).

## Non-expert abstract test (new, directive of milestone 903)

Unanimous: a technically literate non-specialist finishes the abstract in one
pass and reconstructs the gist. Common stall points: the five-quantity peak
sentence (all three), "registered scenario/hypothesis" (PC, A), proper nouns
Iceberg/Parquet/TPC-H (title- and U40-bound), "the lake's own service path".
The recorded requirement — readable by non-experts — is affirmed by all three
independent reviewers; the residual stalls are Minor-class and held (numbers
are the required key results per G35; proper nouns are immutable; further
splitting is a byte change not warranted by any valid Major).

Consecutive qualifying count: **1/8** on 4f5d623a. Round 2 launches on the
byte-identical frozen PDF.
