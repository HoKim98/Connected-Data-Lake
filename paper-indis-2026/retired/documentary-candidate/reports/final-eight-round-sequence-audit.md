# Final Eight-Round Sequence Audit

Audit time: 2026-07-22T08:08:40Z  
Result: **PASS**

This independent audit read `PAPER-GUIDELINE.md` in full and recomputed the sequence checks from the current files. It did not use Git or access `.git`, and it did not modify or rebuild the PDF, manuscript sources, code, `contrib`, experiments, reviewer reports, adjudications, backups, milestone audits, or code-time ledgers.

## Frozen PDF identity and inventory

The first entry in `reports/frozen-pdf.sha256` records:

`f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9  main.pdf`

Independent `sha256sum` recomputation produced that exact digest for `main.pdf` and for every round backup PDF:

| PDF | Recomputed SHA-256 | Result |
|---|---|---|
| `main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-01/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-02/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-03/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-04/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-05/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-06/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-07/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |
| `backups/round-08/main.pdf` | `f22d97fc990e4e396f22c4a986582ab99dbdb4192ef151c957d4f92e915718b9` | Match |

`pdfinfo` independently reports 8 pages. The round-sequence inventory is exact and gap-free:

- 16 reviewer reports: Reviewer A and Reviewer B for each of rounds 01–08.
- 8 adjudications: rounds 01–08.
- 8 round backup PDFs: `backups/round-01/main.pdf` through `backups/round-08/main.pdf`.
- 8 milestone-audit reports: rounds 01–08.
- 8 code-time reports: rounds 01–08.

## Reviewer-report recomputation

Every one of the 16 reviewer reports records the frozen SHA-256 and a fresh full inspection of all eight rendered pages. For each report, the numbered matrix contains exactly 51 entries in sequence 1–51, with no missing or duplicate number, and the required-element matrix contains exactly these 12 entries: Title, Abstract, Core claim, Contributions, Hypotheses/questions, Method/evidence design, Controls/statistical judgment, Results, Related work, Conclusion, Format, and Readability. Every matrix status is one of `Accept`, `Minor Revision`, `Major Revision`, or `Reject`.

The non-`Accept` evidence was checked finding by finding. All 147 distinct finding labels have a precise PDF page plus section/table/figure locator, an explicit premise, and a reproducible counterexample or logical failure chain. Reviewer A's fields titled `Reproduction` give directly repeatable PDF observations or arithmetic contradictions and therefore supply reproducible counterexamples rather than unsupported assertions. Every non-`Accept` matrix row refers to at least one defined finding label.

| Round | Reviewer A labels | Reviewer B labels | Labels found in adjudication mapping |
|---:|---:|---:|---:|
| 01 | 9 | 8 | 17/17 |
| 02 | 9 | 8 | 17/17 |
| 03 | 9 | 8 | 17/17 |
| 04 | 9 | 9 | 18/18 |
| 05 | 9 | 10 | 19/19 |
| 06 | 9 | 11 | 20/20 |
| 07 | 9 | 10 | 19/19 |
| 08 | 10 | 10 | 20/20 |
| **Total** | **73** | **74** | **147/147** |

## Adjudication recomputation

Each adjudication explicitly maps every non-`Accept` finding label from both reviewers. Each also contains a complete post-adjudication 51-item matrix and a complete post-adjudication 12-element matrix. The 51-item matrices independently parse to the numbers 1–51 exactly once each. Recomputed status totals are:

| Round | Post-51 A / Minor / Major / Reject | Post-12 A / Minor / Major / Reject | Explicit zero surviving Valid/Partly Valid Major and Reject before count | Disposition |
|---:|---:|---:|---|---|
| 01 | 26 / 25 / 0 / 0 | 3 / 9 / 0 / 0 | Yes | Count |
| 02 | 24 / 27 / 0 / 0 | 1 / 11 / 0 / 0 | Yes | Count |
| 03 | 26 / 25 / 0 / 0 | 3 / 9 / 0 / 0 | Yes | Count |
| 04 | 25 / 26 / 0 / 0 | 3 / 9 / 0 / 0 | Yes | Count |
| 05 | 26 / 25 / 0 / 0 | 2 / 10 / 0 / 0 | Yes | Count |
| 06 | 15 / 36 / 0 / 0 | 1 / 11 / 0 / 0 | Yes | Count |
| 07 | 13 / 38 / 0 / 0 | 1 / 11 / 0 / 0 | Yes | Count |
| 08 | 8 / 43 / 0 / 0 | 1 / 11 / 0 / 0 | Yes | Count |

Rounds 01–05 state in one sentence, before counting, that no `Valid` or `Partly Valid` finding survives at `Major Revision` or `Reject`. Rounds 06–08 separately state surviving `Major: 0` and `Reject: 0` for `Valid` or `Partly Valid` findings before their `Count` line. The worst surviving status in every round is Minor Revision.

## Milestone and code-time recomputation

Each of the eight milestone-audit reports lists G01 through G51 individually and in order, with no gap or duplicate; all 51 entries in every round are `Satisfied`. Each milestone audit records code time as `0 s`. Each corresponding code-time ledger independently records accumulated code time as `0 s` and states that no source-code, experiment, benchmark, `contrib`, debugging, Git, branch, staging, or `.git` activity occurred.

| Round | G01–G51 entries | Satisfied | Milestone code time | Code-time ledger |
|---:|---:|---:|---:|---:|
| 01 | 51 | 51 | 0 s | 0 s |
| 02 | 51 | 51 | 0 s | 0 s |
| 03 | 51 | 51 | 0 s | 0 s |
| 04 | 51 | 51 | 0 s | 0 s |
| 05 | 51 | 51 | 0 s | 0 s |
| 06 | 51 | 51 | 0 s | 0 s |
| 07 | 51 | 51 | 0 s | 0 s |
| 08 | 51 | 51 | 0 s | 0 s |

## Terminal sequence finding

Rounds 01, 02, 03, 04, 05, 06, 07, and 08 are consecutive, each explicitly counts, and every associated live/backup/reviewer/adjudication hash is the same frozen SHA-256. No PDF byte change occurred anywhere in the sequence.

**Exactly eight consecutive same-SHA rounds count, and no Valid or Partly Valid Major Revision or Reject survives.**
