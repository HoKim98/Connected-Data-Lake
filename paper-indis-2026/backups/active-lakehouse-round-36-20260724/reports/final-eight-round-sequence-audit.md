# Final eight-round same-PDF sequence audit

## Frozen identity

- Immutable PDF: `paper-indis-2026/main.pdf`
- SHA-256 before the sequence, before and after every review, after every backup, and at final audit: `b8c70ce0d98ca768a6e38e377302a4093dfad1c8066b9e8f86c307026353ebce`
- TeX SHA-256 throughout all backups: `c521e678a3db5974063d0a2772f120c7d7e2f28f30ebcfb2928c43a46c45bf61`
- Bibliography SHA-256 throughout all backups: `ad0baca59c6e8767e8a439b1b7e13bb6a0ec7750ba192929abdf1f2ac92e64b0`
- Nomenclature SHA-256 throughout all backups: `a7b6ce6b1ec71dbd8ff19ad057238fcead01165b1cdcf151ccf4ba16c5d213d0`
- Supplementary Artifact 1 SHA-256: `15f5d54ea62344c3e631778341369f4665b0bf139a2e9ddadd7e09aa5a45459e`
- Format recheck: eight letter-size pages; embedded Type 1 fonts.

## Consecutive rounds

| Round | Reviewer A Major / Reject | Reviewer B Major / Reject | Valid adjudicated Minor / Major / Reject | Reviewer labels | Milestone labels | Code / experiment | Backup PDF SHA |
|---:|---:|---:|---:|---:|---:|---:|---|
| 01 | 0 / 0 | 0 / 0 | 5 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 02 | 0 / 0 | 0 / 0 | 5 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 03 | 0 / 0 | 0 / 0 | 7 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 04 | 0 / 0 | 0 / 0 | 8 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 05 | 0 / 0 | 0 / 0 | 8 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 06 | 0 / 0 | 0 / 0 | 8 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 07 | 0 / 0 | 0 / 0 | 8 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |
| 08 | 0 / 0 | 0 / 0 | 8 / 0 / 0 | 19 + 19 | 75 | 0 s / 0 s | `b8c70ce0...353ebce` |

Each row was independently checked from its saved reports. Every round has exactly five round Markdown files: reviewer A, reviewer B, adjudication, 75-item milestone audit, and code-time ledger. Every reviewer report has exactly 19 required element labels. No reviewer supplied an overall verdict or score. Every non-`Accept` status is `Minor Revision` and contains a PDF locator, premise, and reproducible counterexample or failure chain. Every adjudication records valid `Major Revision: 0` and valid `Reject: 0`.

## Backup audit

- Backups `round-01` through `round-08` all exist; each contains five top-level frozen paper records and seven report records.
- Every backup includes the exact PDF, TeX source, bibliography, nomenclature, milestone snapshot, frozen evidence, frozen-PDF checksum, both reviews, adjudication, milestone audit, and zero-time ledger.
- All eight backup PDF hashes equal the frozen live PDF hash.
- All eight backup TeX, bibliography, and nomenclature hashes equal their frozen identities.

## Termination audit

- Exactly eight consecutive rounds qualify on one SHA-256.
- No PDF byte changed during the sequence.
- No `round-09` report or backup exists.
- No code or experiment ran during any review round.
- No Git command, staging action, branch action, or `.git` access occurred.
- The formal sequence therefore terminates at exactly `8/8`; a ninth round is prohibited and was not started.
