# Final review attempt 003 — adjudication phase 1 (verbatim)

Frozen artifact verified: the frozen PDF hashes to
`df665476f955054efe5c7b728248ccb7490cf13ce6bbc237318e7de0ac1a954f`, matching
FREEZE.md; the backup main.pdf is byte-identical and the backup refs.bib
matches the frozen Bibliography SHA-256.

| # | Reviewer | Item | Label | Ruling |
|---|----------|------|-------|--------|
| 1 | A | G04 duplication + repeated 99.999%/67.9% pair | Minor Revision | VALID |
| 2 | A | Citations: [28] unlocatable | Minor Revision | VALID |
| 3 | B | G04 duplication + five printings of headline pair | Minor Revision | VALID |
| 4 | B | G28 page 3 ambiguous sentence | Minor Revision | VALID |
| 5 | B | Discussion: Sec. VII para 2 restates VI and IV-B | Minor Revision | VALID |
| 6 | B | Citations: (i) [24]/[23] year inconsistency; (ii) [28] unlocatable | Minor Revision | VALID via part (ii) only; part (i) INVALID |

Finding 1 — VALID. Both quoted paragraphs exist exactly where cited (page 6
Section VI second paragraph; page 7 Section VII second paragraph) and carry
the same four propositions; text extraction confirms the 99.999%/67.9% pair at
the four cited body locations. One peripheral looseness: the percentage pair
does not appear in the figure caption or Table V (those carry absolute forms),
but the violation claim rests on the paragraph duplication and body printings,
both fully verified.

Finding 2 — VALID. Reference [28] prints with no venue, archive identifier, or
URL while every other preprint/unpublished entry ([23], [24], [27], [43],
[44]) carries an arXiv identifier or URL; both page-3 attributions exist. The
backup refs.bib confirms an @unpublished entry with note "Manuscript" and no
locator.

Finding 3 — VALID. Same duplication as finding 1; the count of five printings
of the headline pair is exactly right (abstract, Section V para 1, Section VI
para 1, Section VII para 1, Section VIII).

Finding 4 — VALID. The exact sentence exists at page 3; the three stacked
adjuncts leave the attachment syntactically undetermined and "its" has two
candidate antecedents; nothing in the paragraph forces one parse.

Finding 5 — VALID. Section VII second paragraph sentences 1–4 restate Section
VI's second paragraph; sentences 5–6 restate Section IV-B's measurement
mapping; the payload-forms/link-saturation paragraph is, as the reviewer
states, genuinely new analysis.

Finding 6 — VALID overall via part (ii) only; part (i) INVALID. The quote
"Available: https://arxiv.org/abs/2306.13743" does not exist in the frozen
PDF: the rendered entry is arXiv 2604.13743, and the backup refs.bib
(moon2026offloadfs) contains year 2026, eprint 2604.13743, DOI
10.48550/arXiv.2604.13743. Since 2604 encodes April 2026, the printed year is
consistent with the printed identifier and with [23]'s convention; the claimed
inconsistency does not exist in the PDF as rendered. Part (ii) independently
sustains the Minor label.

Final tally: valid Major Revision findings 0; valid Reject findings 0; no
valid finding carries severity above Minor Revision. Least favorable valid
label: Minor Revision.
