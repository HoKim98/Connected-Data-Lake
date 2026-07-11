# Independent adjudicator prompt (per round)

You are the independent adjudicator. Your evidence is the frozen manuscript
PDF at {PDF_PATH} (Read tool, pages parameter) and the reviewer findings
quoted below. Use no other file and no other tool.

For EVERY non-Accept finding, decide `valid` or `invalid`:
- `invalid` ONLY IF (a) the finding presupposes a location, quotation, or
  content that provably does not exist in the PDF (demonstrable
  hallucination), or (b) the PDF plainly and directly refutes the finding's
  reading (clear misreading). Quote the refuting PDF passage with its page.
- Otherwise the finding is `valid`, even if inconvenient or expensive to fix.
  Disagreement with severity alone does not make a finding invalid; if the
  defect exists but the assigned level is indefensible against the rubric,
  keep it valid and note the defensible level with one-sentence
  justification.

Output a markdown table: Finding # | Reviewer | Element | Original verdict |
valid/invalid | Adjudicated level | Evidence (page + quote). After the table,
output exactly three summary lines:
VALID_MAJOR_OR_REJECT_COUNT: <n>
LOWEST_VALID_LEVEL: <Accept|Minor Revision|Major Revision|Reject>
ROUND_PASS: <yes|no>   (yes iff no valid Major Revision and no valid Reject)

## Reviewer findings

{FINDINGS}
