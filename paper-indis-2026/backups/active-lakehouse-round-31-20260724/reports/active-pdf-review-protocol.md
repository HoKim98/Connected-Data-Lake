# Active PDF Review Protocol

This protocol begins only after the mechanical pre-freeze gate proves experiment
completion, independent result reproduction and binding, proposal and manuscript
completion, final static and top-to-bottom visual correction, and SHA-256 freeze
of an exact eight-page PDF. The active consecutive qualifying count is `0/8`.
Every review attempt is recorded and backed up, whether or not it qualifies.

A charged pre-freeze work round and a frozen-PDF review attempt are distinct.
Every coding round has its own `3600 s` coding, modification, and debugging
ledger and is recorded in the pre-freeze work-session register. Experiment
runtime is exempt. Background execution may cross a round boundary, but its
result cannot be accessed until the next round. A review attempt
begins only after freeze and ordinarily records `0 s` coding and experiment
time. The per-attempt writing requirement is satisfied by its evidence-bound
Markdown records; any manuscript revision occurs between attempts, requires a
new pre-freeze gate and PDF freeze, and resets the consecutive count.

## Frozen input

Every reviewer receives only the identical frozen PDF. The neutral prompt
contains only the required evaluation rubric; it supplies no source, report,
milestone status, prior finding, expected result, or interpretive hint. The
immutable freeze-evidence bundle is withheld from reviewers. It contains the
PDF identity, governing source and result-binding identities, pre-freeze
record, predecessor-source evidence, immutable author/funding baseline,
nomenclature and citation evidence, contrib-only implementation and round-ledger evidence,
user-instruction chronology, available-skill and skill-compliance record,
complete charged-session and action ledgers, and attempt backup identity.

## Independent review

Each attempt uses two independent PDF-only reviewers and a separate adjudicator.
Reviewers may not see one another's reports or earlier-attempt reports. They do
not provide an overall verdict or score. Each reviewer assigns `Accept`, `Minor
Revision`, `Major Revision`, or `Reject` separately to:

- every one of the 114 applicable milestones: G01--G45, G47--G50, U01--U51,
  and T01--T14, based only
  on the milestone's manuscript-visible requirement or claim;
- title, abstract, core claim, integrated contribution, hypothesis, experimental design, treatment and controls;
- statistical rule, results, main figure, all five tables, related work, discussion, conclusion;
- page count, format, visual readability, terminology, citations, and prose readability.

The absence of a required claim, contribution, hypothesis, design element,
measurement, result, or conclusion is itself evaluated at its actual severity;
it is never converted to `Accept` merely because the PDF omits it. An optional
theorem row may be `Accept` only after the reviewer verifies that the PDF makes
no theorem or formal-proposition claim.

For a process-only milestone, each reviewer records the PDF-facing label and
states that it does not certify external process compliance. When the PDF makes
no process assertion and contains no contradiction, `Accept` means only “no
PDF-visible violation.” The independent milestone and closure auditors, not the
reviewer, determine actual process compliance from the freeze-evidence bundle.

Every non-`Accept` PDF-facing finding identifies the exact PDF page and visible
section, table, figure, equation, or text; the violated premise or milestone;
and a reproducible counterexample or logical failure chain.

After both reviewers finish, a distinct milestone auditor independently labels
all 114 applicable milestones. The auditor receives the frozen PDF and only the narrowly
required evidence for non-PDF conditions: predecessor sources, immutable
author/funding baseline, nomenclature and citation evidence, contrib-only
implementation and round-ledger evidence, user-instruction chronology, available-skill and
skill-compliance evidence, pre-freeze record, complete action and time ledgers,
reports, freeze evidence, and backups. A process-only finding uses an exact
freeze-evidence path and location instead of inventing a PDF location.

## Adjudication

Adjudication has two ordered phases. After both reviewers finish, the independent
adjudicator receives the frozen PDF, immutable freeze evidence, and both reviewer
finding sets and adjudicates every reviewer non-`Accept` finding. The milestone
auditor then completes the 114-row audit without inheriting any reviewer label.
After that audit, the same adjudicator separately adjudicates every auditor
non-`Accept` finding. A finding may be invalidated only when it relies on a
nonexistent location or wording, or when the frozen PDF or immutable freeze
evidence directly disproves the reading. Difficulty or revision cost is not a
basis for invalidation.

After both adjudication phases, a provisional mechanical disposition and
consecutive count are calculated from every completed label and preceding gate.
A distinct process-closure auditor then receives the immutable freeze-evidence
bundle and verifies the two adjudication phases, all required Markdown paths,
the pre-created numbered attempt backup, the time ledger, same-SHA identity,
every label, and that provisional calculation. The closure report commits the
same disposition and count when it passes, or commits `Nonqualifying` and `0/8`
when it fails. This closure report is the deliberately nonrecursive endpoint:
it is written after every other attempt record, nothing in the attempt changes
afterward, and no second self-verification is required.

An attempt qualifies only when valid `Major Revision` and `Reject` findings are
both zero across both reviewers' 114 milestone labels, both reviewers' paper
elements, and the independent 114-milestone audit. The least favorable valid
label must therefore be `Accept` or `Minor Revision`. A nonqualifying attempt
breaks the consecutive sequence and resets it to `0/8`. Any PDF-byte change also
resets the sequence to `0/8`.

## Round record

Every attempt, including a nonqualifying attempt, stores both reviewer reports,
both adjudication phases, the independent 114-milestone audit, the coding
ledger and experiment-runtime record, the frozen-evidence check, and the process-closure
attestation under
`paper-indis-2026/reports/attempt-<monotonic-number>/`. Writing these records is
the required writing activity within an immutable-PDF attempt. A monotonically
numbered backup containing the exact reviewed PDF, governing source files,
result binding, and freeze-evidence record is created before reviewer
evaluation; failed-attempt evidence and backups are never overwritten.

The continuity record links every attempt to the preceding attempt or to its
pre-freeze gate. A nonqualifying attempt is never silently skipped. Valid Major
or Reject findings must be repaired before another attempt; a repair changes
the PDF, requires a new freeze, and leaves the consecutive count at `0/8`.

The process stops after exactly eight consecutive qualifying attempts on one
PDF SHA-256. No further attempt is run after the count reaches `8/8`.
