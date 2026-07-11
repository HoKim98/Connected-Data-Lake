# Core-Concept Experiment — Cumulative Code-Time Audit

Date: 2026-07-22 UTC

The two retained ledgers originally treated the initial implementation and the repair as separate rounds:

- initial implementation: `2,349 s`
- repair: `1,292 s`
- combined core-experiment code time: `3,641 s`
- per-round limit: `3,600 s`
- conservative combined-round overrun: **`41 s`**

The separate-round treatment is not used to claim conservative compliance. Under combined accounting for the core-experiment code phase, the one-hour limit was exceeded by 41 seconds. This is a process violation and cannot be repaired retrospectively. No source-code modification is authorized after the frozen repair artifact. Experiment execution, read-only artifact verification, manuscript work, and PDF review are not code time and do not erase or increase the recorded overrun.

No Git command, branch operation, staging operation, or `.git` access was used.
