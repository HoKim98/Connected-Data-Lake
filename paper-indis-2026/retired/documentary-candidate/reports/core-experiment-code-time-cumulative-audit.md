# Core-Concept Experiment — Cumulative Coding-and-Experiment-Time Audit

Date: 2026-07-22 UTC

The applicable rule is evaluated once, at the end of the round: **coding time plus experiment-execution time must total no more than 3,600 seconds**. Coding and experiment execution are not separate time allowances.

The two retained coding ledgers originally treated the initial implementation and the repair as separate rounds:

- initial implementation: `2,349 s`
- repair: `1,292 s`
- combined core-experiment coding time: `3,641 s`
- per-round limit: `3,600 s`
- coding-only overrun before adding any experiment time: **`41 s`**

The separate-round treatment is withdrawn. Coding alone exceeded the round limit; every second of qualification and measured experiment execution further increases the combined overrun. Therefore no exact experiment-time reconstruction is needed to determine non-compliance, and the partial campaign cannot be used to claim a compliant paper experiment.

The measured campaign was stopped during `m-b04-p02-t018` after 18 scheduled rows (`t000`--`t017`) had completed. The interrupted row is incomplete and excluded. No remaining campaign process was left running, no rerun was started, and neither the completed partial rows nor the interrupted row will be used as paper evidence under this round.

This process violation cannot be repaired retrospectively. No further source-code modification or experiment execution is authorized within this round. Read-only preservation or inspection does not erase the violation.

No Git command, branch operation, staging operation, or `.git` access was used.
