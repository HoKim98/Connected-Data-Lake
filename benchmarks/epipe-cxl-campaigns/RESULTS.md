# ePipe campaign drivers — results

**There are no results. No run of any of the three drivers is recorded in this
directory.**

This file is deliberately empty of measurements. Any number appearing here
must come from a completed run of the drivers, with their `--output` CSVs
stored under `data/raw/`.

## What a completed run would put here

| Table | Source file | Columns |
| --- | --- | --- |
| Trials | `epipe_primary_trials.csv` | the 26 columns quoted in [`README.md`](README.md), one row per trial including warmups and failures |
| Per-cell arm summaries | re-derived from the trial rows | fold × rotation × arm: n, min, median, mean, max elapsed ns |
| Arm ratios | re-derived from the trial rows | `guest ÷ pipe`, `guest ÷ tcp`, `guest ÷ host`, `guest ÷ window` per block |
| Schedule conformance | `epipe_primary_schedule.csv` | declared schedule versus executed schedule |
| Auxiliary phases | auxiliary driver output | profile, futex, size and geometry rows |
| Capability cases | capability driver output | 1 positive, 13 typed negative, each with its expected rejection |

Elapsed time is nanoseconds, with the clock and timing boundary carried per
row rather than assumed.

## Why the tables are not filled from elsewhere

The drivers' own CSVs are the only admissible source, because each row binds
its timing to a session, a trial index, a warmup flag, a fold, a rotation, a
position, an arm, a timing schema, a clock, a boundary, a status, a return
code, a signal, an oracle and an expected fold value. A number stripped of
those columns cannot be attributed to an arm or shown to have come from a
trial that succeeded.

This matters more than usual here because the drivers deliberately keep failed
and timed-out arms in the raw CSV. A summary computed without consulting
`status`, `rc` and `signal` would silently average failures into the result.
