# Rejected bandwidth-transition trace

Session `indis26-bandwidth-01` executed its frozen T1 remote-before, T2 one-shot target-copy, and T3 local-after sequence exactly once. Both operations and the target-copy size and digest passed. The target and client samplers each preserved 3,179 adjacent 200-ms intervals, all stage markers were present, and no sampler error was emitted.

The trace is rejected. The predeclared rule required zero receive-error and receive-drop deltas on target interface `master`. Its receive-drop counter increased from `2,221,836` to `2,223,107`. Read-only diagnosis after rejection established that `master` is an active-backup bond whose software receive-drop counter also increases during idle periods. Its active 100-Gb/s slave was `enp225s0f1np1`; that physical interface retained receive-drop count `2` across a separate three-second diagnostic snapshot, while the bond increased from `2,223,442` to `2,223,448`.

The frozen predicate is not relaxed after observation. This trace is not used in the manuscript, plot, or accepted evidence. The early-terminated source sampler is also retained as a diagnostic and is not used. No stage was repeated, replaced, or excluded within the round.

- Round start: `2026-07-23T07:31:43Z`
- Round close: `2026-07-23T07:49:56Z`
- Combined coding and experiment charge: `1093/3600 s`
- Git activity: prohibited and absent
