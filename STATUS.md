# STATUS

2026-08-26 19:10 — `cpu-equal` polytime 153.11 ms → **150.30 ms** (−1.8%, CI [150.18, 150.43] vs [150.91, 156.21], 비중첩).

2026-08-26 20:11 — `cpu-only` polytime 6.86 s → **6.06 s** (−11.7%, e0 [6.82, 6.92] vs e1 [6.04, 6.10], 비중첩).

2026-08-26 20:22 — `cpu-only` polytime 6.86 s → **6.04 s** (−12.0%, e0 [6.82, 6.92] vs e4 [6.04, 6.05], 비중첩).

2026-08-26 20:30 — `cpu-only` polytime 6.86 s → **5.89 s** (−14.1%, e0 [6.82, 6.92] vs e6 [5.81, 5.94], 비중첩).

2026-08-26 20:34 — `cpu-only` polytime 6.86 s → **5.79 s** | wasmtime 0.16 s | native 0.15 s.

2026-08-26 20:34 — `cpu-equal` polytime 151.48 ms → **121.83 ms** (−19.6%) | wasmtime 미측정 | native 미측정.

2026-08-26 20:44 — `epipe::fs` 16 MiB polytime 95.970 ms → **77.615 ms** (−19.1%, CI [77.414, 77.845]) | wasmtime 37.987 ms | native 38.626 ms

2026-08-26 23:44 — `cpu-only` polytime 170.83 ms → **33.116 ms** (−80.6%) | wasmtime 19.921 ms | native 19.966 ms — 8.60배 → 1.66배

2026-08-26 23:44 — `cpu-equal` polytime 320.50 ms → **62.498 ms** (−80.5%) | wasmtime 19.949 ms | native 19.915 ms — 16.10배 → 3.13배

2026-08-26 23:44 — `epipe::fs` 16 MiB polytime 77.615 ms → **76.496 ms** (−1.4%) | wasmtime 49.271 ms | native 49.465 ms — 1.55배, sink 16777216

2026-08-27 00:02 — `cpu-only` polytime 170.83 ms → **33.458 ms** (−80.4%) | wasmtime 19.921 ms | native 19.981 ms — 8.60배 → 1.68배

2026-08-27 00:02 — `cpu-equal` polytime 320.50 ms → **55.279 ms** (−82.8%) | wasmtime 19.939 ms | native 19.916 ms — 16.10배 → 2.77배

2026-08-27 00:02 — `epipe::fs` 16 MiB polytime 77.615 ms → **77.315 ms** (−0.4%) | wasmtime 36.963 ms | native 38.441 ms — 2.09배, sink 16777216

2026-08-27 00:56 — `cpu-only` polytime 33.116 ms → **18.758 ms** | wasmtime 19.933 ms | native 19.975 ms — 1.66배 → **0.94배 (우위)**.

2026-08-27 00:56 — `cpu-equal` polytime 62.498 ms → **31.246 ms** | wasmtime 19.932 ms | native 19.950 ms — 3.13배 → 1.57배.

2026-08-27 00:56 — `epipe::fs` 16 MiB polytime 76.496 ms → **57.708 ms** | wasmtime 37.271 ms | native 37.555 ms — 1.55배, sink 16777216.

2026-08-27 02:55 — `cpu-only` polytime 33.458 ms → **19.889 ms** (−40.6%) | wasmtime 19.918 ms | native 19.965 ms — 1.68배 → **0.998배 (우위)**.

2026-08-27 02:55 — `cpu-equal` polytime 55.279 ms → **25.001 ms** (−54.8%) | wasmtime 19.939 ms | native 19.932 ms — 2.77배 → 1.25배

2026-08-27 02:55 — `epipe::fs` 16 MiB polytime 77.315 ms → **58.010 ms** (−25.0%) | wasmtime 37.925 ms | native 37.857 ms — 2.09배 → 1.53배, sink 16777216

2026-08-27 05:53 — `cpu-equal` polytime 25.006 ms → **19.984 ms** (−20.1%) | wasmtime 19.945 ms | native 19.928 ms — 1.25배 → **1.002배**.

2026-08-27 06:40 — `epipe::fs` 16 MiB polytime 58.077 ms → **52.659 ms** (−9.3%) | wasmtime 37.082 ms | native 37.969 ms — 1.53배 → **1.42배**, sink 16777216.

2026-08-27 06:37 — `cpu-equal` polytime 25.016 ms → **19.985 ms** (−20.1%) [19.894, 20.024] | wasmtime 19.945 ms [19.934, 19.957] | native 19.940 ms [19.910, 19.964] — 1.255배 → **1.002배**.
