# Active Lakehouse Round 36

Round 36 created its mandatory backup before every read of the Round 35
background runner and waited beyond the full 30-row runtime estimate. It
checked PID `47211` exactly once and found it exited. The remote validator
rejected the campaign because warm-up `W020-practical-c03-p2-A` was complete
but inadmissible and therefore had no timed child.

Round 36 created one 94-entry remote manifest and transferred the campaign root
and manifest exactly once. Every remote and local digest matches. The preserved
root contains 20 warm-ups, 19 raw records, 39 flow records, one invocation
round, no partial file, and the runner log. W020 rejected one IPv6 frame; capture
drops, pre-window packets, post-window packets, ambiguous-window packets, and
timestamp errors are all zero. The full collected root remains recoverable at
`experiments/indis26-lakehouse-q6-edma-01/evidence/rejected-campaign-r09-round35-ipv6-w020`.

The complete campaign is rejected. None of its performance values may enter
analysis, the bandwidth figure, the result table, or manuscript prose. The
exact exempt runtime is `953.720916639 s`, computed in integer nanoseconds over
20 completed warm-ups and 19 completed timed children. Round 36 closed at
`2026-07-25T00:18:30Z`, local monotonic `1022286.86 s`, with no coding work and
`0.00 s` charged. Every milestone and TODO remains unchecked, the manuscript
remains result-free, and final completed-PDF review remains `0/8`.
