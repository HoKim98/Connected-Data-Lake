# INDIS 2026 PC gap analysis — frozen PDF 21ae6f99 (round 1)

Verdict if forced today: Weak Reject. Accept-blocking gaps: 5.

## Accept-blocking (must fix)
1. **Printed errors in the flagship grid.** (a) Table V "Line-rate peak" pull = 60.7 s contradicts the text's 77.6 s (abstract, V.A, Conclusion); the grid still holds the pre-r12 line-rate values. (b) The 100 M cell equals the 250 M cell byte-for-byte and is physically impossible at 100 Mbit/s (5.68 GB would need >=454 s, table says 165.8 s) — it is a 250 M stand-in, not an independent measurement.
2. **INDIS relevance asserted, not shown.** Same-rack fabric; "wide-area shares" are token buckets on the client link (no RTT/loss/cross-traffic); TPC-H Q6 is not science data. The Conclusion claims "data-intensive science on real networks" — beyond scope.
3. **Single most-favorable workload.** Q6 SF100, one scalar out, whole-data-file scan granularity (row-group skipping disabled, inflating the pull baseline). No selectivity/output-size sweep.
4. **Hardware-asymmetry confound.** 256-core storage vs 12-core client; the idle 3.2x is largely a bigger-box compute result. Network contribution not isolated. (Line-rate peak is the network-grounded case; must be foregrounded.)
5. **Thin increment over the authors' [1] (99.978% traffic, 45.5% faster) and no experimental comparison to any cited pushdown system.**

## Major/moderate
6. Own crossover narrows "offload by default": L=6.1 s local vs E=18.8 s offload; N*=6.4 at 100 G, so high-reuse science should synchronize. Concurrent/multi-tenant offload untested.
7. Statistics thin: 6 records, medians only, no spread/CIs; pull traffic drifts 4.89->5.68 GB unexplained.

## Minor polish
8. Dense abstract; Connectable/Connected homophones; Fig 1 and Fig 2 overlap; no artifact link.

## At/above the bar
Strong rigor scaffolding (frozen pre-registration, dual independent analysis, dual-endpoint attestation); reproducible pinned versions; the rate-invariance / "wide-area collaborators get fabric-class analytics without fabric-class provisioning" framing is the correct INDIS spine.
