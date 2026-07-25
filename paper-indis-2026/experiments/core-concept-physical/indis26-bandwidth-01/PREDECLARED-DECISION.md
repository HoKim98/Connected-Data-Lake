# Predeclared bandwidth-transition decision

- Session: `indis26-bandwidth-01`
- Round start UTC: `2026-07-23T07:31:43Z`
- Hard stop UTC: `2026-07-23T08:31:43Z`
- Combined coding and experiment limit: `3600 s`
- Stage order: one `remote-before` operation, one `one-shot target-copy` stage, and one `local-after` operation
- Repetition, replacement, and exclusion: prohibited

## Source-grounded question

Connected defines network transfer volume as the total volume transmitted over the network for Group B, and Result Return sends only filtered data to the client. Its Connectable requirement permits one-shot synchronization between two points. Connectable records data-transfer size but evaluates readiness. This experiment asks how data-plane bandwidth appears across the ordered operation, target-copy, and local-operation stages without reconstructing Connected's condition-level total or claiming either predecessor implementation.

## Fixed roles and identities

- Original source: `10.38.36.88`, interface `bond0`, input `/opt/datasets/Thunderbird.log`.
- Target/server: `10.32.233.8`, interface `master`, unique target path `/home/kiss/.local/tmp/indis26-bandwidth-01/data/Thunderbird.log`.
- Client: `10.32.180.167`, fixed Result Return receiver.
- Input: `31,788,301,041` bytes; SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`.
- Result: `6,966,888` bytes; SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`.
- Operation: retain complete records containing literal `ERROR`.
- Operation executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`.
- Sampler: standard-library-only Rust program frozen before the first trace.

## Measurement and plot

The target/server samples cumulative receive and transmit byte, packet, error, and drop counters from its fixed data-plane interface every `200 ms`. Adjacent samples define directional interface bandwidth as `8 × byte delta / time delta`. The main plot uses only this one target clock and shows receive and transmit bandwidth against the fixed T1--T3 stage markers. Source and client application records independently verify the exact input and Result Return payloads. No interfaces, directions, or stages are summed.

The trace begins and ends with at least `10 s` of idle observation. It is accepted only if the target interface, physical identity, route, sampler cadence, stage order, target state, input and result digests, application endpoint counters, and zero error/drop deltas satisfy the frozen predicates. A counter decrease, adjacent gap above `1 s`, any stage failure, any digest mismatch, or any replacement rejects the trace.

The trace is one ordered observation, not a population throughput comparison. Connected's condition-level network transfer volume remains the predecessor observation boundary; the present bandwidth trace is neither summed to reconstruct it nor claimed to be one of its components. A not-opened operation connection is reported as not applicable, not as zero bandwidth.
