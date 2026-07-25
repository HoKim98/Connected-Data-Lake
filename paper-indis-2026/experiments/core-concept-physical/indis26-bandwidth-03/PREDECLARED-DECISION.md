# Predeclared physical-interface bandwidth-transition decision

- Session: `indis26-bandwidth-03`
- Round start UTC: `2026-07-23T08:05:47Z`
- Hard stop UTC: `2026-07-23T09:05:47Z`
- Combined coding and experiment limit: `3600 s`
- Stage order: one `remote-before` operation, one `one-shot target-copy` stage, and one `local-after` operation
- Repetition, replacement, and exclusion: prohibited

## Source-grounded question

Connected defines network transfer volume as the total volume transmitted over the network for Group B, and Result Return sends only filtered data to the client. Its Connectable requirement permits one-shot synchronization between two points. Connectable records data-transfer size but evaluates readiness. This experiment asks how data-plane bandwidth appears across the ordered operation, target-copy, and local-operation stages without reconstructing Connected's condition-level total or claiming either predecessor implementation.

## Independent-round correction fixed before observation

Rejected session `indis26-bandwidth-02` wrote its sampler-stop event outside the fixed four-column marker schema. That session remains rejected and is not reused. This independent round uses the same frozen executables and physical-interface acceptance rules. Its stop event must be written as `indis26-bandwidth-marker-v1,sampler,stop,<unix_ns>` after the post-stage idle interval and before the stop file is created. Any malformed or missing marker rejects this session.

## Fixed roles and identities

- Original source: `10.38.36.88`, input `/opt/datasets/Thunderbird.log`.
- Target/server address: `10.32.233.8` on bond `master`; sampled physical interface `enp225s0f1np1`; unique target path `/home/kiss/.local/tmp/indis26-bandwidth-03/data/Thunderbird.log`.
- Client: `10.32.180.167`, fixed Result Return receiver.
- Input: `31,788,301,041` bytes; SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`.
- Result: `6,966,888` bytes; SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`.
- Operation: retain complete records containing literal `ERROR`.
- Operation executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`.
- Sampler executable SHA-256: `07bf552f8e2f47b3e4e0c6dfa8958f4efc370a4cc1a5d115047cc199b58ef1b7`.

## Measurement and plot

The target/server samples cumulative receive and transmit byte, packet, error, and drop counters from `enp225s0f1np1` every `200 ms`. Adjacent samples define directional physical-interface bandwidth as `8 × byte delta / time delta`. The main plot uses only this target clock and shows receive and transmit bandwidth against the fixed T1--T3 stage markers. Source and client application records independently verify the exact input and Result Return payloads. No interfaces, directions, or stages are summed.

The trace begins and ends with at least `10 s` of idle observation. It is accepted only if physical interface identity, bond active slave, route, link-failure count, sampler cadence, stage order, target state, input and result digests, application endpoint counters, and error/drop deltas satisfy the frozen predicates. A counter decrease, adjacent gap above `1 s`, physical receive or transmit error/drop increase, active-slave change, stage failure, digest mismatch, malformed marker, or replacement rejects the trace.

The trace is one ordered observation, not a population throughput comparison. OpenSSH target-copy bandwidth and operation-connection bandwidth are not ranked because their protocols differ. Connected's condition-level network transfer volume remains the predecessor observation boundary; the present bandwidth trace is neither summed to reconstruct it nor claimed to be one of its components. A not-opened operation connection is reported as not applicable, not as zero bandwidth.
