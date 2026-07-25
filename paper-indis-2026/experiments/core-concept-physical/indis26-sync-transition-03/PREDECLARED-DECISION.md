# Predeclared synchronization-transition decision

- Session: `indis26-sync-transition-03`
- Round start: `2026-07-23T04:11:05Z`
- Coding: `0 s`
- Hard stop: `2026-07-23T05:11:05Z`
- Operational stop target: `2026-07-23T05:06:05Z`
- Repetition, replacement, and exclusion: prohibited.

The sequence retains the predecessor role names Data Source, server node, client node, and Result Return. It does not execute or evaluate either predecessor implementation. The one-shot copy is a role-level synchronization relation and is not called a Data Pond, ModelStorageBinding, Cloned, Pull, Push, or Connectable readiness result.

## Fixed identities

- Input: `31,788,301,041 B`; SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`.
- Result: `6,966,888 B`; SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`.
- Operation: retain complete records containing literal `ERROR` in their original order.
- Executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`.
- Original Data Source: `10.38.36.88`.
- Fixed operation and synchronization-target node: `10.32.233.8`.
- Fixed client node: `10.32.180.167`.

## Stages

1. `remote-before`: the target path must be absent before and after the operation. The target node streams the complete input from the separate Data Source, executes the fixed operation, and sends the fixed result to the client.
2. `one-shot-role-level-copy`: one exact input copy is created at the unique target path. The target must become present only in this stage and must reproduce the fixed input size and digest.
3. `local-after`: the same target node executes the same operation from its target-local copy. No operation-stage connection to the original Data Source is opened. The same fixed result is sent to the same client.

## Acceptance

The sequence passes only if all of the following hold:

- The target path is absent before and after `remote-before`.
- Every opened operation connection has equal sender and receiver application-byte counts and reproduces its applicable digest.
- `remote-before` observes the complete input on the original-Data-Source-to-target connection and the fixed result on the target-to-client connection.
- The target becomes present only after the one-shot copy, with the exact input size and digest.
- `local-after` records the original-Data-Source-to-target operation connection as not opened with zero counters and observes the same fixed result on the target-to-client connection.
- Physical identities, routes, executable identity, input, operation, result oracle, chunk size, order, and target path match the frozen manifest.

Any failed premise rejects the whole sequence. No stage is repeated, replaced, or excluded. The copy stage is recorded separately and is not added to or used to decompose Connected's reported condition-level network transfer volume. No latency, throughput, or implementation claim is permitted.
