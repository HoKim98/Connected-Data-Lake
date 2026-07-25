# Synchronization-transition experiment result

- Session: `indis26-sync-transition-03`
- Frozen manifest SHA-256: `6541c158ba76f09aefd7da8cfde91eb8cdc42c00309adf598768199323034429`
- Frozen schedule SHA-256: `df1f5d6accbb419cf411ce995487da96f5c6501b4088d1205916a84a8171bc0c`
- Predeclared decision SHA-256: `d7935ae72a9cb99dba0ce0b29819f4766b1ca658f3496d6721a080430176639a`
- Frozen executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`
- Executable license: `GPL-3.0-or-later WITH Classpath-exception-2.0`; `EVIDENCE-CORRECTIONS.md` preserves the correction to the immutable trial manifest's license-only metadata error.
- Input: `31,788,301,041 B`; SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`
- Result: `6,966,888 B`; SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`

## Complete sequence

| Stage | Target input state | Original Data Source to target operation connection | Target to client | Evidence |
|---|---|---:|---:|---|
| Remote operation before copy | absent before and after | 31,788,301,041 B at each endpoint; input digest pass | 6,966,888 B at each endpoint; result digest pass | `pass-paper-grade` |
| One-shot role-level copy | absent to present | exact 31,788,301,041 B target object; input digest pass | not applicable | pass |
| Local operation after copy | present | not opened; zero counters | 6,966,888 B at each endpoint; result digest pass | `pass-paper-grade` |

The target path was absent before and after the remote operation. The one-shot copy began at `2026-07-23T04:26:38Z`, completed transfer at `2026-07-23T04:27:56Z`, and changed the target to present only after full-object digest validation at `2026-07-23T04:28:45Z`. The target retained the exact input size and digest after the local operation.

The remote operation reconciled `31,788,301,041` application bytes at both endpoints of the original-Data-Source-to-target connection. Its target-to-client Result Return reconciled `6,966,888` application bytes and the fixed result digest. The local operation recorded the first operation connection as not applicable with zero payload, wire, and frame counters. Its Result Return again reconciled `6,966,888` application bytes and the same digest. Both operation records passed byte, hash, result-oracle, endpoint, fingerprint, and physical-manifest conservation checks.

The predeclared sequence therefore passes. Within this role-level construction, the same Result Return accompanies a complete-input operation connection before the target holds the data and no such operation connection after a one-shot synchronization relation makes the input target-local. The copy stage is reported separately. The result neither executes nor evaluates either predecessor implementation and neither reproduces nor decomposes Connected's reported condition-level network transfer volume.

No stage failed, was excluded, repeated, or replaced. No latency, throughput, or performance inference is made.
