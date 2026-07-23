# Core Experiment Result Summary

- Session: `indis26-core-oneblock-02`
- Frozen executable SHA-256: `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`
- Frozen schedule SHA-256: `9fb7af81b3043a4551cf1beca1912eb666598b80c2d7f7ced26b8af42a721a5f`
- Frozen physical manifest SHA-256: `168f20c585e7a645ec7a78104da5b98a33a2c5f94738fef8115195cd23a08994`
- Input: `31,788,301,041` bytes; SHA-256 `3e8659d6efdf048bca6d682d376c74cf742a43cac66cb2a514241a103284f289`
- Filtered result: `6,966,888` bytes; SHA-256 `256358e3c3faf140412d17fac0ec40981c97301a9a5c54c8a9bc4e238c114aac`

The values below are endpoint-reconciled application payload bytes on the storage-node--server-node and server-node--client-node connections, respectively.

| Scheduled condition | Storage node to server node | Server node to client node | Evidence status |
|---|---:|---:|---|
| Separate storage-node Data Source; server-node filtering | 31,788,301,041 | 6,966,888 | `pass-paper-grade` |
| Separate storage-node Data Source; client filtering | 31,788,301,041 | 31,788,301,041 | `pass-paper-grade` |
| Server-local Data Source; client filtering | 0 | 31,788,301,041 | `pass-paper-grade` |
| Server-local Data Source; server-node filtering | 0 | 6,966,888 | `pass-paper-grade` |

All four rows match the frozen session, block, trial, position, and condition schedule. On every applicable connection, sender and receiver payload, wire, and frame counts are identical. Received input and result digests match the frozen values. Every conservation and fingerprint check passes, each `complete.marker` records one accepted result with `all_accepted=true`, and every file listed in each trial's `artifacts.sha256` verifies. For the server-local rows, the storage-node--server-node connection is recorded as not applicable with zero payload, wire, and frame counts.

The campaign completed at `2026-07-22T14:53:15Z`. Final evidence, listener, and process validation completed at `2026-07-22T14:54:33Z`. Coding elapsed was zero; the combined charged interval was `2551 s` (`42 min 31 s`), within the `3600 s` round limit.
