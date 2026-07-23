# INDIS 2026 Core Experiment Artifact

This companion artifact preserves the exact evidence used by the paper for session `indis26-core-oneblock-02`.

- `connectable-connected-experiment`: frozen Rust executable used on all three roles; SHA-256 `9aca3359c962a5bf71e3360e260c1558e8e0fa3b38de5f5898052321f0fb5311`.
- `manifest/physical-manifest.txt`: frozen physical roles, identities, data, transport bounds, and acceptance criteria.
- `manifest/schedule.csv`: frozen four-condition order.
- `results/`: per-condition sender and receiver role records, environment records, placement records, trial records, completion markers, and portable per-condition artifact checksums. Run `sha256sum -c artifacts.sha256` from each condition directory.
- `RESULT-SUMMARY.md`: human-readable exact result and validation summary.
- `TIME-LEDGER.md`: combined coding and experiment interval.

Every applicable connection has separate sender and receiver payload, wire, and frame observations in the role and trial records. Server-local conditions record the storage-node--server-node connection as not applicable with zero associated counters. The artifact deliberately excludes the 31,788,301,041-byte Thunderbird input because its exact length and SHA-256 identity are recorded in the manifest and paper.

The frozen physical manifest retains the campaign shorthand `data operation offloading` for the gateway-execution factor. In the paper, both gateway-execution conditions are called `server-node filtering`: this shorthand does not classify them as Connected-conformant in-storage-node execution. The manifest fields `data_execution_same_physical_node` and `in_storage_node_predicate` record the physical relation for each condition.
