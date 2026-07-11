# Physical qualification summary

Session: `indis26-crossover-01`

The four qualification attempts exercised each cell once before the frozen
40-row measured schedule.  Qualification rows are not paper measurements.

| Attempt | Condition | Holder wrapper | Gateway wrapper | Client wrapper | Rust record | V(H->G) | V(G->C) | Additional network hop | `in-storage-node` |
|---|---|---:|---:|---:|---|---:|---:|---|---|
| q00 | `gateway-execution--co-located` | n/a | 0 | 1 | `pass-paper-grade` | 0 | 6966888 | false | true |
| q01 | `gateway-execution--remote` | 0 | 0 | 0 | `pass-paper-grade` | 31788301041 | 6966888 | true | false |
| q02 | `client-execution--co-located` | n/a | 0 | 0 | `pass-paper-grade` | 0 | 31788301041 | false | false |
| q03 | `client-execution--remote` | 0 | 0 | 0 | `pass-paper-grade` | 31788301041 | 31788301041 | true | false |

For every Rust row, both independently reported copies of each applicable
link ledger agree, the input and result identities equal the frozen oracles,
all applicable actual endpoints agree with the exact-IP manifest, the physical
fingerprints agree with the manifest, and the completion marker reports one
accepted record.

q00 retains an orchestration failure after the client binary completed and
atomically published an accepted row: its zsh wrapper attempted to assign the
reserved parameter `status`, exited 1, and did not publish a wrapper exit-code
file.  The wrapper was repaired before q01 by using `exit_code`; the experiment
binary and design were unchanged.  q00 is retained and is not silently rerun.
All measured wrappers use `exit_code`.
