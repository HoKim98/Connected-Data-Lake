# INDIS 2026 synchronization-transition artifact

This artifact preserves the evidence for session `indis26-sync-transition-03`.

- `PREDECLARED-DECISION.md` states the question, fixed identities, stage order, acceptance criteria, and claim boundary before the first result.
- `manifest/schedule.csv` freezes the three stages.
- `manifest/physical-manifest.txt` freezes physical roles, identities, routes, transport parameters, data identities, executable identity, and the no-replacement rule.
- `results/remote-before/` contains the complete endpoint and placement record while the target input is absent.
- `results/one-shot-copy/` records the exact absent-to-present target transition.
- `results/local-after/` contains the complete endpoint and placement record after the input becomes target-local.
- `RESULT-SUMMARY.md` gives the exact derived result.
- `TIME-LEDGER.md` records the combined coding and experiment interval.
- `connectable-connected-experiment` is the unchanged Rust executable reused from the first core experiment.
- `SOURCE-Cargo.toml` is the byte-identical authoritative package manifest that declares the executable's license.

The 31,788,301,041-byte input is excluded. Its exact size and SHA-256 identity are frozen in the manifest, decision, raw records, and summary. The artifact makes no implementation, latency, throughput, packet, or predecessor-total claim.
