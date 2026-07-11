# Qualification q00

- Condition: `gateway-execution--co-located`
- Rust trial record: `pass-paper-grade`
- Rust elapsed time: `410541125609 ns`
- Gateway wrapper exit: `0`
- Client binary: completed and atomically published `all_accepted=true`
- Client wrapper exit: `1` after binary completion because the zsh wrapper attempted to assign the reserved parameter `status`
- Client wrapper exit-code file: intentionally absent; it was not reconstructed after the fact
- Disposition: qualification evidence for the Rust protocol and q00 conservation is valid, but the wrapper attempt is retained as an orchestration failure and is excluded from measured results
- Repair before q01: use the non-reserved variable `exit_code`; no binary or experimental-design change
