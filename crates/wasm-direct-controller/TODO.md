# TODO

REBUILD (구현중): every crate of the charge is built from zero, one mod at a time, easiest first. Each mod holds its own cases under `#[cfg(test)]`, passes a review of every principle, and then takes `chmod a-w` on its files and directories in the repository and the copy.

1. `crates/wasm-direct-console`: the OpenID Connect items of the account systems that anonymous links carry: the provider, the invitation read from the anonymous link origin, the discovery, the code exchange and the refresh, over the HttpClient of wasm-direct-http. Then the call sites of `crates/wasm-direct-webui` take the rebuilt console and wasm-direct-fs.
2. `crates/wasm-direct-fs-websocket`.
3. `crates/wasm-direct-controller`: `Cargo.toml` and the empty-feature root owner that waits on eDMA recv, then the JSON settings file of at most 4 KiB and the single log file with five-file retention, then each subsystem behind its feature and Clap switch.
4. `crates/wasm-direct-controller-api`, `crates/wasm-direct-controller-engine`, `crates/wasm-direct-fs-driver`, `crates/wasm-direct-installer`, `crates/wasm-direct-vscode`.
5. The new packages replace the installed controllers through the one install command.
