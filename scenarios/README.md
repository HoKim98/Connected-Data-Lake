# Scenarios

The guests and host programs the benchmarks run. Each guest crate builds as a
`cdylib` (a native `.so` with `--features std`, a `.wasm` for
`wasm32-unknown-unknown`) beside its `rlib`, and `wasm-direct gateway
--watcher-dir <dir>` serves the `#[offload]` routes of the modules in `<dir>`.

| Crate                    | Content                                                                                                                                   | Entry                                                                              |
| ------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------- |
| `get-http-server`        | `GET /scenario/get/{native,wasm}?path=<file>` streams a local file through `cdl::Object::stream_to`                                       | `just build-benchmark-artifacts-scenarios`, the `curl` command of `inventory.yaml` |
| `hello-epipe`            | `bench-*` exports: the log filtering stages of `log-filter-pipe` over the loghub logs as host epipes, guest elements and native pipelines | `just bench-scenario-epipe <name>`                                                 |
| `hello-nvme`             | `bench-epipe-with-nvme-cmd`: NVMe Read commands between two guest elements through `nvmecmd`                                              | `just bench-scenario-nvme`                                                         |
| `hello-ws`               | `GET /scenario/hello/ws/{native,wasm}` echoes every WebSocket frame through `upgrade_ws`                                                  | `just dev-scenario-ws`                                                             |
| `log-filter-http-server` | `POST /scenario/log-filter/{native,wasm}?path=<file>&pattern=<pattern>` filters a local file                                              | `just build-benchmark-artifacts-scenarios`, `inventory.yaml`                       |
| `log-filter-local`       | Filters the standard input into the standard output, natively or through the Wasm pipeline                                                | `just build-benchmark-artifacts-scenarios`, `inventory.yaml`                       |
| `log-filter-pipe`        | `build_pipeline`, `stages`, `grep_args` and `pipe`, the one log filtering pipeline every crate above runs                                 | The crates above                                                                   |

`hello-epipe` reads the logs under `DATASET_DIR` (default `data`), fixed when
the guest builds; `LOG_DATASET_EXPECTED` names the SHA-256 sum its Thunderbird
pipelines check.
