# Lakehouse Q6

Builds a WebAssembly guest, generates a small Parquet input and executes Q6. Use --module and --path to supply your own artifacts.

```sh
just example lakehouse-q6
just example lakehouse-q6 --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).

## Pod works

The guest's `works` feature publishes the deployment pods' steps as wasm-direct works, each in the process working directory the polylogy node agent maps from the container's `workingDir`:

| Work | Pod step | Working directory |
|---|---|---|
| `lakehouse/prepare-volume` | `prepare-new-volume` | volume root |
| `lakehouse/generate` | `generate-sf100-lineitem`: 50 Parquet files with the four Q6 columns of `lineitem` (scale factor 1 value domains) | volume root |
| `lakehouse/materialize` | `materializer`: `control/materialization.json` and `control/MATERIALIZATION_COMPLETE` | volume root |
| `lakehouse/result-return` | `wasm-result-return`: Q6 over the completed materialization, again on every change | `lakehouse/` |

```sh
CARGO_TARGET_POLYASM32_UNKNOWN_UNKNOWN_RUSTFLAGS=-Zcodegen-backend=cranelift \
cargo +polyasm-stage1-current build --release --lib -p lakehouse-q6-guest --features works \
    --target polyasm32-unknown-unknown -Zbuild-std=core,alloc
```

The Q6 runner's artifact builds without the feature and publishes its one work.
