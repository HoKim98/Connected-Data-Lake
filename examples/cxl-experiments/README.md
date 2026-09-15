# CXL experiments

Runs the socketpair round-trip demo. Additional binaries and hack/cxl-experiments scripts provide the existing CXL, TCP and RDMA experiments.

```sh
just example cxl-experiments
just example cxl-experiments --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).

## Rust experiment entrypoints

```sh
just example cxl-experiments build
just example cxl-experiments run primary --help
just example cxl-experiments run auxiliary --help
just example cxl-experiments run capability --help
just example cxl-experiments run rttbaseline 256 2000
```

The retained shell entrypoint delegates these commands to the Rust runner.
Legacy distributed orchestration and analysis scripts remain under `hack/cxl-experiments/`.
