# CXL experiments

Runs the socketpair round-trip demo. The runner builds and runs every CXL,
TCP and shared-window experiment binary of this crate.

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

Each measurement binary appends its result lines to the file its `--output`
option names, standard output by default; `exp-foldpipe` appends its terminal
records to the file `--records` names, standard error by default.
`runner/config` holds the source-frozen configurations of the Primary and
auxiliary campaigns, and `runner/src/native` holds the C sources of the
two-node RDMA and TCP region emulation.
