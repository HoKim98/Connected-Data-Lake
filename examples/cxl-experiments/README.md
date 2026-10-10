# CXL experiments

The runner builds and runs the CXL, TCP and shared-window experiment tools of
this crate; its default run times the socketpair round trip.

```sh
just example cxl-experiments
just example cxl-experiments --help
```

Local settings belong in the ignored `.env` file. See [the configuration template](../../.env.example).

## Tools

```sh
just example cxl-experiments build
just example cxl-experiments run rttbaseline 256 2000
just example cxl-experiments run primary --help
just example cxl-experiments run auxiliary --help
just example cxl-experiments run capability --help
```

Each measurement tool appends its result lines to the file its `--output`
option names, the log by default; `exp-foldpipe` appends its terminal records
to the file `--records` names, the log by default. `runner/src/native` holds
the C sources of the two-node RDMA and TCP region emulation.

## Campaigns

Each campaign builds the shared-region runner, the fold tools and the guest
WebAssembly module, compiles the module ahead of time, and writes its CSV
files and the peer log `arms.log` into `experiments/epipe-<campaign>` under
the Cargo target directory, or into the directory `--output` names.

- `primary` runs the guest, host, staging-window, pipe and TCP arms over one
  seeded stream, in seeded blocks of shuffled rotations per fold.
  `trials.csv` holds one row per arm run; `summary.csv` holds the mean and the
  median seconds per fold and arm, with the geometric mean across blocks of
  guest time over arm time and its 95 % Student-t interval.
- `auxiliary` runs four phases. `profile` records the peak resident memory and
  the CPU time of every ePipe peer through GNU time (`profile.csv`) and the
  memory slope per fold, arm and peer (`profile-slope.csv`); `futex` records
  the futex calls of every ePipe consumer through `strace -c` (`futex.csv`);
  `size` and `geometry` run the primary schedule across stream sizes and
  across chunk sizes and credits (`size-*.csv`, `geometry-*.csv`).
- `capability` runs the guest arm over a granted region, then guest graphs
  outside the grant or the admission policy; `cases.csv` holds how each case
  ends, its elapsed time and the record line the runner logs for a graph it
  turns away.

`runner/config` holds the arguments of the published runs, one option per
line:

```sh
just example cxl-experiments run primary $(cat examples/cxl-experiments/runner/config/epipe-primary.conf)
just example cxl-experiments run auxiliary $(cat examples/cxl-experiments/runner/config/epipe-auxiliary.conf)
```
