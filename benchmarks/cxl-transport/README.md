# CXL transport experiments — intra-node statistics and two-node baselines

A suite measuring the shared-region transport against the alternatives it is
meant to replace. It has two halves with very different hardware
requirements:

**Single node**, no special hardware:

| Command | What it measures |
| --- | --- |
| `stats` | the intra-node statistical suite → `raw/*.csv` |
| `localbw` | local memory bandwidth, n ≥ 30 → `raw/membw_localbw.csv` |
| `validate` | independent validation V1–V5 |
| `report` | regenerates `REPORT.md` and `DIST-STATS.md` with significance tests |
| `all-local` | build + stats + localbw + validate + report |

**Two nodes**, 100G Ethernet plus RoCE:

| Command | What it measures |
| --- | --- |
| `baseline` | TCP bandwidth via `iperf3` and one-sided RDMA via `perftest` — the realistic cross-node alternative to memory-semantic co-location |
| `xnode scp` / `xnode rdma` | ships a *completed* region to a separate physical host; the real consumer reconstructs it and checksum-verifies it. Wire-format portability, **not** cross-node zero copy — the wire copy is real |
| `emu tcp` / `emu rdma` | network-backed emulation of the shared region: the consumer materializes it by per-4 KiB-page fetches, a sequential walk with one wire fetch per page. Quantifies per-access cost |

Units are GB/s for the bandwidth arms and microseconds per 4 KiB page for the
emulation arms.

> ## Status of this directory
>
> **No run is recorded here.** No measurement exists in this directory.
> [`RESULTS.md`](RESULTS.md) contains no numbers, and
> [`ANALYSIS.md`](ANALYSIS.md) explains what is and is not knowable without
> them.
>
> The harness is present and its entry point is a single script. The two-node
> arms need hardware this checkout has no access to, and no output from the
> single-node arms is present either.

## Preconditions

### Single node

- `cargo`, a C compiler, and `libibverbs-dev` — without the last, the two
  native tools (`rdma_xfer`, `cxl_emu`) are skipped with a printed `SKIP`
  rather than failing, so a `build` that appears to succeed may have produced
  neither.
- Python 3 for the analysis scripts.

### Two nodes

Every one of these, or the two-node arms are meaningless:

| Requirement | Detail |
| --- | --- |
| Passwordless `ssh` to the peer | the drivers invoke it directly |
| RoCE reachability between the two data IPs | |
| `libibverbs` and `perftest` on **both** hosts | |
| Matching `perftest` versions | its out-of-band handshake breaks across versions; the baseline driver works around this by running the peer's older `ib_*_bw` on both ends |
| Same ABI on both hosts | x86-64 / glibc |
| `hop_limit` 64 on a routed fabric | the native tools set this; a value of 1 makes the consumer→producer direction fail with `RETRY_EXC` |

The script **refuses** to run any two-node arm while the node configuration is
still at its example placeholders, exiting 3 with instructions. That is a
guard, not a failure.

### Configuration this benchmark accepts

All two-node configuration is environment variables. Defaults are deliberate
placeholders that trigger the refusal above:

| Name | Placeholder default | Meaning |
| --- | --- | --- |
| `PEER_HOST` | `myhost2` | ssh target of the consumer node |
| `LOCAL_IP` | `10.0.0.1` | this node's RoCE/data IP (producer) |
| `PEER_IP` | `10.0.0.2` | the consumer node's RoCE/data IP |
| `LOCAL_RDMA_DEV` | `mlx5_0` | producer InfiniBand device |
| `PEER_RDMA_DEV` | `mlx5_0` | consumer InfiniBand device |
| `GID_IDX` | `3` | RoCEv2 GID index on both ends (see `show_gids`) |

Path configuration, all derived and all overridable:

| Name | Default | Meaning |
| --- | --- | --- |
| `EXP_RESULTS` | `<repository>/target/experiments` | where result data is written |
| `EXP_BUILD` | `<repository>/target/exp-build` | where the native tools are built |
| `EXP_WORK` | `$EXP_BUILD/work` | scratch |
| `RUN` | `<repository>/target/production/cxl-guest-runner` | the producer/consumer binary |

### Cargo profile

`./hack/cxl-experiments/run.sh build` builds every Rust binary this benchmark
uses with

```bash
cargo build --profile production -p demo-cxl-guest-runner -p cxl-experiments
```

and the `all-local` command re-runs that build if `$RUN` is not already an
executable, so the producer/consumer binary and the `exp-*` helpers are
`production`-profile builds and cannot silently become anything else.
`production` inherits `release` and adds `lto = "fat"`, `strip = true` and
`debug = false`. The native RDMA and emulation tools the two-node arms use are
C programs built by the same script and are not Cargo targets.

## Reproduction script

```bash
#!/usr/bin/env bash
# Run the CXL transport experiments. The single-node half needs no special
# hardware; the two-node half needs a real RoCE cluster.
set -euo pipefail

OUT="${OUT:-/tmp/cxl-transport-$(date +%Y%m%dT%H%M%S)}"
export EXP_RESULTS="${OUT}/experiments"
export EXP_BUILD="${OUT}/exp-build"
mkdir -p "${OUT}" "${EXP_RESULTS}" "${EXP_BUILD}"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "numa                $(command -v numactl >/dev/null && numactl -H | head -1 || echo 'numactl absent')"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/ENVIRONMENT.txt"

# Show what the harness thinks its configuration is before running anything.
./hack/cxl-experiments/run.sh config | tee "${OUT}/config.txt"

# Build. Watch for "rdma_xfer SKIP" / "cxl_emu SKIP": those mean libibverbs-dev
# is missing and the two-node arms cannot work.
./hack/cxl-experiments/run.sh build 2>&1 | tee "${OUT}/build.txt"

# --- single node ---
./hack/cxl-experiments/run.sh all-local 2>&1 | tee "${OUT}/all-local.txt"

# --- two nodes: set every one of these for YOUR cluster, then uncomment ---
# export PEER_HOST=<peer-ssh-name>
# export LOCAL_IP=<this-node-RoCE-IP>
# export PEER_IP=<peer-RoCE-IP>
# export LOCAL_RDMA_DEV=mlx5_0
# export PEER_RDMA_DEV=mlx5_0
# export GID_IDX=3
# ./hack/cxl-experiments/run.sh baseline   2>&1 | tee "${OUT}/baseline.txt"
# ./hack/cxl-experiments/run.sh xnode rdma 2>&1 | tee "${OUT}/xnode-rdma.txt"
# ./hack/cxl-experiments/run.sh xnode scp  2>&1 | tee "${OUT}/xnode-scp.txt"
# ./hack/cxl-experiments/run.sh emu rdma   2>&1 | tee "${OUT}/emu-rdma.txt"
# ./hack/cxl-experiments/run.sh emu tcp    2>&1 | tee "${OUT}/emu-tcp.txt"

echo "results under ${EXP_RESULTS}"
```

## Expected output shape

Under `$EXP_RESULTS`:

| Path | Content |
| --- | --- |
| `raw/*.csv` | intra-node measurements, one CSV per experiment |
| `raw/membw_localbw.csv` | local memory bandwidth, n ≥ 30 |
| `dist/*` | two-node baselines and their logs |
| `dist/perftest_provenance.log` | which `ib_*_bw` binary ran on each end, recorded because a version mismatch silently breaks the handshake |
| `emu/*` | emulation-arm outputs |
| `REPORT.md` | generated from `raw/*.csv` |
| `DIST-REPORT.md`, `DIST-STATS.md` | generated from `dist/*`, with significance tests |

`./hack/cxl-experiments/run.sh list` prints the command list; `config` prints
the resolved configuration; an unknown command exits 2; a two-node command with
placeholder configuration exits 3.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| — | — | there is no `data/` directory: no run is recorded, so there is nothing to store |

A completed run would populate `data/raw/` with the `$EXP_RESULTS` tree
exactly as produced — the per-experiment CSVs, the `dist/` logs including the
`perftest` provenance log, and the generated reports — and `data/processed/`
with tables derived from those CSVs.
