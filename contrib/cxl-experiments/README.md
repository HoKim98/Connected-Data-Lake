# cxl-experiments

Experiment harness for the **ePipe-over-CXL** zero-copy cross-VM/cross-node transport
(the `demo-cxl-guest-runner` crate). Rust, C, and Python sources live here; shell
entrypoints live under `hack/cxl-experiments/`; result data goes to
`target/experiments/`. Everything is path-derived and env-parameterized so other
users can reproduce it on their own hardware.

```
contrib/cxl-experiments/
  README.md              # this file
  Cargo.toml             # crate: builds the Rust micro-benchmarks (production profile)
  src/bin/*.rs           # exp-fnvfold / exp-membw / exp-mmapfold (cargo bins)
  src/native/*.c         # rdma_xfer.c, cxl_emu.c (RDMA/RoCE tools)
  scripts/*.py           # statistics (statslib.py, analyze.py)
hack/cxl-experiments/
  run.sh                 # single entrypoint — select & run any experiment
  scripts/*.sh           # experiment drivers
```

Result data is written under `target/experiments/`:
`raw/*.csv` (intra-node), `dist/*` (distributed baselines + logs), `emu/*` (CXL
emulation), plus generated `REPORT.md` / `DIST-REPORT.md`.

## Entry point

```bash
hack/cxl-experiments/run.sh list        # show all experiments
hack/cxl-experiments/run.sh config      # show current node config (env-overridable)
hack/cxl-experiments/run.sh build       # build runner + exp-* bins + native tools
```

### Single-node experiments (no special hardware)

```bash
hack/cxl-experiments/run.sh all-local  # build + stats + validate + report
hack/cxl-experiments/run.sh stats      # statistical suite -> target/experiments/raw/
hack/cxl-experiments/run.sh validate   # independent validation V1..V5
hack/cxl-experiments/run.sh report     # regenerate REPORT.md from raw/*.csv
```

### Two-node experiments (100G Ethernet + RoCE)

These need a second host reachable by passwordless `ssh`, RoCE reachability, and
`libibverbs`+`perftest` on both. **Nothing is hardcoded** — set your cluster via env
(defaults are the authors' example nodes; override all of them):

```bash
export PEER_HOST=myhost2            # ssh target of the consumer node
export LOCAL_IP=10.0.0.1           # this node's RoCE/data IP (producer)
export PEER_IP=10.0.0.2            # consumer node's RoCE/data IP
export LOCAL_RDMA_DEV=mlx5_0       # producer IB device
export PEER_RDMA_DEV=mlx5_0        # consumer IB device
export GID_IDX=3                    # RoCEv2 GID index on both (see `show_gids`)

hack/cxl-experiments/run.sh baseline   # TCP + RDMA bandwidth baselines
hack/cxl-experiments/run.sh xnode rdma # produce -> RDMA_WRITE -> consume
hack/cxl-experiments/run.sh xnode scp  # transported via scp (portability control)
hack/cxl-experiments/run.sh emu rdma   # network-backed CXL emulation: RDMA_READ DSM
hack/cxl-experiments/run.sh emu tcp    # network-backed CXL emulation: TCP DSM
```

## What each distributed experiment shows (honest scope)

- **baseline** — the realistic cross-node alternative to CXL co-location: TCP
  ~1.53/5.63 GB/s (1/8 stream), one-sided RoCEv2 RDMA ~11.4/10.1 GB/s (write/read).
  The `perftest` step auto-handles a **version-mismatch** gotcha (runs the peer's
  older `ib_*_bw` on both ends); see `target/experiments/dist/perftest_provenance.log`.
- **xnode** — ships the *completed* region to a **separate physical host** and the
  real `consume` reconstructs + checksum-verifies it (`rc=0`, byte-identical
  `sha256`). This validates **wire-format portability**; it is **NOT** a cross-node
  zero-copy result (the wire copy is real) and does not exercise the live SPSC
  handoff (that is intra-node only).
- **emu** — the honest **Ethernet-/RDMA-emulated CXL** environment: the consumer
  materializes the shared region by **per-4KiB-page fetches** (a sequential walk, each
  page a distinct wire fetch — not CPU-fault/`userfaultfd` triggered) (software-DSM
  over TCP, or RDMA-DSM via one-sided `RDMA_READ`). It verifies the region
  (`sha256`) and quantifies the per-access cost. Measured here: **RDMA-DSM ≈ 7.7
  µs/page**, **TCP-DSM ≈ 65 µs/page** — a **per-access round-trip latency** ~77×/~655×
  a ~100 ns CXL coherent load (order-of-magnitude anchor). Unit-honest caveat: the
  emulation moves a 4 KiB page per round trip vs a 64 B cacheline CXL load, so *per
  byte* RDMA-DSM is only ~1.2× CXL — the penalty is **latency-per-access, not
  bandwidth**. This makes concrete why emulating CXL over a message fabric is
  *functional but not zero-copy* and why fine-grained sharing needs a memory fabric.

## Notes for reproduction

- RoCE `hop_limit` is set to 64 in the native tools — on a routed fabric a value of
  1 makes one direction (consumer→producer request) fail with `RETRY_EXC`.
- `perftest` uses a plaintext OOB handshake that breaks across **different perftest
  versions**; match versions (the baseline driver does this automatically).
- Genuine cross-node **zero-copy** is impossible over Ethernet/RDMA (a message
  fabric copies the payload); it needs a memory-semantic fabric (real CXL). These
  experiments are the honest emulation, not a zero-copy claim.
