#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
#  cxl-experiments — single entrypoint to select & run any ePipe-over-CXL experiment
#
#  Rust/C sources live in examples/cxl-experiments/runner/; shell harnesses live here.
#  All paths are DERIVED (nothing hardcoded), so any user can reproduce. Two-node
#  experiments read node config from env (see `config`); defaults are examples —
#  override them for your cluster.
#
#  Usage:   ./run.sh <command> [arg]
#  Commands:
#    list                 list all experiments (this help)
#    config               print the current (env-overridable) node configuration
#    build                build the runner + exp-* bins (bench) + native tools
#    stats                intra-node statistical suite  -> raw/*.csv
#    localbw              local memory bandwidth (n>=30, traceable)  -> raw/membw_localbw.csv
#    validate             independent-validation suite (V1..V5)     [needs runner]
#    report               (re)generate REPORT.md + DIST-STATS.md (significance tests)
#    baseline             measured 100G TCP (iperf3) + RDMA (perftest) baselines  [2 nodes]
#    xnode  <scp|rdma>    cross-node region produce->transfer->consume (rc=0)      [2 nodes]
#    emu    <tcp|rdma>    network-backed CXL emulation: per-page DSM fetch         [2 nodes]
#    all-local            build + stats + validate + report (single node)
#
#  Two-node commands require: passwordless ssh to $PEER_HOST, RoCE reachability,
#  libibverbs + perftest on both, and the SAME-ABI (x86-64/glibc) hosts.
# ═══════════════════════════════════════════════════════════════════════════════
set -u
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export EXP_REPO="$REPO"
export EXP_RESULTS="${EXP_RESULTS:-$REPO/target/experiments}"
export EXP_BUILD="${EXP_BUILD:-$REPO/target/exp-build}"
export EXP_WORK="${EXP_WORK:-$EXP_BUILD/work}"
ANALYSIS_SCRIPTS="$REPO/hack/cxl-experiments/scripts"
SHELL_SCRIPTS="$REPO/hack/cxl-experiments/scripts"
RUN="${RUN:-$REPO/target/release/cxl-guest-runner}"

# ── two-node config — PLACEHOLDERS; override all of these for your cluster ───────
export PEER_HOST="${PEER_HOST:-myhost2}"            # ssh target of the consumer node
export LOCAL_IP="${LOCAL_IP:-10.0.0.1}"            # this node's RoCE/data IP (producer)
export PEER_IP="${PEER_IP:-10.0.0.2}"             # consumer node's RoCE/data IP
export LOCAL_RDMA_DEV="${LOCAL_RDMA_DEV:-mlx5_0}"
export PEER_RDMA_DEV="${PEER_RDMA_DEV:-mlx5_0}"
export GID_IDX="${GID_IDX:-3}"

mkdir -p "$EXP_RESULTS" "$EXP_BUILD" "$EXP_WORK"

# two-node commands refuse to run against the example placeholders
need_peer(){
  if [ "$PEER_HOST" = myhost2 ] || [ "$PEER_IP" = 10.0.0.2 ] || [ "$LOCAL_IP" = 10.0.0.1 ]; then
    echo "This is a TWO-NODE experiment, but node config is still at example placeholders."
    echo "Set your cluster first, e.g.:"
    echo "  export PEER_HOST=myhost2 LOCAL_IP=<this-node-RoCE-IP> PEER_IP=<peer-RoCE-IP>"
    echo "  export LOCAL_RDMA_DEV=mlx5_0 PEER_RDMA_DEV=mlx5_0 GID_IDX=3"
    echo "(see: $(basename "${BASH_SOURCE[0]}") config, and README.md)"
    exit 3
  fi
}

usage(){ awk 'NR>1 && /^#/{s=$0; sub(/^# ?/,"",s); print s; next} NR>1{exit}' "${BASH_SOURCE[0]}"; }

cmd="${1:-list}"; arg="${2:-}"
case "$cmd" in
  primary|auxiliary|capability|rttbaseline|rttshm|foldwindow|fnvfold|crc32cfold|membw|mmapfold|localbw-tool|regionpoke|foldpipe)
    tool="${cmd/localbw-tool/localbw}"
    shift
    exec just --justfile "$REPO/Justfile" example cxl-experiments run "$tool" "$@"
    ;;
  list|help|-h|--help) usage ;;
  config)
    echo "REPO=$REPO"; echo "EXP_RESULTS=$EXP_RESULTS"; echo "EXP_BUILD=$EXP_BUILD"
    echo "PEER_HOST=$PEER_HOST  LOCAL_IP=$LOCAL_IP  PEER_IP=$PEER_IP"
    echo "LOCAL_RDMA_DEV=$LOCAL_RDMA_DEV  PEER_RDMA_DEV=$PEER_RDMA_DEV  GID_IDX=$GID_IDX"
    ;;
  build)
    echo "== building cxl-guest-runner + exp-* bins (bench profile) =="
    cargo build --profile bench -p demo-cxl-guest-runner -p cxl-experiments 2>&1 | tail -2
    echo "== building native tools (rdma_xfer, cxl_emu) =="
    gcc -O2 "$REPO/examples/cxl-experiments/runner/src/native/rdma_xfer.c" -o "$EXP_BUILD/rdma_xfer" -libverbs 2>/dev/null && echo "  rdma_xfer OK" || echo "  rdma_xfer SKIP (no libibverbs-dev)"
    gcc -O2 "$REPO/examples/cxl-experiments/runner/src/native/cxl_emu.c" -o "$EXP_BUILD/cxl_emu" -libverbs -lpthread 2>/dev/null && echo "  cxl_emu OK" || echo "  cxl_emu SKIP (no libibverbs-dev)"
    ;;
  stats)     bash "$SHELL_SCRIPTS/run_experiments.sh" ;;
  localbw)   bash "$SHELL_SCRIPTS/measure_localbw.sh" ;;
  validate)  bash "$SHELL_SCRIPTS/validate_experiments.sh" && bash "$SHELL_SCRIPTS/validate_v3b_cpuscaling.sh" && bash "$SHELL_SCRIPTS/validate_v5_foldcost.sh" ;;
  report)    python3 "$ANALYSIS_SCRIPTS/analyze.py" && python3 "$ANALYSIS_SCRIPTS/analyze_dist.py" ;;
  baseline)  need_peer; bash "$SHELL_SCRIPTS/dist_baseline.sh"; bash "$SHELL_SCRIPTS/dist_baseline_stats.sh" ;;
  xnode)     need_peer; bash "$SHELL_SCRIPTS/dist_xnode_transfer.sh" "${arg:-rdma}" ;;
  emu)       need_peer; bash "$SHELL_SCRIPTS/dist_cxl_emu.sh" "${arg:-rdma}" ;;
  all-local)
    [ -x "$RUN" ] || cargo build --profile bench -p demo-cxl-guest-runner -p cxl-experiments 2>&1 | tail -1
    bash "$SHELL_SCRIPTS/run_experiments.sh" && bash "$SHELL_SCRIPTS/measure_localbw.sh" && bash "$SHELL_SCRIPTS/validate_experiments.sh" && \
    bash "$SHELL_SCRIPTS/validate_v3b_cpuscaling.sh" && bash "$SHELL_SCRIPTS/validate_v5_foldcost.sh" && \
    python3 "$ANALYSIS_SCRIPTS/analyze.py" && python3 "$ANALYSIS_SCRIPTS/analyze_dist.py"
    ;;
  *) echo "unknown command: $cmd"; echo; usage; exit 2 ;;
esac
