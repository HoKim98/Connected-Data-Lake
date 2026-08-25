# PolyASM's engine against Wasmtime, warm-started, scenario by scenario

A paired A/B benchmark between two WebAssembly-class execution engines running
the **same guest source** under the **same host program**, under three
conditions that this campaign holds simultaneously:

1. every host binary and every guest binary is built `--profile production`;
2. every guest is already compiled, loaded and instantiated before the timer
   starts, on **both** arms;
3. the comparison is decided per scenario, not on an average.

| Arm | Engine | Artifact it executes |
| --- | --- | --- |
| `polyasm` | the PolyASM runtime's own execution engine | `.poly`, from `--target polyasm-unknown-unknown` |
| `wasmtime` | Wasmtime | `.wasm`, from `--target wasm32-unknown-unknown` |

Every host here is a **one-engine binary**: it is compiled with exactly one of
the two engines linked in, so nothing inside the process can route work to the
other. The ePipe and lakehouse hosts enforce that in their own source with a
`compile_error!` that rejects any build selecting both engine features. The
gateway host is built twice from mutually exclusive feature sets, and its
module loader answers `this build has no engine for the module` for a module
kind it was not compiled to run.

**Data in this directory:** **recorded**, from runs performed on 2026-08-25
with the script below, on the host described in
[`data/raw/ENVIRONMENT.txt`](data/raw/ENVIRONMENT.txt). The numbers are in
[`RESULTS.md`](RESULTS.md); which engine actually executed each guest, and
what that implies, is in [`ANALYSIS.md`](ANALYSIS.md).

## What "already compiled, loaded and instantiated" means here

A benchmark that times compilation on one arm and not the other measures the
compiler, not the engine. This campaign therefore fixes, for each scenario,
exactly where each arm's timer opens and closes, and shows that every
compile / load / instantiate step falls outside it on both arms.

### The twelve HTTP gateway scenarios

The timer lives in a **third** binary that links no execution engine at all.
It opens a TCP connection, starts a `CLOCK_MONOTONIC_RAW` timer immediately
before writing the first byte of the request, and stops it after the last byte
of the response has been read and checked against the expected status and
body. Connection setup is outside the timer; response verification is inside
it, identically for both arms.

Outside the timer on the **Wasmtime** arm:

- reading the `.wasm` and Cranelift-compiling the whole module, performed by
  the gateway's module watcher before the listening socket accepts anything;
- creating the guest instance and its request-handle allocation, performed
  once per worker on the first request that worker serves.

Outside the timer on the **PolyASM** arm:

- reading and decoding the `.poly`, performed by the module watcher before the
  listening socket accepts anything;
- constructing the host-identity-bound placement environment;
- the whole disposable lane-measurement guest: it probes every execution lane
  each guest region's executor genuinely offers, prepares and Cranelift-compiles
  any region admitted to the local native lane, times preparation, activation
  and one complete visit on each offered lane, and publishes those elapsed
  times back into the placement environment;
- the global placement solve over the now telemetry-bearing environment, and
  the instantiation of the reported optimal guest together with every region
  preparation that plan commits to;
- the guest's own request-handle allocation.

Three complete warm-up rounds of all twelve scenarios are executed against each
gateway and **discarded** before any timing is recorded, so both lists above
are finished before the first timed round. The PolyASM gateway enforces this
independently: it refuses to publish a record for any request that did not run
on the committed optimal plan, and every record it published in this campaign
carries `plan_optimal=true`
([`data/raw/gateway-polyasm-stderr.txt`](data/raw/gateway-polyasm-stderr.txt)).

### The ePipe scenario

Both arms time with the same monotonic trial timer inside the consumer
process, and both print the same boundary token,
`prepared-before-consumer-invoke-through-declared-consumer-completion`.

- **Start:** after the shared region file, the region capability registration,
  the ePipe interpreter, the async runtime, the guest module and the
  instantiated guest work all exist — the statement immediately before the
  guest call is awaited.
- **Stop:** after the consumer's success terminal has been taken and its run
  tag and fold kind checked.
- **Wasmtime arm:** the module it loads is an *ahead-of-time* Cranelift
  artifact produced by a separate compile step before the campaign begins;
  `load_precompiled` and `instantiate` both run before the timer starts. No
  compilation of any kind happens inside the window.
- **PolyASM arm:** decode, host binding, work selection and
  `instantiate_with_workload_and_demand` — which performs the graph lowering
  and the global placement solve — all run before the timer starts.

Three warm-up rounds per arm are executed and discarded.

### The lakehouse scenario

Both arms load and compile the module exactly once, outside every sample. Both
arms then create a **fresh guest instance inside the timed window** for each
sample, and the PolyASM arm additionally completes its measured-execution
receipt and verifies its output oracle inside that window. This scenario
therefore does **not** satisfy condition 2 above. It is reported anyway,
because it is part of the inventory and because in this campaign it produced no
timing on either arm; what would have to change for it to qualify is stated in
[`ANALYSIS.md`](ANALYSIS.md).

## The scenarios

A scenario is a guest plus the work it performs — not an engine flag. There
are sixteen. Twelve produced paired timings. Four did not, and the reason each
did not is recorded in [`RESULTS.md`](RESULTS.md) with the verbatim output
that refused it. No scenario was dropped for its outcome.

### Twelve HTTP gateway scenarios, of which eleven produced timings

Host: the gateway subcommand of the `wasm-direct` binary, built twice —
`--no-default-features --features polyasm-engine` and
`--no-default-features --features gateway-wasmtime`. Each gateway watches a
directory of guest modules, reads each module's own route pattern out of the
module's manifest, and serves it. The route therefore comes from the guest
source, so both engines answer at the same path.

The load generator is a third build of the same crate,
`--no-default-features --features bench-http`, which instantiates no execution
engine. One client binary measures both gateways.

| Scenario | Guest crate | Request | Oracle |
| --- | --- | --- | --- |
| `log-filter-http` | `scenarios/log-filter-http-server` | `POST /scenario/log-filter/wasm?pattern=%5Ekeep%20` with a 23-byte body | 200, body `keep one\nkeep two\n` — **both engines refuse this request** |
| `s3-root-get` | `services/s3/root-get` | `GET /` | 200 |
| `s3-bucket-put` | `services/s3/bucket-put` | `PUT /bucket` | 200 |
| `s3-bucket-head` | `services/s3/bucket-head` | `HEAD /bucket` | 200 |
| `s3-bucket-get` | `services/s3/bucket-get` | `GET /bucket` | 200 |
| `s3-object-put` | `services/s3/object-put` | `PUT /bucket/object` with a 15-byte body | 200 |
| `s3-object-head` | `services/s3/object-head` | `HEAD /bucket/object` | 200 |
| `s3-object-get` | `services/s3/object-get` | `GET /bucket/object` | 200, body equal to the written object |
| `s3-object-post` | `services/s3/object-post` | `POST /bucket/second?uploads` with a 15-byte body | 200 |
| `s3-object-delete` | `services/s3/object-delete` | `DELETE /bucket/object` | 204 |
| `s3-root-post` | `services/s3/root-post` | `POST /bucket?delete` with a 51-byte body | 200 |
| `s3-bucket-delete` | `services/s3/bucket-delete` | `DELETE /bucket` | 204 |

Every request is AWS SigV4-signed by the client with a fixed access key,
secret and `x-amz-date`, so the signature work is byte-identical in both arms.

The eleven S3 routes form a **closed lifecycle**: the bucket and the objects
that `bucket-put`, `object-put` and `object-post` create are exactly the ones
that `object-delete`, `root-post` and `bucket-delete` remove. A round therefore
leaves the store in the state it found it, and rounds repeat without drift.
Each gateway owns a **separate** working directory, so the two engines never
share the store they mutate.

### One more gateway scenario, run alone

| Scenario | Guest crate | Request | Oracle |
| --- | --- | --- | --- |
| `get-http` | `scenarios/get-http-server` | `GET /scenario/get/wasm?path=<file>` | 200, body equal to the named file plus its metadata |

This guest is offered to each gateway **alone in its watcher directory**,
because an earlier configuration of this comparison saw the PolyASM gateway
exit while admitting it, which would have destroyed a shared block. It is
admitted now; what it does after admission is in [`RESULTS.md`](RESULTS.md).

### One ePipe scenario

| Scenario | Guest crate | What it does |
| --- | --- | --- |
| `epipe-consume` | `contrib/demo-epipe-guest` | receives eight scalar arguments, formats a `regionsrc ! noop` ePipe pipeline string in linear memory, and calls the control-only host ABI that executes it |

Host: the ePipe performance runner, built twice with
`--no-default-features --features polyasm` and
`--no-default-features --features wasmtime`. A separate producer process
streams a 5-byte input into a 1 MiB shared region while the consumer's guest
policy drains it. The runner refuses to print a timing unless the observed byte
count and the FNV fold value both equal the values passed on its command line.

### Two scenarios that yield no comparison

| Scenario | Guest | Why |
| --- | --- | --- |
| `lakehouse-q6` | `contrib/indis26-lakehouse-q6/guest` | fails on **both** engines, at different stages |
| `polyasm_cargo_example` | `contrib/polyasm-cargo-example` | has no WebAssembly counterpart that compiles at all |

## Sampling shape

| Quantity | Gateway scenarios | `get-http` | ePipe scenario |
| --- | ---: | ---: | ---: |
| warm-up rounds executed and discarded | 3 | 3 | 3 |
| timed rounds recorded | 20 | 20 | 8 |
| arm ordering | block: all `polyasm` rounds, then all `wasmtime` rounds | block | alternating per round |
| measured requests per round per engine | 1 | 1 | 1 |
| client `--warmup` | 0 | 0 | n/a |
| client `--samples` | 1 | 1 | n/a |

**Why one sample per invocation and many rounds.** Seven of the twelve gateway
scenarios mutate the object store, so they cannot be replayed inside one client
invocation without changing what the next request means. Giving every scenario
the same treatment — exactly one measured request per round — keeps the
statistic identical across scenarios rather than stronger for the idempotent
ones. The round is the pairing unit.

**Warm-up rounds instead of discarded measurements.** Every warm-up request is
issued and its result checked, but no timing is retained from it. This is
uniform across all scenarios and leaves the S3 lifecycle intact, because a
warm-up round is a whole round: it creates and removes exactly what a timed
round creates and removes.

**The two gateways run in separate blocks.** The `polyasm` gateway serves all
its rounds, is stopped, and only then does the `wasmtime` gateway start. This
is forced, not preferred: started at the same time the two processes stall each
other while admitting their guest modules and neither ever reaches its
listening socket. Both blocks are pinned to the same core, use the same single
worker thread and are driven by the same client binary on the same second core,
so the two arms differ in engine and in nothing else the harness controls — but
they are separated in time, and what that costs the comparison is stated in
[`ANALYSIS.md`](ANALYSIS.md). The ePipe scenario is not affected: there the two
arms alternate round by round, since each of its runs is a short-lived process
rather than a resident server.

**CPU pinning.** The gateway of whichever block is running is pinned to one
core and runs one worker thread; the client is pinned to a second core; the
ePipe consumer and its producer are pinned to a third and a fourth.

## Preconditions

- **A PolyASM guest toolchain** installed as the rustup toolchain named in
  `POLYASM_TOOLCHAIN` (default `polyasm-stage1`), able to build for the
  `polyasm-unknown-unknown` target. Without it no `.poly` artifact exists and
  the `polyasm` arm cannot be built.
- **A `wasm32-unknown-unknown` target** on the default toolchain.
- **Passwordless `sudo` for the gateway scenarios.** Both gateways run as
  root. This is not a preference: started unprivileged, the PolyASM gateway
  never reaches its listening socket with this module set — it parks with no
  socket open. Both arms therefore run with the same elevated privilege. The
  ePipe scenario needs no privilege at all.
- **Free ports.** The campaign binds four localhost TCP ports starting at
  `PORT_BASE`.
- **Disk for the build tree.** `BUILD` holds twelve separate Cargo target
  directories — two for the guests, eight for the host binaries, and two more
  for the counterpart-existence check — because two builds of one crate that
  differ in engine features cannot share one. Budget tens of gigabytes.
- **The lakehouse dataset**, only for the lakehouse scenario: 50 Parquet files
  under `Q6_DATASET`. Nothing else in this benchmark needs any dataset.
- **Profile.** Every host binary and every guest binary is built
  `--profile production`, with that profile's own `lto = "fat"` and
  `strip = true`. No dev-profile artifact takes part in any measurement
  reported here, and every PolyASM guest module built that way was admitted by
  a freshly built PolyASM gateway before any timing was taken — the per-module
  record is in [`RESULTS.md`](RESULTS.md).
- **A machine whose load is recorded, if not quiesced.** The script samples the
  system load throughout and writes it beside the timings, because the two
  gateway arms are separated in time and a load excursion between the blocks
  would otherwise be indistinguishable from an engine effect. What the load
  actually was, and how much each arm drifted within its own block, is reported
  with the numbers.

## Environment variables

Every one has a literal default, so the script runs with no configuration.

| Name | Default | Meaning |
| --- | --- | --- |
| `OUT` | `/tmp/polytime-vs-wasmtime-<timestamp>` | where raw and processed data are written |
| `BUILD` | `${OUT}/build` | root of the ten Cargo target directories |
| `REPO` | `.` | repository root the packages are built from |
| `POLYASM_TOOLCHAIN` | `polyasm-stage1` | rustup toolchain that can target `polyasm-unknown-unknown` |
| `GATEWAY_WARMUP` | `3` | untimed warm-up rounds per gateway block |
| `GATEWAY_ROUNDS` | `20` | timed rounds per gateway block |
| `EPIPE_WARMUP` | `3` | untimed warm-up rounds of the ePipe scenario |
| `EPIPE_ROUNDS` | `8` | timed rounds of the ePipe scenario |
| `PORT_BASE` | `46100` | first of the four localhost ports the gateways bind |
| `HOST` | `127.0.0.1` | address the gateways bind and the client dials |
| `GATEWAY_CPU` | `10` | core the running gateway is pinned to |
| `CLIENT_CPU` | `11` | core the load generator is pinned to |
| `EPIPE_CONSUMER_CPU` | `12` | core the ePipe consumer is pinned to |
| `EPIPE_PRODUCER_CPU` | `13` | core the ePipe producer is pinned to |
| `Q6_CPU` | `14` | core the lakehouse runner is pinned to |
| `S3_KEY` | `username` | SigV4 access key |
| `S3_SECRET` | `password` | SigV4 secret key |
| `S3_DATETIME` | `20260824T000000Z` | fixed `x-amz-date`, so every signature is deterministic |
| `EPIPE_SIZE` | `1048576` | bytes of the shared ePipe region |
| `EPIPE_FOLD_VALUE` | `11831194018420276491` | FNV fold the consumer must report |
| `Q6_DATASET` | `/opt/datasets/indis26/data/lineitem` | directory of the 50 Parquet files |
| `Q6_DEPTH` | `8` | lakehouse scan depth |
| `Q6_EXPECTED` | `123304268884637` | independently known lakehouse result oracle |
| `LOAD_SAMPLE_SECONDS` | `5` | interval at which system load is sampled for the whole run |

## Declared execution budgets

The PolyASM runtime's library default per-invocation budget is 64 nested calls
and 10 000 000 instructions. That default sizes a small optimised leaf guest;
these guests exceed it by orders of magnitude, and a run that died on it would
be measuring the budget rather than the engine. Every PolyASM host in this
campaign therefore **declares** its own budget on the command line or in its own
source, and those declarations are part of the reproduction script below:

| Host | Nested calls | Instructions per invocation |
| --- | ---: | ---: |
| gateway | 4 096 | 4 000 000 000 |
| ePipe consumer (declared in the runner's source) | 512 | 100 000 000 |
| lakehouse runner (declared in the runner's source) | 4 096 | 8 000 000 000 |

No arm in this campaign terminated on a budget. The gateway additionally
declares per-request service boundaries — poll calls, heap allocation and
deallocation calls, and input and output bytes — all set well above what any of
these guests consumes.

## Reproduction script

Copy this block into a shell at the repository root. It writes only into
`$OUT`, which defaults to a fresh directory under `/tmp`, and into `$BUILD`.

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes raw records and processed CSVs to $OUT.
set -euo pipefail

OUT="${OUT:-/tmp/polytime-vs-wasmtime-$(date +%Y%m%dT%H%M%S)}"
BUILD="${BUILD:-${OUT}/build}"
REPO="${REPO:-$(pwd)}"
POLYASM_TOOLCHAIN="${POLYASM_TOOLCHAIN:-polyasm-stage1}"
GATEWAY_WARMUP="${GATEWAY_WARMUP:-3}"
GATEWAY_ROUNDS="${GATEWAY_ROUNDS:-20}"
EPIPE_WARMUP="${EPIPE_WARMUP:-3}"
EPIPE_ROUNDS="${EPIPE_ROUNDS:-8}"
PORT_BASE="${PORT_BASE:-46100}"
HOST="${HOST:-127.0.0.1}"
GATEWAY_CPU="${GATEWAY_CPU:-10}"
CLIENT_CPU="${CLIENT_CPU:-11}"
EPIPE_CONSUMER_CPU="${EPIPE_CONSUMER_CPU:-12}"
EPIPE_PRODUCER_CPU="${EPIPE_PRODUCER_CPU:-13}"
Q6_CPU="${Q6_CPU:-14}"
S3_KEY="${S3_KEY:-username}"
S3_SECRET="${S3_SECRET:-password}"
S3_DATETIME="${S3_DATETIME:-20260824T000000Z}"
EPIPE_SIZE="${EPIPE_SIZE:-1048576}"
EPIPE_FOLD_VALUE="${EPIPE_FOLD_VALUE:-11831194018420276491}"
Q6_DATASET="${Q6_DATASET:-/opt/datasets/indis26/data/lineitem}"
Q6_DEPTH="${Q6_DEPTH:-8}"
Q6_EXPECTED="${Q6_EXPECTED:-123304268884637}"
LOAD_SAMPLE_SECONDS="${LOAD_SAMPLE_SECONDS:-5}"

mkdir -p "${OUT}/raw" "${OUT}/processed" "${OUT}/bin" "${BUILD}"
cd -- "${REPO}"
export CARGO_INCREMENTAL=0

# --------------------------------------------------------------------------
# 1. Environment provenance, so the numbers can be read later.
# --------------------------------------------------------------------------
{
    echo "date-run            $(date '+%Y-%m-%d %H:%M %Z')"
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo |
                                  cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc -V)"
    echo "cargo               $(cargo -V)"
    echo "guest-rustc         $(rustc "+${POLYASM_TOOLCHAIN}" -V)"
    echo "host-cargo-profile  production (opt-level 3, lto = fat, debug = false, strip = true)"
    echo "guest-cargo-profile production (opt-level 3, lto = fat, debug = false, strip = true)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "memory              $(free -g |
                                  awk '/^Mem:/{print $2" GiB total, "$7" GiB available"}')"
} >"${OUT}/raw/ENVIRONMENT.txt"

# An independent sampler records the system load for the whole measurement
# window. The machine is shared, so the load a number was taken under is part
# of that number's provenance, not an optional extra.
(
    while true; do
        printf '%s\t%s\t%s\n' "$(date +%H:%M:%S)" \
            "$(cut -d' ' -f1-3 /proc/loadavg)" \
            "$(free -g | awk '/^Mem:/{print $7" GiB available"}')"
        sleep "${LOAD_SAMPLE_SECONDS}"
    done
) >"${OUT}/raw/LOAD-DURING-CAMPAIGN.tsv" &
SAMPLER_PID=$!
trap 'kill "${SAMPLER_PID}" 2>/dev/null || true' EXIT

# --------------------------------------------------------------------------
# 2. Guests. Identical source, two targets, both on the production profile.
#    Each package builds alone: one shared invocation would unify features
#    across the graph and change what some of these guests export.
# --------------------------------------------------------------------------
GUESTS=(wasm-direct-scenario-log-filter-http-server
    wasm-direct-scenario-get-http-server
    wasm-direct-service-s3-root-get wasm-direct-service-s3-root-post
    wasm-direct-service-s3-bucket-delete wasm-direct-service-s3-bucket-get
    wasm-direct-service-s3-bucket-head wasm-direct-service-s3-bucket-put
    wasm-direct-service-s3-object-delete wasm-direct-service-s3-object-get
    wasm-direct-service-s3-object-head wasm-direct-service-s3-object-post
    wasm-direct-service-s3-object-put demo-epipe-guest
    indis26-lakehouse-q6-guest)
for PACKAGE in "${GUESTS[@]}"; do
    CARGO_TARGET_DIR="${BUILD}/guest-poly" \
        cargo "+${POLYASM_TOOLCHAIN}" build --locked --profile production \
        --target polyasm-unknown-unknown --package "${PACKAGE}"
    CARGO_TARGET_DIR="${BUILD}/guest-wasm" \
        cargo build --locked --profile production \
        --target wasm32-unknown-unknown --package "${PACKAGE}"
done
POLY="${BUILD}/guest-poly/polyasm-unknown-unknown/production"
WASM="${BUILD}/guest-wasm/wasm32-unknown-unknown/production"

# --------------------------------------------------------------------------
# 3. Hosts. Eight production binaries, each in its own target directory: two
#    builds of one crate that differ only in engine features cannot share one.
# --------------------------------------------------------------------------
cargo build --locked --profile production --package wasm-direct \
    --bin wasm-direct --no-default-features --features polyasm-engine \
    --target-dir "${BUILD}/gw-polyasm"
cargo build --locked --profile production --package wasm-direct \
    --bin wasm-direct --no-default-features --features gateway-wasmtime \
    --target-dir "${BUILD}/gw-wasmtime"
cargo build --locked --profile production --package wasm-direct \
    --bin wasm-direct --no-default-features --features bench-http \
    --target-dir "${BUILD}/client"
cargo build --locked --profile production \
    --package polyasm-epipe-perf-runner \
    --no-default-features --features polyasm \
    --target-dir "${BUILD}/epipe-polyasm"
cargo build --locked --profile production \
    --package polyasm-epipe-perf-runner \
    --no-default-features --features wasmtime \
    --target-dir "${BUILD}/epipe-wasmtime"
cargo build --locked --profile production \
    --package indis26-lakehouse-q6-runner \
    --no-default-features --features polyasm \
    --target-dir "${BUILD}/q6-polyasm"
cargo build --locked --profile production \
    --package indis26-lakehouse-q6-runner \
    --no-default-features --features wasmtime \
    --target-dir "${BUILD}/q6-wasmtime"
cargo build --locked --profile production --package demo-cxl-guest-runner \
    --bin cxl-guest-runner --target-dir "${BUILD}/cxl"

GW_P="${BUILD}/gw-polyasm/production/wasm-direct"
GW_W="${BUILD}/gw-wasmtime/production/wasm-direct"
CLIENT="${BUILD}/client/production/wasm-direct"
EP_P="${BUILD}/epipe-polyasm/production/polyasm-epipe-perf-runner"
EP_W="${BUILD}/epipe-wasmtime/production/polyasm-epipe-perf-runner"
Q6_P="${BUILD}/q6-polyasm/production/indis26-lakehouse-q6-runner"
Q6_W="${BUILD}/q6-wasmtime/production/indis26-lakehouse-q6-runner"
CXL="${BUILD}/cxl/production/cxl-guest-runner"

# --------------------------------------------------------------------------
# 4. The twelve gateway scenarios. The two gateways run in separate blocks:
#    started together they stall each other while admitting their modules and
#    neither reaches its listening socket. Each gateway needs root for the
#    io_uring setup it performs per module; unprivileged it parks forever.
#    Every PolyASM boundary below is a declared operator budget: the library
#    default sizes an optimised leaf guest and is far too small for these.
# --------------------------------------------------------------------------
RUN="${OUT}/gateway-run"
sudo -n rm -rf -- "${RUN}" 2>/dev/null || rm -rf -- "${RUN}"
mkdir -p "${RUN}"
printf '%b' 'object payload\n' >"${RUN}/object"
printf '%b' 'keep one\ndrop\nkeep two\n' >"${RUN}/log.input"
printf '%b' 'keep one\nkeep two\n' >"${RUN}/log.output"
printf '%b' '<Delete><Object><Key>second</Key></Object></Delete>' \
    >"${RUN}/delete.xml"

STEMS=(wasm_direct_scenario_log_filter_http_server
    wasm_direct_service_s3_root_get wasm_direct_service_s3_root_post
    wasm_direct_service_s3_bucket_delete wasm_direct_service_s3_bucket_get
    wasm_direct_service_s3_bucket_head wasm_direct_service_s3_bucket_put
    wasm_direct_service_s3_object_delete wasm_direct_service_s3_object_get
    wasm_direct_service_s3_object_head wasm_direct_service_s3_object_post
    wasm_direct_service_s3_object_put)
for ENGINE in polyasm wasmtime; do
    mkdir -p "${RUN}/${ENGINE}/modules" \
        "${RUN}/${ENGINE}/work/data/buckets/${S3_KEY}" \
        "${RUN}/${ENGINE}/work/data/kms" \
        "${RUN}/${ENGINE}/work/data/objects"
    printf '%b' "${S3_SECRET}" >"${RUN}/${ENGINE}/work/data/kms/${S3_KEY}"
done
for STEM in "${STEMS[@]}"; do
    cp -- "${POLY}/${STEM}.poly" "${RUN}/polyasm/modules/"
    cp -- "${WASM}/${STEM}.wasm" "${RUN}/wasmtime/modules/"
done

SCENARIOS=(
    "log-filter-http|POST|/scenario/log-filter/wasm?pattern=%5Ekeep%20|${RUN}/log.input|${RUN}/log.output|200"
    "s3-root-get|GET|/|-|-|200"
    "s3-bucket-put|PUT|/bucket|-|-|200"
    "s3-bucket-head|HEAD|/bucket|-|-|200"
    "s3-bucket-get|GET|/bucket|-|-|200"
    "s3-object-put|PUT|/bucket/object|${RUN}/object|-|200"
    "s3-object-head|HEAD|/bucket/object|-|-|200"
    "s3-object-get|GET|/bucket/object|-|${RUN}/object|200"
    "s3-object-post|POST|/bucket/second?uploads|${RUN}/object|-|200"
    "s3-object-delete|DELETE|/bucket/object|-|-|204"
    "s3-root-post|POST|/bucket?delete|${RUN}/delete.xml|-|200"
    "s3-bucket-delete|DELETE|/bucket|-|-|204"
)

GATEWAY_PID=''
GATEWAY_PORT=''
stop_gateway() {
    [ -n "${GATEWAY_PID}" ] || return 0
    sudo -n pkill -TERM -f "gateway --addr ${HOST}:${GATEWAY_PORT} " 2>/dev/null || true
    sudo -n kill -TERM "${GATEWAY_PID}" 2>/dev/null || true
    sleep 2
    sudo -n pkill -9 -f "gateway --addr ${HOST}:${GATEWAY_PORT} " 2>/dev/null || true
    sudo -n kill -9 "${GATEWAY_PID}" 2>/dev/null || true
    wait "${GATEWAY_PID}" 2>/dev/null || true
    GATEWAY_PID=''
    GATEWAY_PORT=''
}
trap stop_gateway EXIT HUP INT TERM

listening() { ss -ltn 2>/dev/null | grep -q "${HOST}:$1 "; }

# The gateway runs under `sudo`, so the shell's own job is the `sudo` wrapper
# and killing it can leave the privileged child listening. `stop_gateway`
# therefore stops the child by the port it owns before reaping the wrapper.
start_gateway() {
    local ENGINE="$1" PORT="$2" DIR="$3" WAITED=0
    GATEWAY_PORT="${PORT}"
    if [ "${ENGINE}" = polyasm ]; then
        (cd "${DIR}/work" && exec sudo -n taskset -c "${GATEWAY_CPU}" \
            "${GW_P}" gateway --addr "${HOST}:${PORT}" \
            --max-local-threads 1 --watcher-dir "${DIR}/modules" \
            --edma-kind io-uring \
            --polyasm-max-instructions-per-invocation 4000000000 \
            --polyasm-max-call-depth-per-invocation 4096 \
            --polyasm-max-poll-calls-per-request 100000000 \
            --polyasm-max-heap-alloc-calls-per-request 100000000 \
            --polyasm-max-heap-dealloc-calls-per-request 100000000 \
            --polyasm-max-input-bytes-per-request 67108864 \
            --polyasm-max-output-bytes-per-request 67108864 \
            --polyasm-object-root ./data/objects) \
            >"${RUN}/gateway-${ENGINE}.log" 2>&1 &
    else
        (cd "${DIR}/work" && exec sudo -n taskset -c "${GATEWAY_CPU}" \
            "${GW_W}" gateway --addr "${HOST}:${PORT}" \
            --max-local-threads 1 --watcher-dir "${DIR}/modules" \
            --edma-kind io-uring) \
            >"${RUN}/gateway-${ENGINE}.log" 2>&1 &
    fi
    GATEWAY_PID=$!
    while ! listening "${PORT}"; do
        kill -0 "${GATEWAY_PID}" 2>/dev/null || { GATEWAY_PID=''; return 1; }
        WAITED=$((WAITED + 1))
        [ "${WAITED}" -le 900 ] || { stop_gateway; return 1; }
        sleep 1
    done
}

one_request() {
    local ENGINE="$1" PORT="$2" SPEC="$3" ROUND="$4" PHASE="$5"
    local NAME METHOD TARGET BODY EXPECT STATUS LINE
    local -a ARGS
    IFS='|' read -r NAME METHOD TARGET BODY EXPECT STATUS <<<"${SPEC}"
    ARGS=(--addr "${HOST}:${PORT}" --method "${METHOD}" --path "${TARGET}" \
        --expected-status "${STATUS}" \
        --s3-secret-key-file "${RUN}/${ENGINE}/work/data/kms/${S3_KEY}" \
        --s3-access-key "${S3_KEY}" --s3-datetime "${S3_DATETIME}" \
        --timeout-ms 300000 --warmup 0 --samples 1)
    [ "${BODY}" = '-' ] || ARGS+=(--body "${BODY}")
    [ "${EXPECT}" = '-' ] || ARGS+=(--expected-body "${EXPECT}")
    # A refused request is recorded as a refusal and the campaign continues: a
    # scenario that fails on one engine must still appear in the results.
    if ! LINE="$(taskset -c "${CLIENT_CPU}" "${CLIENT}" bench-http "${ARGS[@]}" \
        2>>"${OUT}/raw/client-errors.txt")"; then
        printf '%s\t%s\t%s\t%s\trefused\n' "${PHASE}" "${ROUND}" "${NAME}" \
            "${ENGINE}" >>"${OUT}/raw/gateway-refusals.tsv"
        return 0
    fi
    [ "${PHASE}" = timed ] || return 0
    printf '%s\t%s\t%s\t%s\n' "${ROUND}" "${NAME}" "${ENGINE}" "${LINE}" \
        >>"${OUT}/raw/gateway-records.tsv"
}

: >"${OUT}/raw/gateway-records.tsv"
: >"${OUT}/raw/gateway-refusals.tsv"
: >"${OUT}/raw/client-errors.txt"
PORT="${PORT_BASE}"
for ENGINE in polyasm wasmtime; do
    start_gateway "${ENGINE}" "${PORT}" "${RUN}/${ENGINE}" || {
        echo "${ENGINE} gateway never listened" >&2
        PORT=$((PORT + 1))
        continue
    }
    for PHASE in warmup timed; do
        [ "${PHASE}" = warmup ] && N="${GATEWAY_WARMUP}" || N="${GATEWAY_ROUNDS}"
        for ROUND in $(seq 0 $((N - 1))); do
            for SPEC in "${SCENARIOS[@]}"; do
                one_request "${ENGINE}" "${PORT}" "${SPEC}" "${ROUND}" "${PHASE}"
            done
        done
    done
    stop_gateway
    cp -- "${RUN}/gateway-${ENGINE}.log" \
        "${OUT}/raw/gateway-${ENGINE}-stderr.txt"
    PORT=$((PORT + 1))
done
trap - EXIT HUP INT TERM

# --------------------------------------------------------------------------
# 5. `get-http`, offered to each gateway alone in its own watcher directory.
# --------------------------------------------------------------------------
GRUN="${OUT}/gethttp-run"
sudo -n rm -rf -- "${GRUN}" 2>/dev/null || rm -rf -- "${GRUN}"
mkdir -p "${GRUN}"
printf '%b' 'get payload\n' >"${GRUN}/payload"
for ENGINE in polyasm wasmtime; do
    mkdir -p "${GRUN}/${ENGINE}/modules" "${GRUN}/${ENGINE}/work/data/kms" \
        "${GRUN}/${ENGINE}/work/data/objects"
    printf '%b' "${S3_SECRET}" >"${GRUN}/${ENGINE}/work/data/kms/${S3_KEY}"
done
cp -- "${POLY}/wasm_direct_scenario_get_http_server.poly" \
    "${GRUN}/polyasm/modules/"
cp -- "${WASM}/wasm_direct_scenario_get_http_server.wasm" \
    "${GRUN}/wasmtime/modules/"
RUN_SAVE="${RUN}"; RUN="${GRUN}"
: >"${OUT}/raw/gethttp-records.tsv"
: >"${OUT}/raw/gethttp-refusals.tsv"
trap stop_gateway EXIT HUP INT TERM
PORT=$((PORT_BASE + 2))
for ENGINE in polyasm wasmtime; do
    start_gateway "${ENGINE}" "${PORT}" "${GRUN}/${ENGINE}" || {
        PORT=$((PORT + 1)); continue
    }
    SPEC="get-http|GET|/scenario/get/wasm?path=${GRUN}/payload|-|-|200"
    for PHASE in warmup timed; do
        [ "${PHASE}" = warmup ] && N="${GATEWAY_WARMUP}" || N="${GATEWAY_ROUNDS}"
        for ROUND in $(seq 0 $((N - 1))); do
            one_request "${ENGINE}" "${PORT}" "${SPEC}" "${ROUND}" "${PHASE}"
        done
    done
    stop_gateway
    PORT=$((PORT + 1))
done
trap - EXIT HUP INT TERM
mv -- "${OUT}/raw/gateway-records.tsv" "${OUT}/raw/gethttp-records.tsv.part" \
    2>/dev/null || true
RUN="${RUN_SAVE}"

# --------------------------------------------------------------------------
# 6. The ePipe scenario. The Wasmtime arm needs an ahead-of-time artifact,
#    produced here from the same `.wasm` the gateway scenarios use, so
#    Wasmtime's compilation is outside the timer as well.
# --------------------------------------------------------------------------
EPIPE="${OUT}/epipe-run"
rm -rf -- "${EPIPE}"
mkdir -p "${EPIPE}"
printf '%b' 'hello' >"${EPIPE}/input"
"${CXL}" compile-guest --guest "${WASM}/demo_epipe_guest.wasm" \
    --output "${EPIPE}/guest.cwasm" >/dev/null

one_epipe() {
    local ENGINE="$1" BIN="$2" MODULE="$3" ROUND="$4" POSITION="$5" PHASE="$6"
    local LINE PP
    rm -f -- "${EPIPE}/region"
    truncate -s "${EPIPE_SIZE}" "${EPIPE}/region"
    taskset -c "${EPIPE_PRODUCER_CPU}" "${CXL}" produce \
        --input "${EPIPE}/input" --path "${EPIPE}/region" \
        --size "${EPIPE_SIZE}" --chunk-size 512 --ring-capacity 8 \
        --pool-min-chunks 8 --timeout-ms 10000 --fold fnv \
        >"${EPIPE}/producer.log" 2>&1 &
    PP=$!
    if ! LINE="$(taskset -c "${EPIPE_CONSUMER_CPU}" "${BIN}" --capability 23 \
        --chunk-bytes 512 --expected-bytes 5 \
        --expected-fold-value "${EPIPE_FOLD_VALUE}" --fold fnv \
        --module "${MODULE}" --pool-min-chunks 8 \
        --region "${EPIPE}/region" --region-bytes "${EPIPE_SIZE}" \
        --ring-capacity 8 --timeout-ms 10000 \
        2>>"${OUT}/raw/epipe-stderr-${ENGINE}.txt")"; then
        printf '%s\t%s\t%s\trefused\n' "${PHASE}" "${ROUND}" "${ENGINE}" \
            >>"${OUT}/raw/epipe-refusals.tsv"
        wait "${PP}" 2>/dev/null || true
        return 0
    fi
    wait "${PP}" 2>/dev/null || true
    [ "${PHASE}" = timed ] || return 0
    printf 'epipe\t%s\t%s\t%s\t%s\n' "${ROUND}" "${ENGINE}" "${POSITION}" \
        "${LINE}" >>"${OUT}/raw/epipe-records.tsv"
}

: >"${OUT}/raw/epipe-records.tsv"
: >"${OUT}/raw/epipe-refusals.tsv"
: >"${OUT}/raw/epipe-stderr-polyasm.txt"
: >"${OUT}/raw/epipe-stderr-wasmtime.txt"
for ROUND in $(seq 0 $((EPIPE_WARMUP - 1))); do
    one_epipe polyasm "${EP_P}" "${POLY}/demo_epipe_guest.poly" \
        "${ROUND}" first warmup
    one_epipe wasmtime "${EP_W}" "${EPIPE}/guest.cwasm" \
        "${ROUND}" second warmup
done
for ROUND in $(seq 0 $((EPIPE_ROUNDS - 1))); do
    if [ $((ROUND % 2)) -eq 0 ]; then
        one_epipe polyasm "${EP_P}" "${POLY}/demo_epipe_guest.poly" \
            "${ROUND}" first timed
        one_epipe wasmtime "${EP_W}" "${EPIPE}/guest.cwasm" \
            "${ROUND}" second timed
    else
        one_epipe wasmtime "${EP_W}" "${EPIPE}/guest.cwasm" \
            "${ROUND}" first timed
        one_epipe polyasm "${EP_P}" "${POLY}/demo_epipe_guest.poly" \
            "${ROUND}" second timed
    fi
done

# --------------------------------------------------------------------------
# 7. The lakehouse scenario, on both engines. The path list is newline
#    separated: the runner and the guest both split it on newlines, and a
#    space-joined list is rejected before either engine is reached.
# --------------------------------------------------------------------------
Q6_PATHS="$(find "${Q6_DATASET}" -maxdepth 1 -type f -name '*.parquet' | sort)"
{
    echo "### lakehouse-q6, Wasmtime arm"
    taskset -c "${Q6_CPU}" "${Q6_W}" --kind wasmtime \
        --module "${WASM}/indis26_lakehouse_q6_guest.wasm" \
        --path "${Q6_PATHS}" --depth "${Q6_DEPTH}" --warmup 0 --samples 1 \
        --expected-result "${Q6_EXPECTED}" --edma-kind io-uring \
        --io-uring-capacity 1024 2>&1
    echo "wasmtime-arm-exit=$?"
    echo
    echo "### lakehouse-q6, PolyASM arm"
    taskset -c "${Q6_CPU}" "${Q6_P}" --kind polyasm \
        --module "${POLY}/indis26_lakehouse_q6_guest.poly" \
        --path "${Q6_PATHS}" --depth "${Q6_DEPTH}" --warmup 0 --samples 1 \
        --expected-result "${Q6_EXPECTED}" --edma-kind io-uring \
        --io-uring-capacity 1024 2>&1
    echo "polyasm-arm-exit=$?"
} >"${OUT}/raw/q6-refusal.txt" 2>&1

# --------------------------------------------------------------------------
# 8. `polyasm_cargo_example`: whether a WebAssembly counterpart exists at all.
# --------------------------------------------------------------------------
{
    echo "### polyasm_cargo_example, WebAssembly counterpart, production profile"
    CARGO_TARGET_DIR="${BUILD}/example-wasm" cargo build --locked \
        --profile production --target wasm32-unknown-unknown \
        --package polyasm-cargo-example 2>&1 | head -30
    echo
    echo "### polyasm_cargo_example, PolyASM target, production profile"
    CARGO_TARGET_DIR="${BUILD}/example-poly" \
        cargo "+${POLYASM_TOOLCHAIN}" build --locked --profile production \
        --target polyasm-unknown-unknown \
        --package polyasm-cargo-example 2>&1 | tail -5
} >"${OUT}/raw/example-refusal.txt" 2>&1

# --------------------------------------------------------------------------
# 9. Processed tables. Nothing is measured here; every value is re-derived
#    from the raw records above.
# --------------------------------------------------------------------------
python3 - "${OUT}" <<'PYTHON'
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
raw, processed = out / "raw", out / "processed"
processed.mkdir(parents=True, exist_ok=True)


def fields(text):
    return dict(part.split("=", 1) for part in text.split() if "=" in part)


samples = []

path = raw / "gateway-records.tsv"
if path.is_file():
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        rnd, scenario, engine, rest = line.split("\t", 3)
        record = fields(rest)
        elapsed = [int(v) for v in record["raw_ns"].split(",")]
        assert len(elapsed) == 1, "one measured request per invocation"
        samples.append((
            scenario, int(rnd), engine, elapsed[0],
            f"status={record['status']};bytes={record['response_bytes']}",
        ))

path = raw / "epipe-records.tsv"
if path.is_file():
    for line in path.read_text().splitlines():
        if not line.strip():
            continue
        _, rnd, engine, _position, rest = line.split("\t", 4)
        record = fields(rest)
        samples.append((
            "epipe-consume", int(rnd), engine, int(record["elapsed_ns"]),
            f"bytes={record['observed_bytes']};fold={record['fold_value']}",
        ))

with (processed / "samples.csv").open("w") as handle:
    handle.write("scenario,round,engine,elapsed_ns,oracle\n")
    for row in sorted(samples):
        handle.write("%s,%d,%s,%d,%s\n" % row)

held = {}
for scenario, rnd, engine, elapsed, _ in samples:
    held.setdefault((scenario, engine), {})[rnd] = elapsed

pairs, summary = [], []
for scenario in sorted({row[0] for row in samples}):
    left = held.get((scenario, "polyasm"), {})
    right = held.get((scenario, "wasmtime"), {})
    rounds = sorted(set(left) & set(right))
    if not rounds:
        continue
    p = [left[r] for r in rounds]
    w = [right[r] for r in rounds]
    ratios = [left[r] / right[r] for r in rounds]
    for r in rounds:
        pairs.append((
            scenario, r, left[r], right[r], left[r] - right[r],
            left[r] / right[r],
        ))
    summary.append((
        scenario, len(rounds),
        min(p), statistics.median(p), max(p),
        statistics.fmean(p), statistics.stdev(p),
        min(w), statistics.median(w), max(w),
        statistics.fmean(w), statistics.stdev(w),
        statistics.median(p) / statistics.median(w),
        statistics.median(ratios), min(ratios), max(ratios),
        sum(1 for r in rounds if left[r] <= right[r]),
    ))

with (processed / "paired-deltas.csv").open("w") as handle:
    handle.write("scenario,round,polyasm_ns,wasmtime_ns,delta_ns,ratio\n")
    for row in sorted(pairs):
        handle.write("%s,%d,%d,%d,%d,%.6f\n" % row)

with (processed / "scenario-summary.csv").open("w") as handle:
    handle.write(
        "scenario,pairs,polyasm_min_ns,polyasm_median_ns,polyasm_max_ns,"
        "polyasm_mean_ns,polyasm_stdev_ns,wasmtime_min_ns,"
        "wasmtime_median_ns,wasmtime_max_ns,wasmtime_mean_ns,"
        "wasmtime_stdev_ns,median_ratio,paired_ratio_median,"
        "paired_ratio_min,paired_ratio_max,pairs_polyasm_not_slower\n"
    )
    for row in summary:
        handle.write(
            "%s,%d,%d,%.1f,%d,%.1f,%.1f,%d,%.1f,%d,%.1f,%.1f,"
            "%.4f,%.4f,%.4f,%.4f,%d\n" % row
        )

width = max(len(row[0]) for row in summary)
print(
    f"{'scenario'.ljust(width)}  pairs  polyasm_med  wasmtime_med    ratio"
    "  not-slower"
)
for row in summary:
    print(
        f"{row[0].ljust(width)}  {row[1]:5d}  {row[3]:11.0f}  "
        f"{row[8]:12.0f}  {row[12]:9.2f}  {row[16]}/{row[1]}"
    )
PYTHON

kill "${SAMPLER_PID}" 2>/dev/null || true
trap - EXIT
echo "wrote ${OUT}"
```

## Expected output shape

One line per completed client invocation in `data/raw/gateway-records.tsv`:

```text
<round>\t<scenario>\t<engine>\tevidence_cell=- method=<M> path=<target> \
  body_bytes=<n> body_chunk_bytes=0 chunk_header_byte_delay_ms=0 \
  warmup=0 samples=1 status=<code> response_bytes=<n> raw_ns=<n> \
  median_ns=<n> min_ns=<n> max_ns=<n>
```

one line per refused client invocation in `data/raw/gateway-refusals.tsv`:

```text
<phase>\t<round>\t<scenario>\t<engine>\trefused
```

one line per ePipe consumer run in `data/raw/epipe-records.tsv`:

```text
epipe\t<round>\t<engine>\t<first|second>\tEPIPE_PERF_RESULT v=1 \
  engine=<engine> boundary=<...> timing_schema=dynstat-trial-v1 \
  clock=CLOCK_MONOTONIC_RAW start_ns=<n> stop_ns=<n> elapsed_ns=<n> \
  run_tag=<n> observed_bytes=5 fold=fnv fold_value=<n> \
  backend_regions=<n> backend_verified=<0|1> terminal=success
```

and one line per admitted PolyASM guest module in
`data/raw/gateway-polyasm-stderr.txt`, naming the lane the plan selected and
the engine that actually ran every region:

```text
POLYASM_WORK_EXECUTION workload=<w> module=<m>.poly work_id=<n> \
  receipts=<lane>:<target>:<engine>:<block>:...  schema=selected-plan-v7 \
  integrity=verified ... plan_optimal=true \
  selected_lane_wasm_completed=<n> selected_lane_native_completed=<n> \
  actual_engine_polyasm_machine_completed=<n> \
  actual_engine_internal_wasm_completed=<n> \
  actual_engine_native_completed=<n> ...
```

**A timing is never recorded for an unverified response.** The client exits
non-zero if the status differs from `--expected-status` or the body from
`--expected-body`, and the harness records a refusal instead of a number. The
ePipe runner refuses to print a timing unless the observed byte count and the
fold value match. The PolyASM gateway refuses to publish a record for a request
that did not run on its committed optimal plan.
