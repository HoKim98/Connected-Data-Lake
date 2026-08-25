# S3 object-store throughput — gateway versus MinIO

A load-generator benchmark. `warp` drives GET and PUT against an S3 endpoint at
fixed concurrency for a fixed duration, across a seven-point object-size sweep,
alternating between two object stores on the same host: MinIO, and the
repository's own gateway. The metric is whatever `warp --full --json` reports —
operations per second and throughput, per size and per operation.

> ## Status of this directory
>
> **No run is recorded here.** No measurement exists in this directory.
> [`RESULTS.md`](RESULTS.md) contains no numbers, and
> [`ANALYSIS.md`](ANALYSIS.md) explains what is and is not knowable without
> them.
>
> The harness is present and its entry point is a single script.

## What is measured

Entry point: `hack/benchmark.sh`.

For each cell it starts the named object store, cleans the bucket, `sync`s,
runs `warp` under `numactl -N 0`, writes the JSON result, sleeps, cleans the
bucket again and stops the store. Store lifecycle is therefore *inside* the
loop: every cell gets a freshly started store and a freshly emptied bucket.

### Matrix

| Dimension | Values |
| --- | --- |
| operation | `get`, `put` |
| object store | `minio`, `cdl` |
| object size (bytes) | 4 096, 16 384, 65 536, 262 144, 1 048 576, 4 194 304, 16 777 216 |
| concurrency | 20 |
| duration | 60 s per cell |
| objects | 2 500 |
| object generator | `random` |
| epochs | 100 |

That is 2 operations × 2 stores × 7 sizes = **28 cells per epoch**, and the
script runs 100 epochs, each into its own timestamped directory. It prints its
own estimate of total wall time before starting; at 60 s per cell plus sleeps,
one epoch is well over half an hour and the full 100 epochs is measured in
days.

A `stat` arm exists in the script but is commented out, as are the wider
concurrency and size sweeps.

### `warp` invocation

Fixed flags, from the script:

```text
--insecure --host <ip>:9000 --access-key <key> --secret-key <secret>
--region <region> --bucket <bucket> --noclear --concurrent 20
--duration 60s --obj.generator random --disable-multipart --full --json
```

`--objects` is added for `get` and `stat`; `--obj.size` for `get` and `put`.
InfluxDB export is present but commented out.

## Preconditions

| Precondition | Detail |
| --- | --- |
| the built artifacts | `hack/benchmark.sh` executes `target/experiments/wasm-direct`; it does not build it. Produce it first with `just build-benchmark-artifacts-s3-services`, which builds the gateway host binary, `dynstat`, and every `services/s3/*` guest module for `wasm32-unknown-unknown` — all of them through one recipe that passes `--profile production` and `--artifact-dir ./target/experiments`. Host and guest are therefore both `production`-profile builds: `release` plus `lto = "fat"`, `strip = true` and `debug = false`. A gateway binary left in `target/experiments` by some other build would be used silently, so rebuild it rather than assuming. |
| `warp` | the load generator, on `PATH` |
| `s3cmd` | used for bucket creation and cleanup |
| `jq` | the matrix is generated and parsed with it |
| `numactl` | every `warp` invocation is pinned with `numactl -N 0` |
| `minio` | one of the two stores under test |
| the repository gateway | the other store; the script kills `wasm-direct` processes between cells |
| a routable default interface | the host address is derived from `ip route show` and the default route's interface address, port 9000 |
| `killall` | used to stop both stores between cells |

The script deletes `./data/objects` between cells as part of its store reset.

### Configuration this benchmark accepts

| Name | Default | Meaning |
| --- | --- | --- |
| `AWS_ACCESS_KEY_ID` | `admin` | S3 access key presented to both stores |
| `AWS_SECRET_ACCESS_KEY` | `password` | S3 secret key |
| `AWS_REGION` | `us-east-1` | S3 region |
| `BENCHMARK_BUCKET` | `warp-benchmark-bucket` | bucket name created and cleaned per cell |
| `BENCHMARK_PREFIX` | empty | command prefix inserted before `numactl` |
| `INFLUXDB3_AUTH_TOKEN` | empty | only used by the commented-out InfluxDB export |
| `INFLUXDB3_BUCKET` | `benchmark-test` | as above |

Internal constants, not environment-overridable: benchmark port 9000, InfluxDB
port 8181, 3-second inter-step sleep, 30-second overhead allowance.

## Reproduction script

```bash
#!/usr/bin/env bash
# Run the S3 object-store benchmark.
#
# BEFORE STARTING, read these two:
#
#  1. The script runs 100 epochs of 28 cells at 60 s each. That is days of
#     wall time. Edit `epochs` in hack/benchmark.sh to something small first,
#     or expect to interrupt it.
#  2. It writes results to ./benchmark/s3/<timestamp>/ inside the repository,
#     and it kills every `minio` and `wasm-direct` process on the host between
#     cells. Do not run it on a machine serving anything you care about.
set -euo pipefail

for tool in warp s3cmd jq numactl minio killall just; do
    command -v "${tool}" >/dev/null || { echo "missing: ${tool}" >&2; exit 1; }
done

# The gateway host binary and every S3 guest module, all at --profile
# production. hack/benchmark.sh runs target/experiments/wasm-direct but never
# builds it, so this step is not optional.
just build-benchmark-artifacts-s3-services
test -x ./target/experiments/wasm-direct

export AWS_ACCESS_KEY_ID="${AWS_ACCESS_KEY_ID:-admin}"
export AWS_SECRET_ACCESS_KEY="${AWS_SECRET_ACCESS_KEY:-password}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
export BENCHMARK_BUCKET="${BENCHMARK_BUCKET:-warp-benchmark-bucket}"

OUT="${OUT:-/tmp/s3-object-store-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"
{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "warp                $(warp --version 2>&1 | head -1)"
    echo "minio               $(minio --version 2>&1 | head -1)"
    echo "numa                $(numactl -H | head -1)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

./hack/benchmark.sh 2>&1 | tee "${OUT}/raw/transcript.txt"

# Results land inside the repository, one directory per epoch. Copy them out.
cp -r ./benchmark/s3/* "${OUT}/raw/"

# Processed table: one row per warp JSON result file, keyed by the store,
# operation, duration, concurrency and size encoded in its filename.
python3 - "${OUT}" <<'PYTHON'
import json
import re
import sys
from pathlib import Path

out = Path(sys.argv[1])
pattern = re.compile(
    r"^(?P<store>[^-]+)-(?P<kind>get|put|stat)-d(?P<duration>\d+)"
    r"-c(?P<concurrent>\d+)(?:-s(?P<size>\d+))?\.json$")
with (out / "processed" / "s3-cells.csv").open("w") as handle:
    handle.write("epoch,store,operation,duration_s,concurrent,object_bytes,"
                 "source_file\n")
    for path in sorted((out / "raw").rglob("*.json")):
        match = pattern.match(path.name)
        if match is None:
            continue
        json.loads(path.read_text())      # reject a truncated result outright
        handle.write(f"{path.parent.name},{match['store']},{match['kind']},"
                     f"{match['duration']},{match['concurrent']},"
                     f"{match['size'] or ''},{path.name}\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

Per cell, one `warp --full --json` document at

```text
./benchmark/s3/<utc-timestamp>/<store>-<kind>-d<duration>-c<concurrent>[-s<size>].json
```

for example `cdl-get-d60-c20-s262144.json`. The `-s<size>` component is
present for `get` and `put` and absent for `stat`.

Note that `./benchmark/` inside the repository is excluded from version
control by a pattern that does not cover this `benchmarks/` directory, so
results written there stay untracked; the script above copies them out.

The script prints each cell's parameter document through `jq`, then the exact
`warp` command line it is about to run, before running it.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| — | — | there is no `data/` directory: no run is recorded, so there is nothing to store |

A completed run would populate `data/raw/` with the per-epoch directories of
`warp` JSON documents exactly as produced, plus the transcript and an
environment record, and `data/processed/` with tables derived from those
documents.
