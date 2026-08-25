# Wasm module replacement — same guest, two engines

Three unchanged Wasm workloads are each built for two targets and executed
through two single-engine hosts — one running the PolyASM engine, one running
Wasmtime — in both engine orders, with an independent output oracle checked on
every execution and paired `CLOCK_MONOTONIC_RAW` samples recorded.

The question: can an unchanged guest be served by a different engine beneath
it, producing byte-identical output, and how do the two engines compare when
each is measured in both first and second position?

| Workload | Host | Oracle |
| --- | --- | --- |
| `hello-world` | a one-engine runner, two work kinds | the work kind's fixed `u32` result |
| `wasm-direct-scenario-get-http-server` | a one-engine HTTP gateway | the requested object's bytes |
| `wasm-direct-scenario-log-filter-http-server` | a one-engine HTTP gateway | the filtered log bytes |

> ## Status of this directory
>
> **No run of this campaign is recorded here.** No measurement exists in this
> directory. [`RESULTS.md`](RESULTS.md) contains no numbers, and
> [`ANALYSIS.md`](ANALYSIS.md) explains what is and is not knowable without
> them.
>
> The harness is present and complete, and the reproduction command below is
> exact.

## What is measured

Entry point: `hack/polyasm/bench-module-replacement.sh`, which drives
`hack/polyasm/wasm_replacement_campaign.py` twice (a preflight and the
campaign proper) and `hack/polyasm/wasm_replacement_route_only.py` in between.

### Sampling shape

Fixed as constants in the campaign source:

| Constant | Value |
| --- | ---: |
| `WARMUP` | 2 |
| `SAMPLES` | 9 |
| engines | `polyasm`, `wasmtime` |
| orders | `(polyasm, wasmtime)` and `(wasmtime, polyasm)` |
| `hello-world` work kinds | `bench-empty` → oracle `3072382659`; `foo` → oracle `3010742253` |
| gateway workloads | `get-http`, `log-filter-http` |

The campaign report must carry exactly **72 pairs** and **144 rows** —
2 hello work kinds × 2 orders × 9 trials, plus 2 gateway workloads × 2 orders ×
9 trials, each pair contributing one row per engine.

### Row shape

Every row is an object with exactly these seven keys:

```text
elapsed_ns  engine  pair_id  position  start_ns  stop_ns  workload
```

`elapsed_ns` must be a positive integer, `engine` must be one of the two
engines, and `pair_id` must be drawn from the exact expected set
`hello-<work>-<engine>-first-measured-<NN>` and
`<workload>-<engine>-first-<NN>`.

### The route-only authority

Between the preflight and the campaign, `wasm_replacement_route_only.py` runs
one fail-closed check on the PolyASM log-filter route: it pins the source and
dependency closures, requires the gateway to be idle (at most one main tick per
5-second interval over three intervals, under 1 % process CPU), requires the
response to be exactly 20 bytes, requires three intervals with `syscr == 0`,
and requires the report to be canonical JSON under schema
`wasm-replacement-route-only-v1`. Its evidence directory and report are
preserved separately from the campaign's.

## Preconditions

| Precondition | Detail |
| --- | --- |
| **`sudo -n`** | The campaign's runtime prefix is `/usr/bin/sudo -n --`. Passwordless `sudo` is required; the campaign will not prompt. |
| **Controller UID 1001** | The campaign asserts a specific controller UID. |
| **The bootstrapped PolyASM toolchain** | `rustc +polyasm-stage1 --print sysroot` must resolve, and the campaign derives a compiler epoch from that sysroot's canonical, non-symlinked contents. |
| **`wasm32-unknown-unknown` target** | The three guests are also built for Wasm. |
| **eBPF program types** | The campaign inspects `socket_filter` and `xdp` program types. |
| **`/usr/bin/kill`** | Used directly for process-group cleanup. |
| **Exactly the three named packages, in order** | The script rejects any other package set with exit 1, and any argument count other than 4 with exit 64. |
| **The `production` profile** | The first argument to the campaign script is the Cargo profile, and it must be `production` — that is the profile every host and guest binary behind a number in this directory is built with. It inherits `release` and adds `lto = "fat"`, `strip = true` and `debug = false`. The script maps `dev`/`test` to the `debug` directory and `bench` to `release`, and otherwise uses the profile name as the directory name, so passing any other value silently measures a differently built binary. |
| **Disk** | Six separate target directories are used — one per engine per host — plus a guest target directory keyed by the compiler epoch. |

The harness reads no `POLYASM_VALIDATE_*` environment variable; all inputs are
the profile argument, the fixed package list, and paths the script derives
itself.

## Reproduction script

```bash
#!/usr/bin/env bash
# Run the Wasm module-replacement campaign. The package list is fixed: the
# script rejects any other set. PROFILE selects the Cargo profile; the campaign
# maps dev/test -> debug and bench -> release, otherwise uses the name as the
# directory.
set -euo pipefail

# Passwordless sudo is mandatory; fail early rather than mid-campaign.
/usr/bin/sudo -n true

./hack/polyasm/bench-module-replacement.sh production \
    hello-world \
    wasm-direct-scenario-get-http-server \
    wasm-direct-scenario-log-filter-http-server

# On success the script prints the two report paths. Copy them out before the
# next run overwrites the target directory.
TARGET="$(pwd)/target/bench-module-replacement"
OUT="${OUT:-/tmp/module-replacement-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"
cp "${TARGET}/wasm-replacement-report.json" "${OUT}/raw/"
cp -r "${TARGET}"/route-only-evidence* "${OUT}/raw/" 2>/dev/null || true

# Processed tables: per (workload, engine, order) median and the paired
# per-trial delta. Medians are re-derived from the rows, never copied from a
# summary field.
python3 - "${OUT}" <<'PYTHON'
import json
import statistics
import sys
from pathlib import Path

out = Path(sys.argv[1])
report = json.loads((out / "raw" / "wasm-replacement-report.json").read_text())
rows = report["rows"]

with (out / "processed" / "replacement-rows.csv").open("w") as handle:
    handle.write("pair_id,workload,engine,position,start_ns,stop_ns,elapsed_ns\n")
    for row in rows:
        handle.write(f"{row['pair_id']},{row['workload']},{row['engine']},"
                     f"{row['position']},{row['start_ns']},{row['stop_ns']},"
                     f"{row['elapsed_ns']}\n")

cells = {}
for row in rows:
    order = row["pair_id"].rsplit("-", 1)[0]
    cells.setdefault((row["workload"], order, row["engine"]), []).append(
        row["elapsed_ns"])
with (out / "processed" / "replacement-cells.csv").open("w") as handle:
    handle.write("workload,order,engine,samples,min_ns,median_ns,max_ns\n")
    for (workload, order, engine), values in sorted(cells.items()):
        handle.write(f"{workload},{order},{engine},{len(values)},"
                     f"{min(values)},{int(statistics.median(values))},"
                     f"{max(values)}\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

On success the script prints, last:

```text
Wasm replacement route-only report verified: <path>
Wasm replacement campaign passed: <target>/wasm-replacement-report.json
```

The campaign report is a JSON object with exactly five keys:

```text
pairs     72
rows      144 objects, each with exactly the seven keys listed above
runtime   the runtime identity the campaign binds
schema    "wasm-replacement-campaign-v2"
summary   the campaign's own per-cell summary
```

Any of the following raises rather than degrades: a duplicate key anywhere in
the report, a key set other than the five above, a schema string other than
`wasm-replacement-campaign-v2`, a pair count other than 72, a row count other
than 144, a row key set other than the seven, a non-positive `elapsed_ns`, a
`pair_id` outside the expected set, an oracle mismatch on any execution, or a
route-only report that is not canonical JSON.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| — | — | there is no `data/` directory: no run is recorded, so there is nothing to store |

A completed run would populate `data/raw/` with `wasm-replacement-report.json`
and the route-only evidence tree exactly as produced, and `data/processed/`
with the two CSVs the script above derives.
