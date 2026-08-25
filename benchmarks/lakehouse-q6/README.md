# Lakehouse Q6 — TPC-H query 6 over Parquet, two engines

The unchanged lakehouse Q6 guest module scans 50 TPC-H SF100 `lineitem`
Parquet files and computes the query-6 revenue sum. The same guest source is
built once and executed by two single-engine runners — one PolyASM, one
Wasmtime — over the identical file set, and every timed invocation must return
the identical integer result.

The metric is **nanoseconds per timed invocation**, reported by the runner as
min / median / mean / p95 / max over its sample set.

The independently known result oracle for this dataset is
`123304268884637`.

> ## Status of this directory
>
> **No measurement is recorded here.** [`RESULTS.md`](RESULTS.md) contains no
> numbers.
>
> A run *was attempted* on 2026-08-25 and **failed**: the guest trapped during
> bootstrap execution and the runner exited without timing anything. The
> complete transcript and the exact build and invocation are recorded in
> `data/raw/ATTEMPT.txt` and
> `data/raw/attempt-2026-08-25-polyasm.stderr.txt`. See
> [`ANALYSIS.md`](ANALYSIS.md) for what that failure does and does not mean.
>
> The harness is present and complete. The reproduction commands below build
> the guest and both runners with `--profile bench`; the failed attempt
> used a **dev**-profile guest with the same two production runners, and
> `data/raw/ATTEMPT.txt` records that exactly as it happened. The
> production-profile guest build was verified to succeed on 2026-08-25, but
> the campaign was not re-attempted, so no run of the commands below to
> completion is recorded here.

## What is measured

Harness: `contrib/indis26-lakehouse-q6/runner`, a single binary that selects
exactly one engine at compile time. The crate has a `compile_error!` that fires
if both `polyasm` and `wasmtime` features are enabled or if neither is, so the
two engines are genuinely separate binaries with separate dependency closures
rather than one binary with a runtime switch.

The runner:

1. loads and compiles the guest module (untimed);
2. performs `--warmup` untimed invocations;
3. performs `--samples` timed invocations;
4. requires **every** result to match the first result and `--expected-result`
   exactly;
5. prints the result and the sample statistics.

The PolyASM side additionally binds an execution identity and prints a
`POLYASM_WORK_EXECUTION workload=q6 <selected>` line naming the lane actually
selected, plus `POLYASM_WORK_TRAP` or `POLYASM_WORK_REJECT` lines if the guest
traps or a stage rejects.

### Guest budget

The PolyASM runner grants the Q6 guest a fixed per-role-call budget. It was
chosen for a dev-profile guest carrying `arrow` and `parquet`, in which one
`Poll` decodes a whole column chunk through uninlined code; a
`production`-profile guest of the same source inlines more, so the budget is
generous rather than tight for it:

| Limit | Value |
| --- | ---: |
| `call_depth` | 4 096 |
| `fuel` | 100 000 000 |

## Preconditions

| Precondition | Detail |
| --- | --- |
| **Dataset** | A directory holding exactly 50 files matching `*.parquet` — TPC-H SF100 `lineitem`. The recorded oracle `123304268884637` belongs to that scale factor; a different scale factor needs a recomputed oracle. |
| **Module filename** | The PolyASM runner rejects any module whose file name is not exactly `indis26_lakehouse_q6_guest.poly`. |
| **Bootstrapped toolchain** | The guest is built with `+polyasm-stage1` for the `polyasm-unknown-unknown` target. |
| **The `production` profile** | Both single-engine runners and the guest module are built with `--profile bench`, which inherits `release` and adds `lto = "fat"`, `strip = true` and `debug = false`. On 2026-08-25 the guest built cleanly at that profile in 1 m 23 s, producing a 40 885 213-byte `indis26_lakehouse_q6_guest.poly`. **The attempt recorded in `data/raw/ATTEMPT.txt` predates this and used a dev-profile guest**; the commands below are the production form and have not themselves been run to completion. |
| **io_uring** | The default eDMA kind is `io-uring`; the runner's queue capacity is a runtime argument. |
| **Disk and page cache** | 50 SF100 `lineitem` Parquet files. The first invocation reads cold unless warmups are used. |

### Configuration this benchmark accepts

The runner takes command-line arguments only. If you drive it from a shell
that already exports these names, these are the values and their meanings:

| Name | Default | Meaning |
| --- | --- | --- |
| `POLYASM_VALIDATE_Q6_ROOT` | `/opt/datasets/indis26/data/lineitem` | directory holding the Parquet files |
| `POLYASM_VALIDATE_Q6_GLOB` | `*.parquet` | file pattern within that directory |
| `POLYASM_VALIDATE_Q6_FILE_COUNT` | `50` | exact number of matching files required |
| `POLYASM_VALIDATE_Q6_EXPECTED` | `123304268884637` | the query-6 result oracle for that dataset |
| `POLYASM_VALIDATE_Q6_DEPTH` | `8` | `--depth`, constrained to 1..=8 |
| `POLYASM_VALIDATE_Q6_WARMUP` | `2` | untimed invocations after compilation |
| `POLYASM_VALIDATE_Q6_SAMPLES` | `5` | timed invocations |
| `POLYASM_VALIDATE_Q6_URING_CAPACITY` | `1024` | io_uring queue capacity |
| `POLYASM_VALIDATE_EDMA_KIND` | `io-uring` | eDMA backend |

## Reproduction script

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Builds the guest and both engine runners, runs the
# forward and reverse engine orders, and writes raw stdout + processed CSV.
set -euo pipefail

OUT="${OUT:-/tmp/lakehouse-q6-$(date +%Y%m%dT%H%M%S)}"
Q6_ROOT="${Q6_ROOT:-/opt/datasets/indis26/data/lineitem}"
Q6_GLOB="${Q6_GLOB:-*.parquet}"
Q6_FILE_COUNT="${Q6_FILE_COUNT:-50}"
Q6_EXPECTED="${Q6_EXPECTED:-123304268884637}"
Q6_DEPTH="${Q6_DEPTH:-8}"
Q6_WARMUP="${Q6_WARMUP:-2}"
Q6_SAMPLES="${Q6_SAMPLES:-5}"
Q6_URING_CAPACITY="${Q6_URING_CAPACITY:-1024}"
EDMA_KIND="${EDMA_KIND:-io-uring}"
mkdir -p "${OUT}/raw" "${OUT}/processed" "${OUT}/guest"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc +nightly -V)"
    echo "dataset             ${Q6_ROOT}"
    echo "dataset-files       $(find "${Q6_ROOT}" -maxdepth 1 -type f -name "${Q6_GLOB}" | wc -l)"
    echo "dataset-bytes       $(du -sb "${Q6_ROOT}" | cut -f1)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

# The file set must be exactly the declared size, sorted, and passed as one
# newline-separated argument.
mapfile -t Q6_FILES < <(find "${Q6_ROOT}" -maxdepth 1 -type f -name "${Q6_GLOB}" | sort)
test "${#Q6_FILES[@]}" = "${Q6_FILE_COUNT}"
Q6_PATHS="$(printf '%s\n' "${Q6_FILES[@]}")"

# 1. The guest, built once for the PolyASM target with the bootstrapped
#    toolchain, at --profile bench like both runners below. Its file name
#    is load-bearing: the runner rejects any other.
CARGO_TARGET_DIR="${OUT}/guest" cargo +polyasm-stage1 build --locked \
    --profile bench \
    --target polyasm-unknown-unknown -p indis26-lakehouse-q6-guest
GUEST="${OUT}/guest/polyasm-unknown-unknown/release/indis26_lakehouse_q6_guest.poly"

# 2. The two single-engine runners. Each has its own dependency closure; the
#    crate refuses to build with both engines or neither.
cargo build --locked --profile bench \
    -p indis26-lakehouse-q6-runner --no-default-features --features polyasm
TARGET="$(cargo metadata --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
cp "${TARGET}/release/indis26-lakehouse-q6-runner" "${OUT}/runner-polyasm"
cargo build --locked --profile bench \
    -p indis26-lakehouse-q6-runner --no-default-features --features wasmtime
cp "${TARGET}/release/indis26-lakehouse-q6-runner" "${OUT}/runner-wasmtime"

# 3. Both engine orders on the same CPU, same file set, same oracle.
run_engine() {
    local KIND="$1" LABEL="$2"
    taskset -c 0 "${OUT}/runner-${KIND}" \
        --kind "${KIND}" \
        --module "${GUEST}" \
        --path "${Q6_PATHS}" \
        --depth "${Q6_DEPTH}" \
        --warmup "${Q6_WARMUP}" \
        --samples "${Q6_SAMPLES}" \
        --expected-result "${Q6_EXPECTED}" \
        --edma-kind "${EDMA_KIND}" \
        --io-uring-capacity "${Q6_URING_CAPACITY}" \
        > "${OUT}/raw/${LABEL}.txt" 2> "${OUT}/raw/${LABEL}.stderr.txt"
    echo "--- ${LABEL} ---"
    cat "${OUT}/raw/${LABEL}.txt"
}

run_engine polyasm  forward-1-polyasm
run_engine wasmtime forward-2-wasmtime
run_engine wasmtime reverse-1-wasmtime
run_engine polyasm  reverse-2-polyasm

# 4. Processed table.
python3 - "${OUT}" <<'PYTHON'
import re
import sys
from pathlib import Path

out = Path(sys.argv[1])
fields = ("warmup", "samples", "min_ns", "median_ns", "mean_ns",
          "p95_ns", "max_ns")
with (out / "processed" / "q6-samples.csv").open("w") as handle:
    handle.write("label,order,engine,result," + ",".join(fields) + "\n")
    for path in sorted((out / "raw").glob("*-*.txt")):
        if path.name.endswith(".stderr.txt"):
            continue
        text = path.read_text()
        result = re.search(r"^result=(-?\d+)$", text, re.M)
        stats = dict(re.findall(r"(\w+)=(\d+)", text.splitlines()[-1]))
        order, _, engine = path.stem.partition("-")
        handle.write(f"{path.stem},{order},{engine.split('-')[-1]},"
                     f"{result.group(1) if result else ''},"
                     + ",".join(stats.get(f, "") for f in fields) + "\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

With `--warmup 0 --samples 1` the runner prints only the scalar result, so it
can be used as an oracle. With any other shape it prints two lines:

```text
result=123304268884637
warmup=2 samples=5 min_ns=<n> median_ns=<n> mean_ns=<n> p95_ns=<n> max_ns=<n>
```

The PolyASM runner also writes to stderr one line per run naming the selected
execution:

```text
POLYASM_WORK_EXECUTION workload=q6 <selected>
```

The process exits non-zero if any timed result differs from the first result
or from `--expected-result`, if the module file name is not
`indis26_lakehouse_q6_guest.poly`, if `--depth` is outside 1..=8, if
`--samples` is below 1, or if the guest traps — in which case stderr carries
`POLYASM_WORK_TRAP workload=q6 trap=<trap>` or
`POLYASM_WORK_REJECT workload=q6 stage=<stage>`.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/ATTEMPT.txt` | raw provenance | the failed attempt of 2026-08-25: host, builds, dataset, exact arguments, outcome |
| `data/raw/attempt-2026-08-25-polyasm.stderr.txt` | raw, exactly as produced | the runner's complete stderr from that attempt; stdout was empty |
| `data/processed/` | — | absent; there is nothing to process |

A completed run would add to `data/raw/` the four runner transcripts and their
stderr exactly as produced, plus an environment record, and would populate
`data/processed/` with the CSV the script above derives.
