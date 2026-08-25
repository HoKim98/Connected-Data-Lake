# ePipe campaign drivers — primary, auxiliary, capability

Three standalone Rust campaign drivers for the shared-region ePipe transport.
Each owns its own scheduling, process supervision, integrity hashing, CSV
emission and inference; none evaluates a shell command and none delegates
analysis to an external analysis program.

| Driver | Source | What it produces |
| --- | --- | --- |
| primary | `contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs` | the five-arm transport comparison, as four CSVs |
| auxiliary | `contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs` | the profile, futex, size and geometry phases |
| capability | `contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs` | one positive and thirteen typed negative capability cases |

The primary driver's five arms are `guest`, `host`, `window`, `pipe`, `tcp`;
its two folds are FNV and CRC32C. Its output CSVs are
`epipe_primary_trials.csv`, `epipe_primary_ratios.csv`,
`epipe_primary_summary.csv` and `epipe_primary_schedule.csv`.

The trial CSV header, verbatim from the driver, defines the unit of every
measurement:

```text
session,trial,warmup,fold,rotation,position,arm,timing_schema,timing_clock,
timing_boundary,timing_status,start_ns,stop_ns,elapsed_ns,seconds_derived,
bytes,status,rc,outer_trial,signal,oracle,expected_fold,
buffer_requested_bytes,buffer_effective_bytes,log,run_tag
```

Elapsed time is nanoseconds; the clock and boundary are carried per row rather
than assumed.

> ## Status of this directory
>
> **No run of any of the three drivers is recorded here.** No measurement
> exists in this directory. [`RESULTS.md`](RESULTS.md) contains no numbers.
>
> The drivers are present and complete. [`ANALYSIS.md`](ANALYSIS.md) gives the
> specific reason they were not run here, which is a property of the drivers
> themselves rather than of the hardware.

## Design properties that shape the data

Stated because they determine what a completed run's CSVs can and cannot
contain:

- **Every failed or timed-out arm remains in the raw CSV and makes the
  campaign incomplete.** Failures are data, not omissions.
- **No retry path and no outlier-removal path exists.** A slow trial stays in
  the file.
- **The drivers invoke executables directly.** No shell is evaluated anywhere.
- **Provenance is recorded by invoking a version-control binary.** The primary
  and capability drivers both shell out to `git` to stamp provenance into their
  output. This is a hard requirement for running them — see
  [`ANALYSIS.md`](ANALYSIS.md).

## Preconditions

| Precondition | Detail |
| --- | --- |
| **A `git` binary and a working copy** | the primary driver defaults its provenance tool to `git` on `PATH`; the capability driver invokes it too. Without a repository it can query, the drivers cannot stamp provenance. |
| **The shared-region hardware or emulation the arms need** | the `guest`, `host` and `window` arms operate on a shared region; `pipe` and `tcp` are the staging controls. |
| **`dynstat`** | linked in for timing; the drivers use its `TrialTimer` and `CLOCK_ID`, and carry the trial schema per row. |
| **Process-supervision freedom** | the drivers own supervision, including detecting descendants that escape their process group. |
| **`--output` directory** | the primary driver writes its four CSVs there. |
| **The `production` profile** | the three campaign drivers are built with `--profile bench`, which inherits `release` and adds `lto = "fat"`, `strip = true` and `debug = false`. That is the profile every host and guest binary behind a number in this directory would be built with; the build line in the script below carries it and is the only supported form. |

## Reproduction script

```bash
#!/usr/bin/env bash
# Build and run the three ePipe campaign drivers.
#
# READ FIRST: the primary and capability drivers stamp provenance by invoking
# `git`. They will not produce a complete campaign in a checkout where that
# binary is unavailable or where there is no repository for it to query. This
# is the reason no run is recorded in this directory.
set -euo pipefail

command -v git >/dev/null || {
    echo "the primary and capability drivers require a git binary" >&2
    exit 1
}

OUT="${OUT:-/tmp/epipe-campaigns-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "numa                $(command -v numactl >/dev/null && numactl -H | head -1 || echo 'numactl absent')"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

cargo build --locked --profile bench -p cxl-experiments \
    --bin epipe_primary_campaign \
    --bin epipe_auxiliary_campaign \
    --bin epipe_capability_campaign
TARGET="$(cargo metadata --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/production"

# Each driver documents its own flag set; run it with no arguments to print it.
"${TARGET}/epipe_primary_campaign"    --help 2>&1 | tee "${OUT}/raw/primary-usage.txt"
"${TARGET}/epipe_auxiliary_campaign"  --help 2>&1 | tee "${OUT}/raw/auxiliary-usage.txt"
"${TARGET}/epipe_capability_campaign" --help 2>&1 | tee "${OUT}/raw/capability-usage.txt"

# Then run each with the configuration your host requires, directing --output
# at a fresh directory under "${OUT}/raw".
#
# The primary driver writes four CSVs into its --output directory:
#   epipe_primary_trials.csv     one row per trial, schema in README.md
#   epipe_primary_ratios.csv     per-cell arm ratios
#   epipe_primary_summary.csv    per-cell summaries
#   epipe_primary_schedule.csv   the schedule actually executed

echo "wrote ${OUT}"
```

## Expected output shape

The primary driver's `epipe_primary_trials.csv` carries the 26-column header
quoted above, one row per trial including warmups (flagged by the `warmup`
column) and including every failed or timed-out arm (flagged by `status`,
`rc` and `signal`).

`epipe_primary_ratios.csv` and `epipe_primary_summary.csv` are derived by the
driver from those rows; `epipe_primary_schedule.csv` records the schedule that
was actually executed, so a run's schedule can be compared against the one its
configuration declared.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| — | — | there is no `data/` directory: no run is recorded, so there is nothing to store |

A completed run would populate `data/raw/` with the driver CSVs exactly as
produced and `data/processed/` with per-arm and per-cell tables derived from
`epipe_primary_trials.csv` — never from the driver's own summary CSV alone,
so that the summary can be checked against the rows.
