# ePipe stale-descriptor containment

A shared-region transport hands the consumer a *descriptor* naming a buffer
slot rather than the bytes themselves. That is what makes it zero-copy, and it
is also what makes a recycled slot dangerous: if the producer reuses a slot
while a stale descriptor still names it, the consumer can read bytes that
belong to a later message.

This benchmark measures how often that corruption reaches downstream code,
with and without a point-of-use epoch gate, and how often the gate misfires on
a clean stream. The metric is an **event count out of a fixed trial count** —
200 independently seeded trials per arm.

**Data in this directory:** **recorded**, from a run performed on 2026-08-25
with the command below. Numbers are in [`RESULTS.md`](RESULTS.md);
interpretation is in [`ANALYSIS.md`](ANALYSIS.md).

## What is measured

Harness: the `early_contain_tests` module of
`contrib/demo-cxl-guest-runner/src/epipe_cxl.rs`, whose
`epoch_contains_recycled_slot_before_emit` test runs the trials and writes the
CSV.

### Region geometry

| Parameter | Value |
| --- | ---: |
| region bytes | 4 194 304 (4 MiB) |
| chunk bytes | 4 096 |
| ring capacity | 64 |
| pool minimum chunks | 8 |
| trials per arm | 200 |

Each trial allocates a fresh 4 MiB region, aligned to 4 096 bytes, and formats
a producer/consumer queue pair over it.

### The recycled-slot trial

For each of 200 seeds:

1. the producer allocates a buffer, fills it with a seed-derived pattern,
   freezes and publishes it at ring slot 0, and the consumer folds it — the
   fold matching the intended value confirms the normal path works;
2. the producer then reallocates **the same slot index** with *different*
   bytes and a fresh epoch, so the stale descriptor at ring slot 0 now names
   recycled contents;
3. the consumer replays the stale descriptor.

Two consumer configurations are then compared on that replay:

| Arm | Behaviour measured |
| --- | --- |
| **bare** — no epoch gate | folds and *emits* the recycled buffer downstream; the trailing whole-stream fold diverges and flags invalid data, but only after the poisoned buffer was already forwarded |
| **epoch** — point-of-use gate | the gate fires *before* the fold and emit, so nothing poisoned is forwarded |

`bytes_actually_differ` is recorded alongside as a control: if the replayed
bytes did not differ, the trial would prove nothing.

### The clean-stream trial

For each of 200 seeds, six buffers are published and consumed normally, with
correct epochs throughout. The epoch gate must **not** fire. Any firing is a
false positive.

### The out-of-range trial

For each of 200 seeds, with a correctly published buffer in flight so the
consumer is in its normal operating state, the peer publishes descriptors
naming indices at or beyond the pool. Eight hostile indices per trial span
every magnitude above the pool, derived from the trial seed rather than a fixed
list. Every one must be rejected by the point-of-use bounds check with a typed
rejection and no crash.

## Preconditions

- **No dataset, no network, no privileges, no `sudo`.** Regions are anonymous
  heap allocations.
- **No environment variable is read.** Every parameter is a source constant.
- **The `production` profile.** Every host and guest binary behind a number in
  this directory is built with it. `production` inherits the `release` profile
  and adds `lto = "fat"`, `strip = true` and `debug = false`; `debug_assertions`
  is therefore off. The test also runs under a debug profile and under
  `--release`, but the recorded data comes from `--profile production` and from
  nothing else.
- **Write access to `<repository>/target/experiments/raw/`.** The test creates
  that directory if absent and writes `early_contain.csv` into it, anchored on
  the crate manifest so it lands there regardless of the test binary's working
  directory.

## Reproduction script

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes the harness CSV, the test transcript and a
# processed table to $OUT.
set -euo pipefail

REPO="$(pwd)"
OUT="${OUT:-/tmp/epipe-containment-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc +nightly -V)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

# The test writes <repo>/target/experiments/raw/early_contain.csv itself.
# --profile production is mandatory: it is the profile every binary behind a
# number in this directory is built with.
cargo test --locked -p demo-cxl-guest-runner --profile production \
    early_contain -- --nocapture 2>&1 | tee "${OUT}/raw/full-transcript.txt"

# Keep the lib-target test block, which carries the EARLY-CONTAIN summary line.
sed -n '/Running unittests src\/lib.rs/,/^test result/p' \
    "${OUT}/raw/full-transcript.txt" > "${OUT}/raw/test-transcript.txt"
cp "${REPO}/target/experiments/raw/early_contain.csv" "${OUT}/raw/"

python3 - "${OUT}" <<'PYTHON'
import csv
import sys
from pathlib import Path

out = Path(sys.argv[1])
meaning = {
    "poison_emitted_before_detection_bare":
        "recycled-slot payload forwarded downstream before any detection",
    "poison_emitted_before_detection_epoch":
        "recycled-slot payload forwarded downstream with the epoch gate armed",
    "eof_fnv_eventually_detects_bare":
        "whole-stream fold eventually flags the corruption, after forwarding",
    "bytes_actually_differ":
        "the replayed bytes genuinely differ from the intended bytes",
    "epoch_false_positive_clean":
        "epoch gate fires on a clean stream (false positive)",
    "oob_index_rejected":
        "out-of-pool descriptor index rejected by the point-of-use bounds check",
}
rows = list(csv.DictReader((out / "raw" / "early_contain.csv").open()))
with (out / "processed" / "early-contain-rates.csv").open("w") as handle:
    handle.write("metric,events,trials,rate,interpretation\n")
    for row in rows:
        events, trials = int(row["events"]), int(row["trials"])
        handle.write(f"{row['metric']},{events},{trials},"
                     f"{events / trials:.3f},\"{meaning[row['metric']]}\"\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

The test prints one summary line to stdout under `--nocapture`:

```text
EARLY-CONTAIN: poison_emitted bare=<n>/200 epoch=<n>/200; eof_fnv_detects=<n>/200; bytes_differ=<n>/200; epoch_FP=<n>/200
```

and writes `<repository>/target/experiments/raw/early_contain.csv`:

```text
metric,events,trials
poison_emitted_before_detection_bare,<n>,200
poison_emitted_before_detection_epoch,<n>,200
eof_fnv_eventually_detects_bare,<n>,200
bytes_actually_differ,<n>,200
epoch_false_positive_clean,<n>,200
oob_index_rejected,<n>,200
```

The out-of-range row appears only in the CSV; the stdout summary omits it.

The test fails, rather than reporting a worse number, if the normal path's fold
does not match the intended value, if the producer cannot re-land the same slot
index within a million attempts, or if any assertion in the surrounding
containment suite fails.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/early_contain.csv` | raw, exactly as produced | the six metric rows the harness wrote |
| `data/raw/test-transcript.txt` | raw, exactly as produced | the lib-target test block, including the 13 sibling containment tests and the `EARLY-CONTAIN` summary line |
| `data/raw/ENVIRONMENT.txt` | raw provenance | host, toolchain, profile, timings, concurrent load |
| `data/processed/early-contain-rates.csv` | processed | the same six rows with the event/trial rate and a one-line meaning per metric |

`early-contain-rates.csv` adds only the quotient and a text label; the counts
are copied unaltered.
