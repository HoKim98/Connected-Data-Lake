# RV32I dual-model co-verification throughput

A lockstep co-verification benchmark: one functional RV32I instruction-set
simulator and one independently decoded RTL-style state machine execute the
same program, and an arbiter compares their complete architectural state after
every retired instruction. The metric is **verified instructions per second**.

The published baseline it is measured against is FERIVer,
<https://arxiv.org/pdf/2504.05284>, whose section 4.2 reports "the observed
verification speed of FERIVer is up to 5.31 MIPS measured when running the
qsort benchmark". 5 310 000 verified instructions per second is therefore the
highest speed that paper reports for any workload at any error rate, and it is
the constant this benchmark compares each sample against.

**Data in this directory:** **recorded**, from a run performed on 2026-08-25
with the script below. Numbers are in [`RESULTS.md`](RESULTS.md); what they do
and do not establish is in [`ANALYSIS.md`](ANALYSIS.md).

## What is measured

Harness: `contrib/polyasm-compiler/benches/feriver.rs`, driving
`polyasm_compiler::performance::DualModelVerifier`.

### The two models

| Model | What it is | Source |
| --- | --- | --- |
| ISS | function-accurate RV32I interpreter | `contrib/polyasm-compiler/src/performance/feriver/iss.rs` |
| RTL | independently decoded state machine — fetch, decode, execute, memory, writeback | `contrib/polyasm-compiler/src/performance/feriver/rtl.rs` |

Both execute every raw 32-bit instruction. After each retired instruction the
arbiter compares all 32 general-purpose registers plus the program counter —
33 words (`RV32_STATE_WORDS`). An instruction enters the throughput numerator
only when both models retired it and all 33 comparisons ran; the harness
asserts `compared_state_words == verified_instructions × 33` on every sample,
so comparison work cannot be dropped to inflate the rate.

### The matrix

Twelve cells: three RV32I workloads crossed with four injected DUT error
rates (0 %, 10 %, 20 %, 50 %). The error rate is realized as a mismatch
interval — one deliberate divergence every ∞ / 10 / 5 / 2 instructions — and
the harness asserts the observed mismatch count equals the interval's
prediction on every run, so the injected faults are really executed and really
observed.

Each workload is a fixed 1 024-byte RV32I memory image with a checked result:

| Workload | Program | Checked result |
| --- | --- | --- |
| `ssort` | orders the six suffixes of `banana` using RV32I loads, stores, comparisons and branches | index permutation `[5, 3, 1, 0, 4, 2]` |
| `qsort` | in-place quicksort over eight words with an RV32I memory stack | `[1, 2, 3, 4, 6, 7, 8, 9]` |
| `md5` | all 64 rounds of one MD5 block transform over the input `abc` | digest words `0x98500190, 0xb04fd23c, 0x7d3f96d6, 0x727fe128` |

These three names are FERIVer's own workload labels from its section 4.2
("skew sort (ssort), quick sort (qsort), and message digest algorithm 5
(md5)"). FERIVer does not publish its `workload.mem` bytes, its sources, its
inputs, or its per-cell instruction counts, so the images above are
independent programs bearing the same labels — see
[`ANALYSIS.md`](ANALYSIS.md) for what that costs the comparison.

## Sampling shape

Fixed as constants in the bench source; nothing here is configurable.

| Constant | Value | Meaning |
| --- | ---: | --- |
| `WARMUP_COUNT` | 3 | untimed verifications before each cell |
| `SAMPLE_COUNT` | 21 | timed samples per cell |
| `MIN_SAMPLE_VERIFIED_INSTRUCTIONS` | 250 000 | each sample repeats the workload until at least this many instructions are verified |
| cells | 12 | 3 workloads × 4 error rates |
| raw samples | 252 | 12 × 21 |

The process pins itself to one CPU before the first sample and re-asserts the
pinning after every cell.

## Preconditions

- **No dataset, no network, no privileges, no `sudo`.** The workloads are
  compiled into the binary.
- **No environment variable is read.** This benchmark takes no configuration
  of any kind; the only inputs are the source tree and the CPU.
- **The `bench` profile is mandatory.** The harness calls `require_release()`,
  which panics whenever `debug_assertions` is on. `cargo bench` selects the
  workspace `[profile.bench]` — `opt-level = 3`, `lto = "fat"`,
  `debug = true`. Do not substitute `cargo run --release`; the profiles differ.
- **`polyasm-compiler` declares `default = []`**, so the bare invocation and
  `--no-default-features` compile the identical feature set.
- **Build output** lands in the `build.target-dir` pinned by
  `.cargo/config.toml` (`/mnt/build/connected-data-lake/target` in this
  checkout). Point that at a disk with room before running; the fat-LTO build
  of this crate took 53 s on the recorded host with a warm dependency cache,
  and considerably longer cold.

## Reproduction script

Copy this block into a shell at the repository root. It writes only into
`$OUT`, which defaults to a fresh directory under `/tmp`.

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes raw stdout and processed CSVs to $OUT.
set -euo pipefail

OUT="${OUT:-/tmp/feriver-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"

# 1. Environment provenance, so the numbers can be read later.
{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc +nightly -V)"
    echo "cargo               $(cargo +nightly -V)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

# 2. The measurement. `cargo bench` selects [profile.bench]; the harness
#    panics under any debug-assertions profile, so this profile is mandatory.
cargo bench --locked -p polyasm-compiler --bench feriver \
    2>&1 | tee "${OUT}/raw/feriver-campaign.full.txt"

# 3. Raw records only: 252 `feriver-raw:`, 12 `feriver-cell:`, 1
#    `feriver-campaign:`. Everything else in the transcript is build output.
grep '^feriver-' "${OUT}/raw/feriver-campaign.full.txt" \
    > "${OUT}/raw/feriver-campaign.stdout.txt"

# 4. Processed tables. Cell statistics are re-derived from the raw samples and
#    cross-checked against the harness's own printed min/median.
python3 - "${OUT}" <<'PYTHON'
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
raw = out / "raw" / "feriver-campaign.stdout.txt"
peak = 5_310_000                      # FERIVer section 4.2, 5.31 MIPS

def fields(line, prefix):
    return dict(p.split("=", 1) for p in line[len(prefix):].strip().split())

rows, cells = [], []
for line in raw.read_text().splitlines():
    if line.startswith("feriver-raw:"):
        rows.append(fields(line, "feriver-raw:"))
    elif line.startswith("feriver-cell:"):
        cells.append(fields(line, "feriver-cell:"))

with (out / "processed" / "feriver-samples.csv").open("w") as handle:
    handle.write("cpu,workload,error_percent,sample,verified_instructions,"
                 "compared_state_words,mismatches,elapsed_ns,"
                 "instructions_per_second\n")
    for row in rows:
        handle.write(",".join([
            row["cpu"], row["workload"], row["error"], row["sample"],
            row["verified"], row["compared-state-words"], row["mismatches"],
            row["elapsed-ns"], row["throughput"],
        ]) + "\n")

with (out / "processed" / "feriver-cells.csv").open("w") as handle:
    handle.write("workload,error_percent,samples,warmups,"
                 "min_instructions_per_second,median_instructions_per_second,"
                 "max_instructions_per_second,mean_instructions_per_second,"
                 "stdev_instructions_per_second,min_over_feriver_peak\n")
    for cell in cells:
        values = [int(r["throughput"]) for r in rows
                  if r["workload"] == cell["workload"]
                  and r["error"] == cell["error"]]
        assert len(values) == int(cell["samples"])
        assert min(values) == int(cell["minimum-throughput"])
        assert statistics.median(values) == int(cell["median-throughput"])
        handle.write(",".join([
            cell["workload"], cell["error"], cell["samples"], cell["warmups"],
            str(min(values)), str(int(statistics.median(values))),
            str(max(values)), f"{statistics.fmean(values):.1f}",
            f"{statistics.stdev(values):.1f}", f"{min(values) / peak:.3f}",
        ]) + "\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

Two record kinds per cell, in this order:

```text
feriver-raw: cpu=<n> workload=<ssort|qsort|md5> error=<0|10|20|50> sample=<0..20> \
  verified=<instructions> compared-state-words=<n> mismatches=<n> \
  elapsed-ns=<n> throughput=<instructions-per-second>
feriver-cell: cpu=<n> workload=<w> error=<e> samples=21 warmups=3 \
  minimum-throughput=<n> median-throughput=<n>
```

and exactly one closing line:

```text
feriver-campaign: cpu=<n> cells=12 samples-per-cell=21 raw-samples=252 \
  minimum-throughput=<n> published-peak=5310000
```

The process exits non-zero if any single sample fails to exceed 5 310 000
instructions per second, if the CPU pinning is lost, if the two models
disagree on retired-instruction counts, if the observed mismatch count differs
from the error rate's prediction, if the state-word identity fails, or if the
cell count is not 12. A run that prints `feriver-campaign:` and exits 0
therefore already means every one of the 252 samples strictly exceeded the
baseline.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/feriver-campaign.stdout.txt` | raw, exactly as produced | the 265 `feriver-*` lines of the recorded run |
| `data/raw/ENVIRONMENT.txt` | raw provenance | host, toolchain, profile, concurrent load |
| `data/processed/feriver-samples.csv` | processed | the 252 raw samples as CSV, one row per sample, no value altered |
| `data/processed/feriver-cells.csv` | processed | per-cell min / median / max / mean / stdev and the min-over-baseline ratio, re-derived from the samples |

`feriver-samples.csv` is a pure re-encoding: every field is copied from a
`feriver-raw:` line. `feriver-cells.csv` adds max, mean, stdev and the ratio,
which the harness does not print; its min and median columns are recomputed
from the samples and asserted equal to the harness's own `feriver-cell:`
values, so a mismatch between the raw and processed files fails the script
rather than passing silently.
