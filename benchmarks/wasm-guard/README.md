# Wasm memory-guard elision

A paired A/B benchmark. One PolyASM module is compiled **twice from the
identical decoded bytecode** — once with the statically provable memory-bounds
checks elided, once with every check retained — and the two artifacts are
timed against each other. The metric is **wall-clock nanoseconds for 20 000
entry invocations**, reported as a signed paired difference and as a ratio in
parts per million.

The question it answers: does removing the bounds checks that a static
memory-safety proof discharges make the *same bytecode* measurably faster, and
by how much?

**Data in this directory:** **recorded**, from a run performed on 2026-08-25
with the script below. Numbers are in [`RESULTS.md`](RESULTS.md); what they do
and do not establish is in [`ANALYSIS.md`](ANALYSIS.md).

## What is measured

Harness: `contrib/polyasm-runtime/benches/wasm_guard.rs`.

### The two artifacts

| Artifact | Built by | Guard plan |
| --- | --- | --- |
| `Automatic` | `WasmArtifact::compile(&module)` | every access the static-memory proof can bound has its guard elided |
| `Guarded` | `WasmArtifact::compile_with_memory_protection(&module, WasmMemoryProtection::Guarded)` | every guard retained |

Before any timer starts the harness asserts
`automatic.bytes() == guarded.bytes()`. The two artifacts are therefore the
same byte stream with different guard plans installed over it: same
instruction count, same module shape, same everything except the checks.

### The workload

`proven_access_workload()` builds one function containing:

- 128 load/store pairs at a **constant** address — 256 accesses the analyzer
  can prove in bounds; plus
- exactly **one** load through an address the analyzer cannot bound.

That last access keeps one guard in *both* artifacts, so the pair differs only
in the provably safe accesses. The harness asserts the resulting plan counts
before timing:

| Plan | Elided guards | Retained guards |
| --- | ---: | ---: |
| `Automatic` | 256 | 1 |
| `Guarded` | 0 | 257 |

Each timed leg invokes the entry point 20 000 times against a freshly seeded
one-page linear memory and checks the returned value on every invocation.

## Sampling shape

Fixed as constants in the bench source; nothing here is configurable.

| Constant | Value | Meaning |
| --- | ---: | --- |
| `SAMPLE_COUNT` | 21 | timed pairs |
| `WARMUP_COUNT` | 4 | untimed pairs before sampling |
| `INVOCATIONS` | 20 000 | entry invocations per timed leg |
| `WARMUP_INVOCATIONS` | 2 000 | entry invocations per warmup leg |
| `PROVEN_PAIRS` | 128 | load/store pairs at the provable address |

**Arm order alternates inside the pair.** Even-numbered samples time
`Automatic` first, odd-numbered samples time `Guarded` first, in warmups and
in measurement alike, so a first-leg advantage cannot accumulate on one arm.

## Preconditions

- **No dataset, no network, no privileges, no `sudo`.**
- **No environment variable is read.** This benchmark takes no configuration
  of any kind; the only inputs are the source tree and the CPU.
- **`--features compiler` is mandatory.** The bench target declares
  `required-features = ["compiler"]`. Without it Cargo skips the target
  silently and the command appears to succeed while measuring nothing. Always
  check that 21 `wasm-guard-raw:` lines were printed.
- **The `bench` profile is mandatory.** The harness calls `require_release()`,
  which panics whenever `debug_assertions` is on. `cargo bench` selects the
  workspace `[profile.bench]` — `opt-level = 3`, `lto = "fat"`,
  `debug = true`.
- **Build output** lands in the `build.target-dir` pinned by
  `.cargo/config.toml` (`/mnt/build/connected-data-lake/target` in this
  checkout). The fat-LTO build took 29 s on the recorded host with a warm
  dependency cache.

## Reproduction script

Copy this block into a shell at the repository root. It writes only into
`$OUT`, which defaults to a fresh directory under `/tmp`.

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes raw stdout and processed CSVs to $OUT.
set -euo pipefail

OUT="${OUT:-/tmp/wasm-guard-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}/raw" "${OUT}/processed"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc +nightly -V)"
    echo "cargo               $(cargo +nightly -V)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

# `--features compiler` is mandatory: the bench target is gated on it and
# Cargo skips it silently otherwise.
cargo bench --locked -p polyasm-runtime --bench wasm_guard --features compiler \
    2>&1 | tee "${OUT}/raw/wasm-guard-campaign.full.txt"

grep '^wasm-guard-' "${OUT}/raw/wasm-guard-campaign.full.txt" \
    > "${OUT}/raw/wasm-guard-campaign.stdout.txt"

# 21 raw pairs plus one campaign line, or the target was skipped.
test "$(grep -c '^wasm-guard-raw:' "${OUT}/raw/wasm-guard-campaign.stdout.txt")" = 21

python3 - "${OUT}" <<'PYTHON'
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
raw = out / "raw" / "wasm-guard-campaign.stdout.txt"

def fields(line, prefix):
    return dict(p.split("=", 1) for p in line[len(prefix):].strip().split())

rows = [fields(l, "wasm-guard-raw:") for l in raw.read_text().splitlines()
        if l.startswith("wasm-guard-raw:")]

with (out / "processed" / "wasm-guard-samples.csv").open("w") as handle:
    handle.write("cpu,sample,invocations,automatic_ns,guarded_ns,"
                 "saving_ppm,ratio_ppm,delta_ns\n")
    for row in rows:
        delta = int(row["guarded-ns"]) - int(row["automatic-ns"])
        handle.write(f"{row['cpu']},{row['sample']},{row['invocations']},"
                     f"{row['automatic-ns']},{row['guarded-ns']},"
                     f"{row['saving-ppm']},{row['ratio-ppm']},{delta}\n")

auto = [int(r["automatic-ns"]) for r in rows]
guard = [int(r["guarded-ns"]) for r in rows]
series = {
    "automatic_ns": auto,
    "guarded_ns": guard,
    "delta_ns": [g - a for a, g in zip(auto, guard)],
    "saving_ppm": [int(r["saving-ppm"]) for r in rows],
    "ratio_ppm": [int(r["ratio-ppm"]) for r in rows],
}
invocations = int(rows[0]["invocations"])
with (out / "processed" / "wasm-guard-summary.csv").open("w") as handle:
    handle.write("statistic,min,median,max,mean,stdev\n")
    for name, values in series.items():
        handle.write(f"{name},{min(values)},{int(statistics.median(values))},"
                     f"{max(values)},{statistics.fmean(values):.1f},"
                     f"{statistics.stdev(values):.1f}\n")
    handle.write("per_invocation_automatic_ns,,"
                 f"{statistics.median(auto) / invocations:.3f},,,\n")
    handle.write("per_invocation_guarded_ns,,"
                 f"{statistics.median(guard) / invocations:.3f},,,\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

21 raw lines:

```text
wasm-guard-raw: cpu=<n> sample=<0..20> invocations=20000 automatic-ns=<n> \
  guarded-ns=<n> saving-ppm=<n> ratio-ppm=<n>
```

then exactly one closing line:

```text
wasm-guard-campaign: cpu=<n> samples=21 warmups=4 invocations=20000 \
  elided-accesses=256 retained-accesses=1 automatic-median-ns=<n> \
  guarded-median-ns=<n> saving-q1-ppm=<n> saving-median-ppm=<n> \
  saving-q3-ppm=<n> median-ratio-ppm=<n> winning-pairs=<n>
```

Field definitions, from the harness:

| Field | Definition |
| --- | --- |
| `saving-ppm` | signed paired difference `guarded − automatic`, divided by the larger of the two, in parts per million |
| `ratio-ppm` | `guarded ÷ automatic` in parts per million; 1 000 000 means identical, above it means the guarded artifact was slower |
| `median-ratio-ppm` | ratio *of the two medians* — not the median of the per-sample ratios |
| `winning-pairs` | count of samples where `guarded > automatic` |

The process exits non-zero, after printing the campaign line, if any of these
fail:

| Assertion | Meaning |
| --- | --- |
| `median_ratio > 1 000 000` | the guarded median must exceed the elided median |
| `winning_pairs × 4 > SAMPLE_COUNT × 3` | guarded must lose in a strict three-quarter supermajority of pairs — at least 16 of 21 |
| `saving_low > 0` | the lower quartile of the paired relative saving must be positive |
| `saving_noise < saving_median` | the median paired saving must exceed the wider of the two inter-quartile arms |

It exits non-zero *before* timing if the two artifacts' bytes differ or if the
elided/retained guard counts are not 256/1 and 0/257.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/wasm-guard-campaign.stdout.txt` | raw, exactly as produced | the 22 `wasm-guard-*` lines of the recorded run |
| `data/raw/ENVIRONMENT.txt` | raw provenance | host, toolchain, profile, features, concurrent load |
| `data/processed/wasm-guard-samples.csv` | processed | the 21 raw pairs as CSV; `delta_ns` (`guarded_ns − automatic_ns`) is the only added column |
| `data/processed/wasm-guard-summary.csv` | processed | min / median / max / mean / stdev per series, plus per-invocation medians |
