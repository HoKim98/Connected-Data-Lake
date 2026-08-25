# Engine parity — one module, three execution engines

One `.poly` module is executed 15 times on each of three engines — `ebpf`,
`interpreter`, `wasm` — and every execution must produce the identical output.
The metric is **whole-process wall clock in nanoseconds**, recorded as one
`measured` record per execution.

The question this answers is *parity*, not ranking: does the same bytecode
produce the same answer through three structurally different execution paths?
The timings are recorded because they are what the measurement produces, and
they are reported with the reasons they cannot be read as an engine ranking —
see [`ANALYSIS.md`](ANALYSIS.md).

**Data in this directory:** **recorded**, from a 45-execution campaign
performed on 2026-08-25 with the script below. Numbers are in
[`RESULTS.md`](RESULTS.md).

## What is measured

The module is `hello.poly`, produced by `polytime hello -o hello.poly` — a
718-byte artifact whose guest writes a message to a fixed-memory eDMA
endpoint, reads it back, and sends it to ePipe. The loopback host copies into
owned endpoint and pipe buffers, so this exercises the ABI and engine parity;
it is not a zero-copy path.

| Item | Value |
| --- | --- |
| artifact | `hello.poly`, 718 bytes |
| output oracle | `Hello, PolyASM!` — checked on every one of the 45 executions |
| engines | `ebpf`, `interpreter`, `wasm` |
| samples per engine | 15 |
| total executions | 45 |
| warmups | none |
| CPU affinity | none |

Each record has the shape

```text
measured<TAB><module><TAB><nanoseconds><TAB><engine><TAB><run-index>
```

where the nanoseconds come from `date +%s%N` taken immediately before and
after the whole `polytime run` process. The engine and run-index columns are
added by the script so the records can be grouped; the first three fields are
the record proper.

Within a run index the three engines execute in the fixed order `ebpf`,
`interpreter`, `wasm`. There is no order alternation — see
[`ANALYSIS.md`](ANALYSIS.md) for what that costs.

## Preconditions

- **A `polytime` binary** built with `--profile production --features
  hosted,jit,pinned-memory`. Every host and guest binary behind a number in
  this directory is built with the `production` profile: it inherits `release`
  and adds `lto = "fat"`, `strip = true` and `debug = false`. A `debug`-profile
  `polytime` runs the same benchmark but its timings are not the ones recorded
  here.
- **eBPF user-space execution must be available.** If it is not, the `ebpf`
  engine fails rather than silently falling back.
- **No dataset, no network, no `sudo`.**

### Configuration this benchmark accepts

The script inlines every value. If you drive the same steps from a shell that
already exports them, these are the names and defaults:

| Name | Default | Meaning |
| --- | --- | --- |
| `POLYASM_VALIDATE_ENGINES` | `ebpf interpreter wasm` | space-separated engine list passed to `--engine` |

## Reproduction script

Copy this block into a shell at the repository root.

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes raw records and processed CSVs to $OUT.
set -euo pipefail

OUT="${OUT:-/tmp/engine-parity-$(date +%Y%m%dT%H%M%S)}"
RUNS="${RUNS:-15}"
ENGINES="${ENGINES:-ebpf interpreter wasm}"
ORACLE='Hello, PolyASM!'
mkdir -p "${OUT}/raw" "${OUT}/processed" "${OUT}/work"

{
    echo "os                  $(. /etc/os-release; echo "${PRETTY_NAME}")"
    echo "kernel              $(uname -srm)"
    echo "cpu                 $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ //')"
    echo "cpu-count           $(nproc)"
    echo "rustc               $(rustc +nightly -V)"
    echo "load-average        $(cut -d' ' -f1-3 /proc/loadavg)"
} > "${OUT}/raw/ENVIRONMENT.txt"

# --profile production is mandatory: it is the profile every host and guest
# binary behind a number in this directory is built with. It inherits the
# release profile and adds lto = "fat", strip = true, debug = false.
cargo build --locked --profile production -p polyasm-cli --bin polytime \
    --features hosted,jit,pinned-memory
POLYTIME="$(cargo metadata --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/production/polytime"

"${POLYTIME}" hello -o "${OUT}/work/hello.poly"

: > "${OUT}/raw/measured-records.tsv"
for INDEX in $(seq 1 "${RUNS}"); do
    for ENGINE in ${ENGINES}; do
        START="$(date +%s%N)"
        "${POLYTIME}" run "${OUT}/work/hello.poly" --engine "${ENGINE}" \
            > "${OUT}/work/out.${ENGINE}"
        STOP="$(date +%s%N)"
        test "$(cat "${OUT}/work/out.${ENGINE}")" = "${ORACLE}"
        printf 'measured\thello.poly\t%s\t%s\t%s\n' \
            $((STOP - START)) "${ENGINE}" "${INDEX}" \
            >> "${OUT}/raw/measured-records.tsv"
    done
done

python3 - "${OUT}" <<'PYTHON'
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
rows = []
for line in (out / "raw" / "measured-records.tsv").read_text().splitlines():
    _, module, nanoseconds, engine, run = line.split("\t")
    rows.append((int(run), engine, module, int(nanoseconds)))

with (out / "processed" / "engine-samples.csv").open("w") as handle:
    handle.write("run,engine,module,process_ns\n")
    for run, engine, module, nanoseconds in rows:
        handle.write(f"{run},{engine},{module},{nanoseconds}\n")

with (out / "processed" / "engine-summary.csv").open("w") as handle:
    handle.write("engine,samples,min_ns,median_ns,max_ns,mean_ns,stdev_ns\n")
    for engine in sorted({r[1] for r in rows}):
        values = [n for _, e, _, n in rows if e == engine]
        handle.write(f"{engine},{len(values)},{min(values)},"
                     f"{int(statistics.median(values))},{max(values)},"
                     f"{statistics.fmean(values):.1f},"
                     f"{statistics.stdev(values):.1f}\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

45 records:

```text
measured	hello.poly	3170179	ebpf	1
measured	hello.poly	2193185	interpreter	1
measured	hello.poly	2573914	wasm	1
```

The script exits non-zero the moment any execution prints something other than
`Hello, PolyASM!` or exits non-zero itself.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/measured-records.tsv` | raw, exactly as produced | the 45 `measured` records |
| `data/raw/ENVIRONMENT.txt` | raw provenance | host, toolchain, runner, affinity, concurrent load |
| `data/processed/engine-samples.csv` | processed | the same 45 records as CSV, no value altered |
| `data/processed/engine-summary.csv` | processed | min / median / max / mean / stdev per engine |
