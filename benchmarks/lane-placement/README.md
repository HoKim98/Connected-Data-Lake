# Automatic lane placement — one bytecode, ten emissions, every reachable lane

One C translation unit is compiled to a single `.poly` module. That module is
then:

1. **emitted** to ten distinct targets — five Tier-1 back ends, three CPU
   architectures, three FPGA boards — to show nothing was specialized away;
   and
2. **executed twice from the same bytes**: once *pinned* to the portable Wasm
   lane, once with *automatic placement*, which times every reachable lane,
   solves a fixed-charge placement problem over them, and routes the region to
   the proven minimum.

Both runs must return the same answer. The measurement of interest is the
**per-lane cost the placer measured for itself**, in nanoseconds, and the
proof flag saying the route it chose is the minimum over every lane it kept
reachable.

The question: does keeping the portable lane available cost the fast lane
anything? The placer keeps every lane this host makes reachable — four in the
recorded run — proves the cheapest one optimal, routes to it, and falls back
zero times, while the portable lane, run directly, still produces the same
answer.

**Data in this directory:** **recorded**, from a 15-run campaign performed on
2026-08-25 with the script below. Numbers are in [`RESULTS.md`](RESULTS.md);
what they do and do not establish is in [`ANALYSIS.md`](ANALYSIS.md).

## What is measured

Two record kinds, both emitted by the script rather than by `polytime`:

```text
measured<TAB><module><TAB><nanoseconds>
portable<TAB><module><TAB><pinned-ns><TAB><placed-ns><TAB><lanes><TAB><lane list>
```

`<lane list>` is `<ns> <LaneName>` pairs, cheapest first.

The two wall clocks come from `date +%s%N` around the whole `polytime run`
process. They are **two different jobs, not a before/after**: the placed run
additionally times every lane and solves the placement problem before it
executes anything, so it is expected to be the longer process. The performance
comparison lives in the lane list, where the routed lane's measured cost is
compared against the portable lane's measured cost *inside a single run*.

### The source

```c
uint32_t w3(void) { return 2; }
```

The expected result is `2` from both runs.

### The ten emission targets

`ebpf`, `xdp`, `wasm`, `rust`, `native:x86_64`, `native:aarch64`,
`native:riscv64`, `verilog:xilinx-zynq-7000-100mhz`,
`verilog:xilinx-alveo-u250-250mhz`, `verilog:intel-agilex-300mhz`.

Every emission must produce a non-empty file. Sizes from the recorded run are
in `data/raw/emitted-artifacts.txt`.

### The placement output

`polytime run <module> --show-placement` prints, among other rows:

| Row | What it carries |
| --- | --- |
| `placement:` | the cost equation and version, the proof kind, `optimal=true/false`, and the solver's own timings |
| `candidate:` (one per lane considered) | `available=true/false`, `reason=`, `target=`, `lane=`, and `configured-total-ns=` — the cost measured for that lane |
| `prepared:` / `executed:` / `routed:` | which lane was prepared, completed and routed, and whether the route was an offload or a fallback |
| `stats:` | `regions=`, `offload_attempts=`, `offloaded_regions=`, `fallback_regions=` |
| last line | the program's answer |

Only `candidate:` rows with `available=true` are counted as kept lanes. The
recorded run kept four: `EbpfUser`, `Wasm`, `EbpfKernel`, `VerilogEmulator`.
How many lanes a host keeps is a property of that host — `EbpfKernel` needs a
reachable kernel BPF path — so the script requires *at least* three, requires
the portable `Wasm` lane to be among them, and requires the routed lane to be
the cheapest of whatever set was kept.

## Preconditions

- **A `polytime` binary** built with `--profile production --features
  hosted,jit,pinned-memory`. Every host and guest binary behind a number in
  this directory is built with the `production` profile: it inherits `release`
  and adds `lto = "fat"`, `strip = true` and `debug = false`. A `debug`-profile
  `polytime` runs the same benchmark but its lane costs and process clocks are
  not the ones recorded here.
- **A C compiler front end reachable by `polytime compile-c`** — the script
  below writes the source and calls it.
- **eBPF user-space execution must be available**, or the `EbpfUser` candidate
  reports `available=false` and the kept-lane count drops below three. In the
  recorded run the generation-2 `EbpfKernel` candidate was also `Ready`
  (`runtime-fingerprint=polyasm-raw-bpf-syscall-v1`), giving four kept lanes;
  on a host without a reachable kernel BPF path it reports
  `reason=EnvironmentUnavailable` and three lanes are kept instead. Either
  outcome satisfies the script. `Native(X86_64)` is `available=false` with
  `reason=PrepareRejected` in the recorded run and is expected to be absent on
  a host without that backend.
- **No dataset, no network.**
- **No `sudo`.** The recorded run used none.

### Configuration this benchmark accepts

The script below inlines every value. If you drive the same steps from a
shell that already exports them, these are the names and their defaults:

| Name | Default | Meaning |
| --- | --- | --- |
| `POLYASM_VALIDATE_W3_SOURCE` | `uint32_t w3(void) { return 2; }` | the C translation unit compiled to one module |
| `POLYASM_VALIDATE_W3_RESULT` | `2` | the answer both runs must print |
| `POLYASM_VALIDATE_W3_ARTIFACTS` | `10` | number of non-empty emissions required |
| `POLYASM_VALIDATE_W3_LANES` | `3` | minimum number of `available=true` candidates required; the recorded run kept 4 |
| `POLYASM_VALIDATE_W3_FALLBACKS` | `0` | required value of `fallback_regions=` |
| `POLYASM_VALIDATE_W3_PORTABLE` | `Wasm` | the lane name pinned by `--engine`, lowercased; also the fallback the placer must keep available |
| `POLYASM_VALIDATE_W3_TARGETS` | the ten targets listed above | space-separated emission target list |

## Reproduction script

Copy this block into a shell at the repository root. `bash` is required —
`mapfile` is used and is not available in POSIX `sh` or `zsh`.

```bash
#!/usr/bin/env bash
# Reproduce this benchmark. Writes raw records and processed CSVs to $OUT.
set -euo pipefail

OUT="${OUT:-/tmp/lane-placement-$(date +%Y%m%dT%H%M%S)}"
RUNS="${RUNS:-15}"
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

W="${OUT}/work"
printf '%b' 'uint32_t w3(void) { return 2; }' > "${W}/w3.c"
"${POLYTIME}" compile-c "${W}/w3.c" -o "${W}/w3.poly"

# 1. Ten emissions from the one module. All must be non-empty.
for TARGET in ebpf xdp wasm rust native:x86_64 native:aarch64 native:riscv64 \
    verilog:xilinx-zynq-7000-100mhz verilog:xilinx-alveo-u250-250mhz \
    verilog:intel-agilex-300mhz
do
    "${POLYTIME}" emit "${W}/w3.poly" --target "${TARGET}" \
        -o "${W}/emit.${TARGET/:/-}"
done
test "$(find "${W}" -name 'emit.*' -size +0c | wc -l)" = 10
ls -la "${W}"/emit.* | awk '{print $NF, $5}' | sed 's|.*/||' \
    > "${OUT}/raw/emitted-artifacts.txt"

# 2. N runs of the pinned/placed pair.
LANE_PATTERN='^candidate: .*available=true .*lane=\([A-Za-z]*\) .*-total-ns=\([0-9]*\) .*'
: > "${OUT}/raw/portable-records.tsv"
for INDEX in $(seq 1 "${RUNS}"); do
    START="$(date +%s%N)"
    "${POLYTIME}" run "${W}/w3.poly" --engine wasm > "${W}/w3.pinned"
    STOP="$(date +%s%N)"
    PINNED_NS=$((STOP - START))

    START="$(date +%s%N)"
    "${POLYTIME}" run "${W}/w3.poly" --show-placement \
        > "${OUT}/raw/placement-run-$(printf '%02d' "${INDEX}").txt"
    STOP="$(date +%s%N)"
    PLACED_NS=$((STOP - START))

    PLACE="${OUT}/raw/placement-run-$(printf '%02d' "${INDEX}").txt"
    # Oracles: both runs answer 2.
    test "$(cat "${W}/w3.pinned")" = 2
    test "$(tail -1 "${PLACE}")" = 2
    # The proof must be present and optimal, the route must be an offload to
    # the cheapest kept lane, and no region may complete on a fallback.
    grep -q -- '^placement: .*proof=ExhaustiveFixedCharge optimal=true ' "${PLACE}"
    grep -q -- ' fallback_regions=0 ' "${PLACE}"
    mapfile -t LANES < <(sed -n "s/${LANE_PATTERN}/\2 \1/p" "${PLACE}" | sort -n)
    # At least three kept lanes; how many more depends on the host.
    test "${#LANES[@]}" -ge 3
    # The portable lane must be one of them, the route must go to the cheapest
    # kept lane, and the portable lane must be strictly costlier than it.
    printf '%s\n' "${LANES[@]}" | grep -q ' Wasm$'
    grep -q -- "^routed: .*outcome=offload .*lane=${LANES[0]#* } " "${PLACE}"
    test "${LANES[0]%% *}" -lt "$(printf '%s\n' "${LANES[@]}" | sed -n 's/ Wasm$//p')"

    printf 'portable\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        w3.poly "${PINNED_NS}" "${PLACED_NS}" "${#LANES[@]}" "${LANES[*]}" \
        "${INDEX}" >> "${OUT}/raw/portable-records.tsv"
done

# 3. Processed tables.
python3 - "${OUT}" <<'PYTHON'
from pathlib import Path
import statistics
import sys

out = Path(sys.argv[1])
raw = out / "raw" / "portable-records.tsv"

runs = []
for line in raw.read_text().splitlines():
    _, module, pinned, placed, lanes, lane_list, index = line.split("\t")
    parts = lane_list.split()
    runs.append({
        "run": int(index), "module": module, "pinned_ns": int(pinned),
        "placed_ns": int(placed), "lane_count": int(lanes),
        "lanes": [(parts[i + 1], int(parts[i])) for i in range(0, len(parts), 2)],
    })

# The kept-lane set is whatever the host offered; the column list follows it.
names = sorted({name for run in runs for name, _ in run["lanes"]})
assert all(sorted(n for n, _ in r["lanes"]) == names for r in runs), \
    "the kept-lane set varied between runs"

with (out / "processed" / "portable-runs.csv").open("w") as handle:
    handle.write("run,module,pinned_ns,placed_ns,lane_count,cheapest_lane,"
                 + ",".join(f"lane_{n}_ns" for n in names)
                 + ",portable_over_cheapest\n")
    for run in runs:
        lanes = dict(run["lanes"])
        cheap_name, cheap_ns = run["lanes"][0]
        handle.write(f"{run['run']},{run['module']},{run['pinned_ns']},"
                     f"{run['placed_ns']},{run['lane_count']},{cheap_name},"
                     + ",".join(str(lanes[n]) for n in names)
                     + f",{lanes['Wasm'] / cheap_ns:.3f}\n")

series = {
    "pinned_process_ns": [r["pinned_ns"] for r in runs],
    "placed_process_ns": [r["placed_ns"] for r in runs],
}
for name in names:
    series[f"lane_{name}_ns"] = [dict(r["lanes"])[name] for r in runs]
with (out / "processed" / "lane-summary.csv").open("w") as handle:
    handle.write("series,samples,min,median,max,mean,stdev\n")
    for name, values in series.items():
        handle.write(f"{name},{len(values)},{min(values)},"
                     f"{int(statistics.median(values))},{max(values)},"
                     f"{statistics.fmean(values):.1f},"
                     f"{statistics.stdev(values):.1f}\n")
PYTHON

echo "wrote ${OUT}"
```

## Expected output shape

One `portable` record per run:

```text
portable	w3.poly	2489514	4168207	4	7521 EbpfUser 21964 Wasm 22049 EbpfKernel 262291 VerilogEmulator	1
```

and one placement transcript per run whose salient rows are:

```text
placement: equation=... proof=ExhaustiveFixedCharge optimal=true ...
candidate: ... available=true reason=Ready target=Ebpf lane=EbpfUser ... configured-total-ns=...
candidate: ... available=true reason=InternalWasm target=Wasm lane=Wasm ... configured-total-ns=...
candidate: ... available=true reason=Ready target=Ebpf lane=EbpfKernel ... configured-total-ns=...
candidate: ... available=true reason=Ready target=Verilog("...") lane=VerilogEmulator ... configured-total-ns=...
routed: ... route=Backend outcome=offload target=Ebpf ... lane=EbpfUser ...
stats: regions=1 ... offload_attempts=1 offloaded_regions=1 fallback_regions=0 ...
2
```

The script above exits non-zero on any of: a lost or empty emission, the
pinned portable run not answering `2`, the placed run not answering `2`, a
kept-lane count below 3, the portable `Wasm` lane not being kept, an absent or
non-optimal proof, a routed lane that is not the cheapest kept lane, a
portable lane that is not strictly costlier than the routed one, or any region
completing on a fallback. The processed step additionally fails if the set of
kept lanes is not the same in every run.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| `data/raw/portable-records.tsv` | raw, exactly as produced | the 15 `portable` records |
| `data/raw/placement-run-01.txt` | raw, exactly as produced | the full placement transcript of run 1, including the unavailable candidates and the solver's own timings |
| `data/raw/emitted-artifacts.txt` | raw | the ten emission filenames and their byte sizes |
| `data/raw/ENVIRONMENT.txt` | raw provenance | host, toolchain, runner, affinity, concurrent load |
| `data/processed/portable-runs.csv` | processed | one row per run: both process clocks, the cost of each kept lane, and the portable-over-cheapest ratio |
| `data/processed/lane-summary.csv` | processed | min / median / max / mean / stdev for both process clocks and each kept lane |

Only run 1's placement transcript is kept; the other 14 were identical in
structure and differ only in their timing fields, which are already carried in
`portable-records.tsv`.
