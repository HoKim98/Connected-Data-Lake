# ePipe exact-contract replay and fresh-current performance

A zero-copy shared-region transport campaign. A producer fills a shared region
and a consumer drains it, and the consumer is measured in five arms:

| Arm | What drains the region |
| --- | --- |
| `guest` | the scalar ePipe guest module, executed by the harness-free PolyASM adapter |
| `host` | the runner's own in-process consumer, no guest |
| `window` | a sliding-window fold over the region, no channel |
| `pipe` | the same fold, staged through a Unix pipe |
| `tcp` | the same fold, staged through a TCP socket |

The `window`, `pipe` and `tcp` arms are the copy-cost controls the `guest` arm
is measured against. The metric is **elapsed nanoseconds on
`CLOCK_MONOTONIC_RAW`**, bounded by the timing boundary
`prepared-before-first-peer-spawn-through-declared-peer-completion`, recorded
by a linked `dynstat` `TrialTimer`.

> ## Status of this directory
>
> **No run of this campaign is recorded here.** No measurement exists in this
> directory. [`RESULTS.md`](RESULTS.md) contains no numbers, and
> [`ANALYSIS.md`](ANALYSIS.md) explains what is and is not knowable without
> them.
>
> The harness is present and complete, and the reproduction command below is
> exact. What is missing is a completed run on hardware that satisfies the
> preconditions, which are substantial and are listed in full.

## What the campaign does

Harness: `hack/polyasm/epipe_exact_campaign.py`. Report schema
`polyasm-epipe-functional-replay-fresh-performance-v1`.

It has two halves that must not be conflated:

1. **Functional replay.** It reads two immutable configuration contracts and
   three campaign driver sources as *semantic authorities*, verifies each
   against a recorded SHA-256, and replays their fixed schedules directly —
   invoking the producer, the provider and the transport controls itself. It
   does not execute the original campaign binaries, does not invoke Cargo, and
   does not invoke a shell. Its report states
   `historical_binary_executed: false` and
   `historical_performance_identity_claimed: false`.
2. **Fresh-current performance.** Only the consumer is swapped: the guest arm
   runs through the PolyASM adapter. All timing describes the current host. The
   report records `historical_performance: {"status": "blocked"}` with the
   reason that the original toolchain, service manager, kernel and hardware are
   not reproducible, so no historical comparison is made.

### Campaign shape

From the primary contract `epipe-primary-tpds-v4`:

| Parameter | Value |
| --- | ---: |
| stream bytes | 1 073 741 824 (1 GiB) |
| region bytes | 16 777 216 (16 MiB) |
| chunk bytes | 65 536 (64 KiB) |
| credits | 16 |
| ring capacity | 16 |
| pool minimum chunks | 16 |
| window slots | 16 |
| blocks | 12 |
| repetitions per block | 5 |
| warmups per block | 1 |
| arms | 5 |
| placements | `adjacent`, `fabric` |
| capability | 23 |
| schedule seeds | `9127`, `9073613512604113425` |
| input seeds | `11400714819323198485`, `460495345468891366` |
| arm timeout | 300 000 ms |
| peer timeout | 30 000 ms |
| kill grace | 5 000 ms |
| poll interval | 5 ms |
| timing clock | `CLOCK_MONOTONIC_RAW` |

The primary phase is therefore **2 880 rows**: 4 placement/seed cells × 2 folds
(FNV, CRC32C) × 12 blocks × (1 warmup + 5 repetitions) × 5 arms.

From the auxiliary contract `epipe-auxiliary-tpds-v15`, four further phases run
after the primary: `profile`, `futex`, `size`, `geometry` — memory-residency
profiling at three stream sizes (1 MiB, 64 MiB, 1 GiB) across two folds, a
futex-pair trace with a contended control, a size sweep, and a geometry sweep.

A capability phase runs one positive case and thirteen typed negative cases.

### Immutability enforcement

The harness verifies five protected inputs against recorded SHA-256 digests
before it starts and re-verifies them at the end, along with the resolved
source closure, the execution artifacts and the payloads. Any drift fails the
campaign:

| Protected input | Role |
| --- | --- |
| `contrib/cxl-experiments/config/epipe-primary-tpds-v4.conf` | primary contract |
| `contrib/cxl-experiments/config/epipe-auxiliary-tpds-v15.conf` | auxiliary contract |
| `contrib/cxl-experiments/src/bin/epipe_primary_campaign.rs` | primary driver semantics |
| `contrib/cxl-experiments/src/bin/epipe_capability_campaign.rs` | capability driver semantics |
| `contrib/cxl-experiments/src/bin/epipe_auxiliary_campaign.rs` | auxiliary driver semantics |

It also captures a fresh-environment provenance record at the start and again
at the end and fails if they differ.

## Preconditions

These are the reason no run is recorded here. All of them must hold.

| Precondition | Detail |
| --- | --- |
| **Disk and time** | 1 GiB streams × 2 880 primary rows, plus four sweep phases. Each of the 14 nested size/geometry primary cells carries its own 1 740-second deadline. |
| **`systemd-run`** | Required as a CLI argument. The auxiliary profile phase runs the consumer inside a transient scope with `--property=MemoryAccounting=yes` and reads cgroup memory and PID peaks back. Both `systemd-run` and a `systemctl` beside it must be executable regular files. |
| **`strace`** | Required as a CLI argument, for the futex-pair trace. |
| **cgroup v2 with memory accounting** | The profile phase asserts direct cgroup membership by bracketed live PGID and PID start ticks, and requires `pids.peak`. |
| **Landlock** | The profile phase applies and checks Landlock write-root restrictions. |
| **CPU sets** | Producer and consumer CPU sets are supplied through the contract; `adjacent` and `fabric` placements need distinct topological positions to be meaningful. |
| **Child subreaper** | The harness makes itself a subreaper, sets `SIGKILL` parent-death on every direct child, and fails if any descendant escapes its process group. Running it under a supervisor that interferes with this will fail the campaign. |
| **Built artifacts** | Six binaries/modules must already exist and be regular non-symlink files: the runner, the adapter, the PolyASM guest module, `foldpipe`, `foldwindow`, and the two systemd tools. |
| **The `production` profile** | Every Cargo artifact the campaign consumes — the runner, `foldpipe`, `foldwindow`, the adapter test binary, and the PolyASM guest module — is built with `--profile bench`, which inherits `release` and adds `lto = "fat"`, `strip = true` and `debug = false`. All five were verified to build at that profile on 2026-08-25: the guest produced an 8 184 705-byte `demo_epipe_guest.poly`, and the adapter linked in 1 m 31 s to a 3 746 760-byte test binary. The campaign itself was still not run, for the reasons above. |
| **Fresh, unchanged environment** | The provenance record taken at the start must equal the one taken at the end. |

The harness reads **no** environment variable from the operator. Every
`POLYASM_EPIPE_*` name is *set by* the harness for its child processes; none is
an input you supply. All inputs are the eleven command-line paths below.

## Reproduction script

```bash
#!/usr/bin/env bash
# Run the ePipe exact-contract campaign. Every path below must exist and be a
# regular, non-symlink file; --work-dir, --output and --report must NOT exist.
set -euo pipefail

REPO="$(pwd)"
OUT="${OUT:-/tmp/epipe-exact-$(date +%Y%m%dT%H%M%S)}"
mkdir -p "${OUT}"

# 1. Build the six artifacts the campaign consumes, all at --profile
#    production. The producer/runner and the fold controls come from the
#    experiment crate; the guest module is built for the PolyASM target with
#    the bootstrapped toolchain; the adapter is the epipe_exact_adapter test
#    binary of the host crate.
cargo build --locked --profile bench \
    -p demo-cxl-guest-runner --bin cxl-guest-runner
cargo build --locked --profile bench \
    -p cxl-experiments --bin foldpipe --bin foldwindow
CARGO_TARGET_DIR="${OUT}/guest" cargo +polyasm-stage1 build --locked \
    --profile bench \
    --target polyasm-unknown-unknown -p demo-epipe-guest
# The adapter target declares required-features = ["epipe-runtime"]; plain
# `runtime` is rejected by Cargo before anything is compiled.
cargo build --locked --profile bench -p polyasm-host \
    --features epipe-runtime --test epipe_exact_adapter

TARGET="$(cargo metadata --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
ADAPTER="$(find "${TARGET}/release/deps" -maxdepth 1 -type f -perm -u+x \
    -name 'epipe_exact_adapter-*' ! -name '*.d' | sort | tail -1)"

# 2. Run the campaign. --work-dir, --output and --report are created by the
#    harness and must not already exist; --work-dir and --output must share a
#    common write root that is not "/".
python3 hack/polyasm/epipe_exact_campaign.py \
    --repo "${REPO}" \
    --runner "${TARGET}/release/cxl-guest-runner" \
    --adapter "${ADAPTER}" \
    --polyasm-module "${OUT}/guest/polyasm-unknown-unknown/release/demo_epipe_guest.poly" \
    --foldpipe "${TARGET}/release/foldpipe" \
    --foldwindow "${TARGET}/release/foldwindow" \
    --strace /usr/bin/strace \
    --systemd-run /usr/bin/systemd-run \
    --work-dir "${OUT}/work" \
    --output "${OUT}/evidence" \
    --report "${OUT}/report.json"

# 3. The report is canonical JSON on one line. Pretty-print a copy for reading;
#    keep report.json itself byte-for-byte as produced.
python3 -m json.tool "${OUT}/report.json" > "${OUT}/report.pretty.json"
echo "wrote ${OUT}"
```

## Expected output shape

On success: exit 0, an evidence directory at `--output` (mode 0700), and a
single-line canonical JSON document at `--report` whose top-level keys include

```text
schema                          polyasm-epipe-functional-replay-fresh-performance-v1
status                          "pass"
functional_replay               authority / historical_binary_executed / scope
fresh_current_performance       authority / boundary
historical_performance          {"status": "blocked", "reason": ...}
process_supervision             subreaper, pdeathsig, escaped/adopted counts
timing                          clock, boundary, timeouts, poll interval
lane_qualification              schema polyasm-epipe-lane-qualification-v1
primary                         the 2 880-row primary phase
capability                      1 positive + 13 typed negative cases
auxiliary_profile               memory residency across three stream sizes
auxiliary_futex                 the producer/guest futex pair and its control
auxiliary_sweeps                the size and geometry sweeps
protected_sha256                digests of the five protected inputs
execution_artifact_sha256       digests of the eight execution artifacts
payload_artifact_sha256         digests of the generated payloads
evidence_manifest               path, digest and artifact count
fresh_environment_start/_end    must be equal
```

On failure: exit 2 and one line on stderr beginning
`epipe_exact_campaign: `.

Any of the following aborts the campaign rather than degrading it: a protected
input whose digest differs, a source-closure or artifact digest that changes
during the run, a fresh-environment record that differs between start and end,
an escaped or adopted descendant, a symlinked input, an existing `--work-dir` /
`--output` / `--report`, a `--work-dir` and `--output` whose common write root
is `/`, or a primary/auxiliary contract pair whose arm timeouts disagree.

## Files

| Path | Kind | Content |
| --- | --- | --- |
| — | — | there is no `data/` directory: no run is recorded, so there is nothing to store |

A completed run would populate `data/raw/` with the harness's `--report` JSON
and the `--output` evidence tree exactly as produced, and `data/processed/`
with per-arm and per-cell tables derived from the primary rows.
