# Engine parity — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

Does one `.poly` module produce the same answer through three structurally
different execution paths — a user-space eBPF lane, a bytecode interpreter,
and an internal Wasm engine — with no source change, no recompilation, and no
per-engine artifact?

That is a parity question. The timings are a by-product, and the largest risk
this directory carries is that someone reads them as a ranking. They are not
one, and the reasons are given below.

## What the numbers say

### Parity

45 executions, three engines, one artifact, one oracle. Every execution
printed `Hello, PolyASM!` and exited 0. The script aborts on the first
mismatch, and it completed.

### Timing

Median whole-process wall clock: `interpreter` 1 981 358 ns, `wasm`
2 387 165 ns, `ebpf` 2 500 911 ns. The spread between the fastest and slowest
engine medians is 1.262×.

Every series is noisy, and two separate effects are visible in the raw
records.

The first is a cold start on the very first process of the campaign. `ebpf`
runs first in each run's fixed order, and its run-1 sample is 4 455 112 ns —
78.1 % above its own median and 46.8 % above its next-largest sample. No other
sample in the campaign is anywhere near it. That single value is most of the
`ebpf` series' dispersion: stdev 544 227 ns on a median of 2 500 911 (21.8 %).

The second is host load rising over the campaign. Summing the three engines
per run, the total climbs from 6 527 091 ns at run 6 to 8 241 772 ns at run
14 — a 26 % drift with no engine-specific pattern. It shows up in all three
series at once: the samples more than 10 % above their engine's median are
runs 11 and 13–15 for `ebpf`, runs 9 and 12–15 for `interpreter`, and runs
10–15 for `wasm`. The coefficient of variation is 21.8 % (`ebpf`), 12.3 %
(`wasm`) and 9.8 % (`interpreter`); the campaign shared its 48-core host with
unrelated build-and-test work and nothing here is pinned, so that drift is not
attributable to the engines.

## What this establishes

**Engine parity for this module.** The same 718 bytes, unmodified, executed
correctly through three different engines, fifteen times each. No engine
required a different artifact and none produced a different answer. That is
the claim, and it holds without qualification on this host.

## What this does not establish

**No engine ranking.** Four independent reasons, each sufficient on its own:

- *The timed region is the whole process.* Process startup, dynamic linking,
  artifact load, decode, engine setup, execution and teardown are all inside
  it. For a program that prints one line, execution is a small minority of
  ~2.0–2.5 ms. Two engines that differ by a factor in *execution* would be nearly
  indistinguishable here, and two that differ only in *setup* would look like
  an execution difference.
- *There are no warmups.* None at all. The first run of the campaign pays cold
  costs that later runs do not, and with 15 samples that first run carries
  1/15 of the weight — visible directly in the `ebpf` run-1 sample, which is
  78 % above that engine's median.
- *Engine order is fixed, not alternated.* `ebpf` always runs first,
  `interpreter` second, `wasm` third, in every one of the 15 runs. Any
  position-dependent effect — cache warmth from the previous process,
  frequency ramping, page-cache state — accrues systematically to the same
  engine every time. `ebpf` occupies the worst position and is also the
  slowest measured; those two facts cannot be separated by this data.
- *The workload cannot distinguish engines.* A single message write, read-back
  and send. There is no loop, no arithmetic of consequence, no memory
  pressure. Per-instruction execution cost — the thing that actually differs
  between an interpreter, a JIT lane and a Wasm engine — is barely exercised.

**Nothing about the eDMA or ePipe path's cost.** The module writes to a
fixed-memory eDMA endpoint, reads back, and sends to ePipe, but the loopback
host copies into owned endpoint and pipe buffers. This is an ABI exercise, not
a zero-copy measurement, and no throughput figure can be extracted from it.

**Nothing about any engine on any other workload.** A module with float
arithmetic could not take the eBPF lane at all; a module with a hot loop would
shift the balance toward whichever engine amortizes its setup fastest. This
measurement generalizes to nothing beyond `hello.poly`.

## Confounds in this specific run

- **The host was busy, and it got busier.** An unrelated build-and-test
  workload occupied part of the same 48-core machine throughout, and the box
  was not quiesced for this campaign; the one-minute load average read
  immediately after the 45 executions was 9.93 on 48 cores. Nothing is
  CPU-pinned. The 26 % upward drift in per-run totals between runs 6 and 14 is
  the visible consequence, and it is the reason the per-engine coefficients of
  variation sit between 9.8 % and 21.8 %.
- **`date +%s%N` is not a monotonic clock.** The wall clocks are subject to
  any clock adjustment during the run. Nothing in the data suggests one
  occurred; the risk is noted rather than excluded.
- **A `production`-profile runner, and only that.** The `polytime` binary was
  built with `--profile production` (`release` plus `lto = "fat"`,
  `strip = true`, `debug = false`); no figure here comes from any other
  profile. That removes the optimization caveat that a debug build would carry,
  but it does not make the timings comparable between engines — the four
  reasons above are all properties of the measurement, not of the compiler
  settings. An interpreter's dispatch loop and a JIT lane's code generator
  respond very differently to host optimization, so these absolute numbers do
  not transfer to a differently built host either.
- **Fifteen samples, one campaign, one host.** No replication.

## Verdict

Parity holds: one artifact, three engines, 45 executions, one answer. The
accompanying timings are recorded faithfully and support no comparison between
the engines — the timed region is dominated by process overhead, there are no
warmups, and engine order is fixed rather than alternated, so the slowest
measured engine is also the one permanently in the first, coldest position. An
engine comparison would need a workload whose execution dominates the timed
region, warmups, order alternation, and a monotonic in-process clock.
