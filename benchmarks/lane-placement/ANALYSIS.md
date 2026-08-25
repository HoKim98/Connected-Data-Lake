# Automatic lane placement — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

Two properties are usually traded against each other: a program that runs
everywhere, and a program that runs fast. This benchmark asks whether one
bytecode file can hold both at once — emitting to ten targets *and* routing
itself to a lane proven cheapest — without the portable lane being dropped to
buy the speed.

That is a compound question, and the answer separates cleanly into a strong
part and a weak part.

## What the numbers say

### Emission

Ten targets, ten non-empty artifacts, one module. The Wasm emission is 81
bytes; the Verilog board emissions are 4 280–4 308 bytes; the three native
architectures are 520–536 bytes. Nothing was lost and nothing collapsed to an
empty file.

### Placement

Every one of the 15 runs behaved identically on every structural property:
four lanes kept available, `optimal=true` under an exhaustive fixed-charge
proof, the route an `offload` to `EbpfUser`, `fallback_regions=0`, and the
answer `2` from both the pinned portable run and the placed run.

Across 15 runs the `EbpfUser` lane costs a median 7 685 ns, `Wasm` 21 489 ns,
`EbpfKernel` 21 999 ns and `VerilogEmulator` 258 213 ns. `EbpfUser` is the
cheapest lane in all 15 runs and `VerilogEmulator` the costliest in all 15.
The two middle lanes are not separated: their medians differ by 510 ns, and
the full ordering is `EbpfUser < Wasm < EbpfKernel < VerilogEmulator` in 9
runs and `EbpfUser < EbpfKernel < Wasm < VerilogEmulator` in the other 6. The
routed lane is a median **2.849×** cheaper than the portable lane it kept
available, with the ratio never below 2.530.

Lane cost stability is uneven: `VerilogEmulator` has stdev 6 847 ns on a
median of 258 213 (2.7 %) and `EbpfUser` 449 on 7 685 (5.8 %), while
`EbpfKernel` is 1 892 on 21 999 (8.6 %) and `Wasm` 2 452 on 21 489 (11.4 %).
The `Wasm` series' largest sample is run 10's 29 159 ns, 35.7 % above its
median and the largest single-sample deviation in the campaign; that outlier
makes run 10's ratio 3.656, the campaign maximum, and it moves the ratio in
the *favourable* direction, so the honest headline is the median 2.849× or the
minimum 2.530×, not the maximum.

### The two process clocks

The placed process is a median 1.629× longer than the pinned one — a median
gap of 1 545 141 ns. That is expected and is not a regression: the placed run
additionally times all four lanes and solves the placement problem before
executing anything. Run 1's transcript shows what the solver itself costs —
`objective-ns=25 518`, of which `region-ns=21 603` — which is under 26 µs
against a process difference of over a millisecond. The process gap is
therefore dominated by something other than the solver.

## What this establishes

**Portability was not traded away for the routing.** The placer kept the
portable Wasm lane `available=true` in every run, and that same lane, run
directly with `--engine wasm`, produced the correct answer in every run. The
lane is not merely listed as reachable — it is exercised and it answers.

**The route is a proven minimum, not a sorted-list artefact.**
`proof=ExhaustiveFixedCharge optimal=true` with `available-states=16` and
`available-evaluations=64` says the solver enumerated the state space rather
than taking the first entry of an ordering. The routed lane is also, as a
separate check, the cheapest of the four kept lanes in every run.

**Nothing fell back.** `fallback_regions=0` in all 15 runs, with
`offload_attempts=1` and `offloaded_regions=1`. The single region completed on
the lane it was routed to; the portable lane's availability was insurance that
was never drawn on.

**The costs are measured, not configured.** The four kept lanes are
`generation=2`, carry `region-telemetry-available=true`, and use
`regional-accounting=ExactPerVisitInclusive`. The contrast is visible inside
the same transcript: the four `BootstrapDeferred` generation-1 candidates
carry round configured estimates — 18 935 000 000 ns and 87 718 000 000 ns —
that are six orders of magnitude above the measured ones and are obviously not
observations. The kept lanes' costs are not of that kind.

## What this does not establish

**The lane costs are the placer's own measurements, not an independent
timing.** `configured-total-ns` is what the runtime measured for itself while
deciding. This benchmark verifies that the decision is internally consistent —
that the cheapest measured lane is the one routed to, under a proof of
optimality — but it does not independently time the kept lanes with an
external clock and confirm the ordering. A systematic bias in how one lane is
self-timed would be invisible here.

**2.849× is one function on one host.** The workload is
`uint32_t w3(void) { return 2; }`. It has no loop, no memory traffic, no
branch. Lane costs for real work will not be in this ratio, and the *ordering*
itself is workload-dependent: a function with float arithmetic could not take
the eBPF lane at all, and one dominated by data movement could invert the
ordering. The middle of the ordering is already unstable within this campaign
— `Wasm` and `EbpfKernel` swap places between runs — so only "cheapest" and
"costliest" are safe to read off it. Nothing here generalizes the 2.849× to
any other program.

**The two process clocks are not a speedup measurement and must not be read
as one.** They time two different jobs — one execution, versus lane timing
plus solving plus execution. The placed process being 1.629× longer is the
cost of *deciding*, paid once, for a program whose execution is microseconds.
Amortization over a real workload is the entire point of the mechanism and is
not measured here.

**Five of the nine candidates were unavailable on this host, for reasons that
are environmental rather than intrinsic.** `Native(X86_64)` was
`PrepareRejected`; four more were `BootstrapDeferred`. Which lanes a host
keeps is a property of that host: the generation-2 `EbpfKernel` candidate was
`Ready` here, with `runtime-fingerprint=polyasm-raw-bpf-syscall-v1`, and on a
host without a reachable kernel BPF path it reports
`EnvironmentUnavailable` instead and three lanes are kept. The four-lane
result is a property of this environment, not of the placer, and the placer's
behaviour — keep the portable lane, prove the minimum, route to it, never fall
back — is what does not depend on the count.

**`optimal=true` is optimality over the kept lanes under the stated cost
equation.** It is not a claim that the cost equation is the right model, nor
that a lane the placer could not see would have been cheaper. The proof is
sound over what it was given.

## Confounds in this specific run

- **No warmup and no CPU pinning, on a host that was not quiesced.** The
  script performs neither. All 30 processes were subject to scheduling on a
  48-core host that also carried an unrelated build-and-test workload
  throughout; the one-minute load average read immediately after the campaign
  was 4.91 on 48 cores. This is visible in the process clocks — the pinned
  series has stdev 134 177 ns on a median of 2 554 588 (5.3 %), with run 9 the
  only sample more than 7 % above the median.

  The lane costs are less affected on the two extreme lanes (2.7 % and 5.8 %
  stdev) because they are measured inside the process by the runtime rather
  than around it by `date`; the two middle lanes are noisier (8.6 % and
  11.4 %), which is why they cannot be ordered against each other here.
- **`date +%s%N` bounds the process clocks, not a monotonic timer.** The two
  wall clocks are subject to any clock adjustment during the run. Nothing in
  the recorded data suggests one occurred, but the lane costs — which are the
  load-bearing numbers — do not depend on this clock at all.
- **A `production`-profile runner, and only that.** The `polytime` binary was
  built with `--profile production` (`release` plus `lto = "fat"`,
  `strip = true`, `debug = false`); no figure here comes from any other
  profile. The lanes are not affected equally by host optimization, and run 1's
  decomposition shows why: the `EbpfUser` lane's cost is dominated by
  `variable-ns-per-visit` (3 606 of a 7 521 total) while the `Wasm` lane's is
  dominated by `activation-setup-ns` (17 805 of 21 964). A differently built
  host moves those two components differently, so the 2.849× ratio belongs to
  this profile and does not transfer to another.
- **One placement transcript retained out of 15.** The other 14 were verified
  to have identical row structure, and their lane costs are carried in
  `portable-records.tsv`, but their full transcripts were not kept. A reader
  who wants to check a per-candidate field other than `lane` and
  `configured-total-ns` on runs 2–15 cannot do so from this directory.
- **The kept-lane set is a property of this host at this moment.** The
  generation-2 `EbpfKernel` candidate was `Ready` in all 15 runs of this
  campaign. Whether it is reachable is an environment question, and a host on
  which it is not would keep three lanes and produce a different lane table.
- **The `Native(X86_64)` rejection is unexplained by the data.**
  `reason=PrepareRejected` with `configured-total-ns=0` says the lane was
  refused during preparation, not that it was costed and lost. Whether a
  native lane would have beaten `EbpfUser` on this function is not answered
  here.

## Verdict

For this module on this host, high performance and portability were held
simultaneously rather than traded: all ten emissions succeeded, the portable
lane stayed available and answered correctly, and the module still routed —
under an exhaustive optimality proof, with zero fallbacks — to a lane the
runtime measured a median 2.849× cheaper than that portable lane. The
mechanism is demonstrated; the magnitude belongs to a five-instruction
function and generalizes to nothing.
