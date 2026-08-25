# RV32I dual-model co-verification throughput — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

Does this lockstep co-verification path sustain a higher verified-instruction
rate than the fastest speed FERIVer (<https://arxiv.org/pdf/2504.05284>)
reports for itself?

That question has two halves: a number, and an argument that the number is
comparable. The measurement settles the first half cleanly. The second half is
a claim about how the two harnesses are built, and it is weaker than the
number looks — that is the substance of this analysis.

## What the numbers say

Every one of the 252 samples exceeds 5 310 000 instructions per second. The
worst single sample in the whole campaign is 10 464 058 instr/s, **1.971×**
the baseline; the campaign median is **2.813×** it. The margin is not carried
by a favourable cell: the *cell* minima run from 1.971× (md5 at 20 % error) to
3.040× (md5 at 0 %), and the weakest cell minimum is still nearly double.

The ordering is therefore not in doubt at this measurement's own boundary.
Nothing in the data set is close to the threshold, and no cell needs a
statistical argument to separate it — the separation is a factor of two, not a
few percent.

Two secondary shapes are worth naming:

- **Error injection costs throughput, monotonically and cheaply.** Within each
  workload, median throughput falls as the injected error rate rises: ssort
  16 322 850 → 13 748 452 (−15.8 %), qsort 16 111 220 → 13 774 025 (−14.5 %),
  md5 16 408 344 → 14 807 107 (−9.8 %) from 0 % to 50 %. Half the instructions
  mismatching costs at most a sixth of the throughput, which is what one would
  expect if the mismatch path is a compare-and-record rather than a rollback
  or a re-execution. It also confirms the injected faults are doing real work:
  a label with no execution behind it would be free.
- **Three cells carry a long left tail; the rest are tight.** md5 at 20 % has
  stdev 1 167 642 against a mean of 14 725 579 (7.9 %), md5 at 50 % has
  610 452 against 14 654 321 (4.2 %), ssort at 10 % has 446 799 against
  15 136 068 (3.0 %). Every other cell is below 0.6 %, seven of them below
  0.5 %. In all three noisy cells the median sits within 0.3 % of the maximum
  while the minimum is 13 % to 31 % below the median — one or two slow samples
  pulling a tail, not a broad spread. That is the signature of external
  interference on a shared host, not of workload variance; see the confounds
  below.

## What this establishes

Within the surface the harness measures, the dual-model RV32I co-verification
path sustains a rate that strictly exceeds the highest verification speed
FERIVer's paper reports for any workload at any error rate, at every one of
the twelve published workload × error-rate cells, on every one of 21 samples
per cell.

The *kind of work* being counted is real, not an accounting trick:

- both models execute every raw 32-bit RV32I instruction — a functional ISS
  and an independently decoded RTL-style FSM — so the numerator is not a
  decode-only or trace-replay count;
- the arbiter compares all 33 architectural state words at every instruction
  boundary, and the identity `compared_state_words = verified_instructions ×
  33` is asserted on each sample, so comparison work cannot be silently
  dropped to inflate the rate;
- the observed mismatch counts equal the injected error rate's prediction
  exactly (interval 10 / 5 / 2 for the 10 % / 20 % / 50 % cells, none at 0 %),
  so the fault injection is executed and observed rather than declared;
- each workload's final result is checked against a fixed expected value, so a
  model that stopped simulating correctly would fail rather than run fast.

## What this does not establish

**FERIVer was not run.** No head-to-head execution took place. The comparison
is against a constant lifted from the paper's prose. FERIVer's own measurement
ran on its own host, its own DUT, and its own workload images; nothing here
controls for any of that. A 2× ratio against a number from another machine is
an ordering claim about published figures, not a controlled speedup.

**The workloads share labels, not binaries.** FERIVer publishes neither its
`workload.mem` bytes nor its sources, inputs, or per-cell instruction counts.
The three images measured here are independent programs bearing FERIVer's
three published labels: `ssort` orders the six suffixes of `banana`, `qsort`
is an in-place quicksort over eight words, `md5` is one 64-round MD5 block
over `abc`. Label parity and matrix-position parity are all that is claimed;
algorithm, input and binary identity are not. Two programs both called
"quicksort" can differ several-fold in instruction mix, and
instructions-per-second is sensitive to mix.

**The baseline is a peak, so this is a floor-against-ceiling comparison.**
5.31 MIPS is the *best* speed FERIVer's section 4.2 reports, so a cell above
it is above every cell the paper plots. That direction is deliberately
conservative and it is the right one — but it also means the ratio says
"above the published ceiling", not "2× faster than FERIVer on average". The
paper does not publish per-cell speeds in a form this harness could consume,
so the average comparison is unavailable, not omitted.

**The RTL side is a software state machine, not synthesized hardware.** It is
an internally implemented RTL-style FSM with no external execution runtime.
No claim is made that any hardware design was synthesized on the measurement
host, and a co-verification tool's value depends partly on what it can drive —
which this measurement does not touch.

**The absent framework stages are asserted, not timed.** Before timing, the
harness asserts that its measured path covers FERIVer's dual-model
architectural observation surface and removes FERIVer's published transport,
QEMU, replay and reconstruction stages. Those are structural predicates over
an architecture description, not a measurement of the same tool with and
without those stages. If the throughput advantage comes mostly from the absent
stages rather than from the verification core, this data cannot separate the
two, because the stages were never present to be timed.

## Confounds in this specific run

- **The host was busy.** An unrelated build-and-test workload occupied part of
  the same 48-core machine throughout; the 1-minute load average at launch was
  9.49. The benchmark pins itself to one CPU and re-asserts the pinning after
  every cell, so it cannot be migrated, but it can still be preempted on that
  CPU and its caches can still be disturbed by neighbours. This is the most
  plausible source of the three long left tails noted above.

  The direction of that confound favours honesty: interference makes measured
  throughput *lower*, so the recorded minima are conservative with respect to
  the comparison. It would matter if a cell were near the threshold. None is.
- **One host, one CPU, one campaign.** No second machine, no second CPU, no
  repeat. Everything here is a single campaign on one Intel Xeon Silver 4310
  at 2.10 GHz. Cross-machine variance is unmeasured.
- **`lto = "fat"`, `debug = true`.** The measured binary carries debug
  information. That does not change code generation, but it is not
  byte-identical to a stripped release build.
- **`black_box` bounds, but does not eliminate, optimizer effects.** The
  verifier and the mismatch policy pass through `black_box` and the result is
  consumed by `black_box`, so the compiler cannot delete the verification. It
  can still specialize across the repetition loop in ways another
  implementation's build could not. That is a legitimate implementation
  advantage rather than an artefact, but it is an advantage of *this
  implementation*, not of the RV32I work being counted.
- **Repetition inflates each sample to at least 250 000 instructions.** A
  sample is a loop of complete verifications, not one long program. Per-run
  setup (`verifier.reset()`) is inside the timed region and is amortized
  differently for each workload, since the repetition count is
  `ceil(250 000 / instructions_per_run)`. Cross-workload comparison of the
  absolute rates is therefore slightly unfair to the shorter programs; the
  comparison against the baseline, which is per-cell, is not affected.

## Verdict

The measurement supports the claim at the strength the harness states it: **at
every workload × error-rate cell FERIVer publishes, the worst of 21 samples
exceeds the paper's peak reported verification speed, by a factor between 1.97
and 3.04.** It does not support — and this directory does not assert — a
controlled head-to-head speedup over FERIVer's implementation on identical
binaries and hardware. Closing that gap requires FERIVer's workload images,
which the paper does not publish.
