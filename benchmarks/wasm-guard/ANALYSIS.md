# Wasm memory-guard elision — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

Does removing the memory-bounds checks that a static safety proof discharges
make the *same bytecode* run measurably faster, and by how much? The
benchmark is constructed so that the answer cannot be confounded by a
different program: the two compared artifacts are byte-identical and differ
only in the guard plan installed over them.

## What the numbers say

The guarded artifact is slower in **21 of 21** pairs — not 16 of 21 (the
harness's own supermajority bar), not 20 of 21. Every pair, in both arm
orders.

The central estimate is a **3.0 % penalty for retaining the guards**. The
ratio of the two medians is 1 030 416 ppm; the median of the 21 per-sample
ratios is 1 029 970 ppm. Those two summarizations agree to within 0.05
percentage points, which is itself evidence that the effect is not an artefact
of one summarization choice.

In absolute terms the difference of medians is 380.5 ns per entry invocation
across 256 elided accesses: **about 1.49 ns per elided guard**. On a 2.10 GHz
processor that is roughly three cycles per bounds check, the order of
magnitude a compare-and-branch bounds check should cost. The figure is
physically plausible rather than suspiciously large.

The paired-saving distribution is tight where it matters: q1 = 28 483 ppm,
median = 29 098 ppm, q3 = 30 234 ppm. The inter-quartile band spans 1 751 ppm,
3.0 % *of the saving* either side of the median, so the harness's "median
saving must exceed sample noise" assertion passes by a factor of 25.6
(1 136 ppm of noise against 29 098 ppm of signal).

## Why this is a clean measurement

Three properties of the harness make this stronger than a typical
before/after timing:

- **The two artifacts are byte-identical.** `assert_eq!(automatic.bytes(),
  guarded.bytes())` runs before any timer. There is no recompilation at a
  different optimization level, no different instruction selection, no
  different module. The only difference is the guard plan installed over the
  same decoded bytecode, so instruction count is held equal by construction
  rather than by argument.
- **The comparison is paired and order-alternated.** Each sample times both
  arms back to back; even samples run `Automatic` first, odd samples run
  `Guarded` first, in warmup and in measurement alike. A first-leg cache or
  frequency advantage therefore cancels across the campaign rather than
  accruing to one arm. With 11 pairs in one order and 10 in the other, and all
  21 pointing the same way, order is not the explanation.
- **A residual guard is present in both arms.** The workload deliberately
  keeps one access the analyzer cannot bound, so this is not "guards" against
  "no guards at all" — it is 257 guards against 1. The difference measures the
  256 *provably removable* guards specifically, with the unprovable one held
  constant.

## What this establishes

Removing the guards a static memory-safety proof discharges makes the same
bytecode measurably faster: **3.0 % on this workload, in every one of 21
paired trials, in both arm orders.** Because the byte streams are identical,
the improvement cannot be attributed to a different program; it is
attributable to the guard plan alone. That is a causal claim, not a
correlation, and it is the claim the experiment was built to isolate.

## What this does not establish

**3.0 % is a property of this workload, not of the runtime.** The workload is
maximally favourable to the effect by construction: 256 of 257 memory accesses
are provably in bounds, they all target a single constant address so they all
hit the same cache line, and the function body is otherwise almost nothing.
Guard cost as a *fraction of runtime* scales with memory-access density. Real
guest code with arithmetic, control flow and calls between its loads will show
a smaller fraction; code with few provable accesses will show almost none.
Nothing here bounds the effect on any real guest, and no such claim is made.

**The per-guard figure is the more transferable one, and it is still a single
point.** 1.49 ns per elided guard, on one microarchitecture, at one address,
with perfect cache locality and a perfectly predicted bounds branch. A guard
whose branch mispredicts, or whose bound must be reloaded, costs more. This
measurement cannot say how much more.

**Most of the measured time is not the guards.** 12 511 ns per invocation for
257 memory accesses is roughly 48 ns per access, far above the cost of a
load/store pair. The bulk of the 12.5 µs is invocation overhead — entry
dispatch, argument marshalling, limit handling — not the measured body. That
does not invalidate the paired difference, since the overhead is identical in
both arms and cancels exactly; but it does mean "3.0 %" is 3.0 % of a number
that is mostly overhead. Expressed against the memory work alone the elision
would look far larger; against a realistic guest, far smaller. Neither
reframing is measured here.

**Soundness is not tested here.** The benchmark checks the returned value on
every invocation, so a grossly wrong elision would fail. It does not test that
the elision is *safe* — that no out-of-bounds access can escape when the
guards are gone. A faster artifact that dropped a guard it should have kept
would score identically on this benchmark. Soundness belongs to the static
proof and to correctness testing; a performance measurement cannot substitute
for either.

## Confounds in this specific run

- **The host was busy.** An unrelated build-and-test workload occupied part of
  the same 48-core machine throughout. The benchmark pins itself to one CPU
  and re-asserts the pinning, so it cannot migrate, but it can be preempted
  there.

  Three samples carry exactly that fingerprint:

  | Sample | Anomaly | Effect on the reported saving |
  | ---: | --- | --- |
  | 11 | `guarded` 268 231 477 ns, 4.0 % above the guarded median | inflated to 66 029 ppm |
  | 13 | `automatic` 256 945 742 ns, 2.7 % above the automatic median | deflated to 5 384 ppm |
  | 14 | `automatic` 255 149 674 ns, 2.0 % above the automatic median | deflated to 13 546 ppm |

  Interference lands on whichever arm happens to be running, so it pushes the
  saving in *both* directions — which is what the table shows, and which is
  why a one-sided explanation of the effect by interference does not work.
  Crucially, sample 13, the worst case for the claim, still has the guarded
  arm slower. The effect survives the noise rather than being produced by it.
  The quartiles are untouched: q1 = 28 483 ppm sits far above sample 13's
  5 384 ppm, so all three outliers lie outside the inter-quartile band and none
  of them sets a reported quartile.
- **Standard deviation is the wrong summary for this data** and is reported
  only for completeness. The saving series has stdev 10 580.6 ppm against a
  median of 29 098 ppm, driven almost entirely by samples 11, 13 and 14. The
  quartile band (28 483 / 29 098 / 30 234) describes the other 18 samples
  honestly; the standard deviation does not.
- **One host, one CPU, one run, one microarchitecture.** No cross-machine
  replication. Guard cost is a microarchitectural quantity and should be
  expected to vary across processors.
- **`lto = "fat"`, `debug = true`.** The measured binary carries debug
  information and is not byte-identical to a stripped release build.
- **Two arms, one process.** Both artifacts live in the same process and the
  same address space, and the second arm of each pair runs with the first
  arm's cache state behind it. Alternating the order distributes that effect
  evenly rather than removing it.

## Verdict

The performance effect of proven-safe guard removal **was observed**: it is
unidirectional across every paired trial, it survives the run's three
interference outliers, and it is causally isolated to the guard plan because
the compared byte streams are identical. The magnitude — 3.0 % here, about
1.49 ns per elided guard — is a property of a deliberately guard-dense
microbenchmark and must not be quoted as a whole-guest speedup.
