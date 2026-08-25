# ePipe stale-descriptor containment — analysis

Interpretation of [`RESULTS.md`](RESULTS.md). Every figure cited here appears
there with its origin.

## The question

A descriptor-passing transport is zero-copy precisely because the consumer
reads the producer's buffer in place. The cost of that design is a specific
failure mode: a slot recycled while a stale descriptor still names it. The
question is whether that failure is *contained before the data escapes*, or
merely *detected afterwards*.

Those two are very different properties and the measurement separates them
cleanly. A whole-stream checksum detects the corruption; it does not prevent
the poisoned bytes from being handed to downstream code first.

## What the numbers say

Four results, all at the extremes of their range:

- **Ungated: 200/200 poisoned buffers forwarded.** Without the epoch gate,
  every single trial forwarded the recycled buffer downstream. This is not a
  rare race that a stress test occasionally catches — the trial constructs the
  condition deterministically, and the ungated path fails it every time.
- **Gated: 0/200 forwarded.** With the point-of-use epoch gate armed, nothing
  was forwarded in any trial.
- **False positives: 0/200.** On streams with correct epochs throughout — six
  publications per trial — the gate never fired. It is not achieving
  containment by rejecting everything.
- **Out-of-range: 200/200 rejected.** Eight seed-derived hostile indices per
  trial, spanning every magnitude above the pool, published while a legitimate
  buffer was in flight. Every one was rejected by the point-of-use bounds
  check, with no crash.

The control matters as much as the arms: **`bytes_actually_differ` is 200/200**.
Had the recycled bytes coincidentally matched the intended bytes, the trial
would have been vacuous. They differed in every trial, so the ungated forward
really was a forward of wrong data.

And **`eof_fnv_eventually_detects_bare` is also 200/200** — the trailing
whole-stream fold caught the corruption every time. That is precisely the
point: end-of-stream detection has a perfect detection rate and a perfect
*containment failure* rate. Detection and containment are orthogonal, and this
run measures both simultaneously.

## What this establishes

**The epoch gate converts a detect-after-the-fact property into a
contain-before-emit property, at zero measured false-positive cost.** The pair
(200/200 → 0/200 forwarded, 0/200 false positives) is about as unambiguous as a
200-trial binary experiment can be. There is no threshold to argue about and no
distribution to summarize.

**The bounds check is observed firing on hostile input.** This is stronger
than the usual form of such a claim, which argues from an attach-time snapshot
that out-of-range indices cannot occur. Here the check is exercised 1 600 times
(200 trials × 8 indices) with a live stream in flight, and rejects every one
with a typed rejection rather than a crash or an undefined read.

**The gate is at the point of use, not at admission.** The trial publishes a
*valid* descriptor first and recycles the slot afterwards, so an admission-time
check would have passed the descriptor and the corruption would still occur. The
0/200 result therefore locates the check correctly as well as demonstrating it.

## What this does not establish

**Nothing about cost.** This is a correctness measurement with no timing at
all. The epoch gate is on the point-of-use path, so it has a per-access cost,
and this benchmark does not measure it. "Zero false positives" is not "zero
overhead", and the two must not be conflated when this result is cited beside a
throughput number.

**Nothing about a concurrent producer.** The trials are single-threaded and
deterministic: the producer re-lands the slot by allocating in a loop until it
gets the same index back. That constructs the recycled-slot condition
reliably, which is the right choice for measuring containment, but it does not
exercise the memory ordering between a genuinely concurrent producer and
consumer. A real race could present orderings this trial never produces.

**Nothing about other corruption modes.** Two are covered: slot recycling and
out-of-pool indices. A descriptor with a valid index but a forged length, a
forged epoch that happens to match, a torn descriptor write, or a malicious
region header are not measured here.

**200 trials bounds the rate loosely.** Zero events in 200 trials is
consistent with a true rate up to roughly 1.5 % at 95 % confidence. For the
false-positive arm that is a real limitation: the run shows the gate does not
misfire *often*, not that it cannot misfire. The 200/200 arms are less
affected, since a mechanism that fails 100 % of the time in 200 independent
trials is unambiguous.

**The seeds are deterministic, so this is a fixed 200-point sample, not a
random one.** Re-running reproduces the same 200 trials. That is good for
reproducibility and means repeated runs add no new coverage.

## Confounds in this specific run

- **Deterministic and CPU-independent.** Unlike the timing benchmarks in this
  tree, the result is a set of counts from deterministic seeded trials, so the
  unrelated build-and-test workload sharing the host could not perturb it. The
  environment record is retained for completeness rather than because the
  numbers depend on it.
- **`--profile production`.** The recorded data is from an optimized, fat-LTO,
  stripped build with `debug_assertions` off. The same test also runs under a
  debug profile and under `--release`; whether an optimizer difference could
  mask a containment failure is not tested, though the counts are structural
  rather than timing-dependent, which makes that unlikely.
- **The CSV lands in the repository's build-output tree.** The test anchors its
  output path on the crate manifest and writes
  `<repository>/target/experiments/raw/early_contain.csv`, overwriting any
  earlier file there. The copy in `data/raw/` is this run's.

## Verdict

Containment holds: with the point-of-use epoch gate, a recycled slot never
reached downstream code in 200 trials, while the ungated path let it through in
all 200 — and the gate cost nothing in false positives on clean streams. The
out-of-pool bounds check rejected 1 600 hostile indices without a crash. The
result is a correctness property, established at the extremes; it carries no
performance information whatsoever.
