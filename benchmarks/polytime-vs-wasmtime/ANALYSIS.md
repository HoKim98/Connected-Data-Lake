# What these numbers do and do not establish

The measurements are in [`RESULTS.md`](RESULTS.md); the method and the timer
boundaries are in [`README.md`](README.md). This file interprets them, and
answers one question the numbers alone cannot: **which execution engine
actually ran each guest.**

## 1. The claim under test

The bar is: with every host and guest binary built on the production profile,
and with every guest already compiled, loaded and instantiated before the timer
opens on both arms, the PolyASM engine must be **at least as fast as Wasmtime
in every scenario**.

It was not met in any scenario. Across 228 paired rounds in twelve scenarios,
the PolyASM arm was slower in every single round. The closest round anywhere
was 3.11× slower; the median scenario was between two and three thousand times
slower; the arms' observed ranges are disjoint in all twelve scenarios.

## 2. Which engine ran the guests

This is the load-bearing part of the analysis, because a benchmark that
measures an interpreter and reports it as a compiled-code result is worse than
no benchmark. Both PolyASM embedders were built with the runtime's `jit`
feature enabled, and both publish, per run, the lane their placement plan chose
and the engine that actually completed each guest region. In this campaign the
answer was the same everywhere:

- **Gateway, eleven admitted modules, all on their committed optimal plan:**
  every selected region was placed on the internal Wasm lane and every one was
  completed by the PolyASM bytecode machine. Zero regions were completed by
  Cranelift-compiled native code; zero were completed by the internal Wasm
  engine either.
- **ePipe consumer, eleven runs:** 29 436 placement candidates were offered on
  the local native target, and not one of them was ever available to be
  selected. All 33 regions the guest actually reached took the internal Wasm
  lane and fell back to the PolyASM bytecode machine.

So the numbers in [`RESULTS.md`](RESULTS.md) are a comparison between
**Wasmtime's Cranelift-compiled machine code and PolyASM's bytecode
interpreter**, and they should be read as exactly that.

## 3. Why the native lane was never reached

Three separate conditions have to hold before a guest region runs as compiled
native code, and each of them fails for a different reason in a different place.

### 3.1 The native lane is a per-region accelerator, not a guest compiler

The runtime's `jit` feature adds one thing to the execution path: a Cranelift
executor that compiles an individual *graph region* — one block of one function
— into write-xor-execute memory and calls it through the platform C ABI. It
admits a region only when the region's whole signature is 64-bit integers: every
parameter and the single optional result must be an `i64` or a `u64`, and the
parameter count plus one hidden guest-memory base pointer must not exceed
eight. A region whose signature contains a 32-bit value, a float, or a second
result is refused; and because the lane passes operands through one fixed arity
table, a lane offered for a region it cannot enter would be selected as an
optimum that only ever falls back, so availability answers with the same
predicate rather than optimistically.

Nothing in that path compiles a whole guest. The guest's lifecycle entry
functions, the calls between them, the control flow between blocks, and every
region the native lane refuses all execute on the graph-walking interpreter or
on the portable bytecode machine underneath it, whether or not `jit` is on.

**Consequence for the bar:** "every guest binary starts JIT-compiled, loaded
and instantiated" is achievable for the Wasmtime arm in the ordinary sense —
the whole module is Cranelift-compiled before the socket opens, or read back
from an ahead-of-time artifact — and is not achievable for the PolyASM arm at
all, because there is no operation in this runtime that compiles a whole guest.
The strongest warm start available on the PolyASM side, and the one this
campaign uses, is: module decoded, placement environment built, every lane
measured, every region the plan admits to the native lane already
Cranelift-compiled and cached, the optimal plan committed, and the work
instantiated — all before the timer opens.

### 3.2 Without a host-identity environment the candidate is unavailable

The native lane's cost entry is registered with a flag that makes it require
*exact regional telemetry*: a candidate on that lane is available only when the
placement environment already holds an exact region-execution observation, an
exact region-preparation observation, and an exact activation-setup observation,
all bound to a telemetry identity that is itself formed from the environment's
host identity. When the environment carries no host identity, the region
telemetry identity is `None` for every non-reference candidate, availability is
`false`, and the planner marks the candidate as missing telemetry before it ever
compares costs.

The ePipe consumer's own candidate dump shows exactly this shape: of 450 978
candidates across eleven runs, the 240 207 that are not reference-only all have
region telemetry unavailable, and the only candidates with telemetry available
are the 210 771 reference-only ones — the generation-1 entries whose configured
cost is 87.7 seconds per query, which no planner will choose. The 29 436 native
candidates sit in the first group.

That embedder never supplies a placement environment. Neither does the
lakehouse runner. Both therefore leave the native lane permanently unavailable,
and enabling the `jit` feature in either of them changes nothing that executes
— which is consistent with the fact that the feature was **already** enabled in
both, and in the gateway, before this campaign began.

### 3.3 With the environment and the measurement, it is still not selected

The gateway is the one embedder that does supply a host-identity-bound
environment and does run the full bootstrap: on the first request to a route it
instantiates a disposable measurement guest, probes every lane each region's
executor genuinely offers, prepares and times the ones that admit the region,
publishes those elapsed times back into the environment, and only then solves
for and instantiates the optimal plan. Every record it published in this
campaign carries `plan_optimal=true`, so every timed round ran on the
post-measurement optimum.

The native lane still completed zero regions in all eleven modules. The two
possibilities the published evidence does not separate are that no region of
these guests satisfies the all-64-bit-integer signature predicate, so the lane
was never measurable, or that it was measured and lost on cost. What the
evidence does establish is that the outcome is not a configuration mistake in
this campaign: the environment was supplied, the measurement ran, the plan was
optimal, and the result was still zero.

### 3.4 The host type is not the engine selector

It is worth stating plainly, because the opposite is easy to assume from the
type signatures. A PolyASM work template is generic over its *host provider*
type — the object that services the guest's numeric host calls. That type
choice is orthogonal to which engine executes the guest. The engine is chosen
inside the runtime by whether the artifact also decodes as a domain module,
which depends on the runtime's `compiler` feature, not on `jit` and not on the
host type; when it does, the work runs on the hybrid graph executor, and when
it does not, on the portable machine. All three embedders in this comparison
enable `compiler` transitively through the host ABI crate, so all three are on
the hybrid executor already. Changing an embedder's host provider type would
not move any of them onto a compiled lane.

## 4. What the warm start did change

Warm-starting is not cosmetic here even though it did not change the verdict.

- The PolyASM arm's coefficient of variation is at most 0.017 in every
  scenario, so the reported medians are stable and the disjointness of the two
  arms' ranges is not an artefact of a few slow first requests.
- Every PolyASM timing is taken on the committed optimal plan, which the
  gateway enforces rather than the harness assuming it: a request served on the
  measurement plan is never recorded.
- On the ePipe scenario both arms' compilation is outside the window by
  construction — the Wasmtime arm executes an ahead-of-time artifact and the
  PolyASM arm has finished decoding, planning and instantiating — and the ratio
  there, 1 578, is therefore a clean engine-to-engine number with no compiler
  time on either side.

## 5. What this comparison does not establish

- **It is not a like-for-like compiled-code comparison.** It compares
  Wasmtime's compiled machine code against PolyASM's interpreter, because that
  is what PolyASM ran. A comparison of two compilers would need a PolyASM lane
  that compiles whole guests, which does not exist in this runtime.
- **The two gateway arms are separated in time, not interleaved.** Started
  together the two gateway processes stall each other while admitting their
  modules and neither reaches its listening socket, so the `polyasm` block runs
  to completion before the `wasmtime` block starts. A drift in machine
  conditions between the two blocks is therefore not controlled by the design.
  The measured separation is between two and three orders of magnitude and the
  arms' ranges are disjoint, so no plausible drift explains it; the ePipe
  scenario, whose arms *do* alternate round by round, gives the same verdict
  with the same shape.
- **It says nothing about the four scenarios that produced no pair.** Two of
  them fail on both engines, one has no second arm that compiles, and one is
  admitted by both engines but answered correctly by only one. None of them is
  evidence for or against either engine's speed.
- **It measures one machine, one kernel and one CPU.** The host is recorded in
  [`data/raw/ENVIRONMENT.txt`](data/raw/ENVIRONMENT.txt). Other work was
  compiling on other cores of the same machine during the campaign; both arms
  were pinned and both were exposed to the same neighbours, but neither arm ran
  on an idle machine. The one-minute load average over the gateway block stayed
  between 1.35 and 2.11 on 48 cores and over the whole measurement window
  between 1.12 and 4.04, which is 2% to 8% occupancy; the trace is in
  [`data/raw/LOAD-DURING-CAMPAIGN.tsv`](data/raw/LOAD-DURING-CAMPAIGN.tsv).
  Load is the standing threat to a design whose two gateway arms are separated
  in time, so it is measured rather than assumed: the PolyASM arm's median
  drifts by at most 0.3% between the first and second halves of its block, and
  the only arm that drifts materially is the Wasmtime one, in the direction that
  understates its own advantage. That accounting is in the results.

## 6. What would have to change for the bar to be reachable

Stated as engineering consequences of §3, not as a plan:

1. **A whole-guest compiled lane.** As long as the only compiled lane is a
   per-region accelerator restricted to all-64-bit-integer signatures, the
   guest's control flow, its calls, its host calls and its memory access all
   remain interpreted, and the ratio is bounded below by the cost of that
   interpreter. Every scenario in this campaign is dominated by exactly that
   code.
2. **A bootstrap that does not require the lane's own telemetry before the lane
   can be used.** Two of the three embedders here cannot reach the native lane
   at all, not because it failed but because its availability predicate needs
   observations that only running it would produce, and they never run the
   measurement pass that would produce them. The gateway shows the pass is
   implementable; the other two show it is not free — it costs a whole extra
   disposable guest with externally visible effects, which a single-shot
   consumer with one producer stream cannot simply repeat.
3. **A per-invocation cost floor low enough to matter.** The interpreter
   allocates a fresh register frame and a per-block visit counter on every call,
   clones the argument and result vectors of every call block it walks, and
   charges demand and fuel per block visit. Wasmtime's median for the same work
   is 139 to 204 microseconds on the sub-millisecond routes; PolyASM's is 327 to
   485 milliseconds. Closing a gap of that shape is not a tuning exercise.
