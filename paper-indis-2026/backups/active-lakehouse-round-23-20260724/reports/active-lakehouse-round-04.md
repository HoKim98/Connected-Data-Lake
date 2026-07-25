# Active Lakehouse Round 04

## Scope

Round 04 is an internal charged-work boundary inside the single paper-completion
task. It is not a final-PDF review attempt and advances no consecutive review
count. The active count remains `0/8`.

The round re-read all sixty-three current guideline lines with item 46 excluded
by the user's instruction. It also re-read the two supplied predecessor papers,
the active TODO, and the current pre-registration. Git was not used. Every
Kubernetes call used `/home/h/.kube/config` and the explicitly selected
`mobilex` context. No Desktop node was eligible or used.

## Deferred Materialization

The Round 03 background materialization was collected only after Round 04
opened. It failed before producing a dataset because the container-created,
empty working directory was mistaken for pre-existing volume content. Two
read-only inspections on the exact A100 host established that the expected
directory was empty and that no other entry existed. This state contributes no
performance result.

The volume preparation gate was changed to admit only that exact empty
directory and to reject every other top-level entry, link, or nested object.
Local pass and fail cases were exercised. A replacement storage image was
loaded only on the exact A100 host, and a replacement materialization pod was
launched there. Its state, output, and interpretation are deferred to Round 05.

## Evidence and Analysis Contract

The client, runner, and analyzer now reject malformed network frames, modified
endpoint evidence, incomplete storage-side warm-ups, missing per-invocation
round evidence, and mismatched flow artifacts. All evidence uses one
`evidence/final` root. `CAPTURE-ADMISSION.json` contains only pre-analysis
capture evidence; the analyzer computes the traffic and statistical gates for
the first time. Measurement round identifiers must exactly equal those
referenced by raw records, while materialization, deployment, opening, freeze,
and final-capture-closure rounds remain separately typed.

The registered boundary is being closed around the entire analytical query:
immediately before Iceberg metadata access and planning through complete scalar
arrival. DataFusion admits only the exact S3 endpoint flow. The two Wasm paths
admit only the exact S3 planning and Result Return endpoint flows. Every other
flow rejects the record. Three-path typed-scalar equality and identical ordered
storage inputs for the two Wasm schedules are mandatory before analysis.

## Manuscript

The manuscript now separates the predecessor gap into a cross-node network
question and a fixed Ops-provisioned storage control. It attributes the former
to Connected's stated single-node evaluation boundary and the latter to the
independent but complementary Connectable--Connected layer relation. It no
longer presents a fixed serial--batch contrast as a bottleneck detector. The
environment discloses the frozen analytical versions, concurrency, Parquet
layout, and ordered byte-range control without exposing code or deployment
details.

The result-free PDF currently occupies eight pages and retains eight major
sections, one figure, and five tables. It is not a candidate: the bandwidth
trace, result rows, result prose, final pagination, freeze, and all eight
same-PDF adversarial review attempts remain open. No result has been invented
or bound.

## Round Disposition

Every active milestone and TODO remains open and unchecked. The next internal
round may collect the replacement background materialization state, but no
warm-up may begin until the end-to-end boundary implementation, exact runtime
identities, opening evidence, frozen oracle, and invocation-round evidence all
pass their gates.
