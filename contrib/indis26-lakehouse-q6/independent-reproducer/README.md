# Independent lakehouse reproducer

This directory contains a standard-library-only, second-analyst implementation
of both registered lakehouse designs: the 30-record r09 legacy design and the
12-record r10 network design. The latter contains six alternating
compute-pulls-data/Wasm+eDMA pairs. It has two deliberately separate entry
points:

- `reproduce.py` reads only the frozen registration, evidence contracts,
  all-phase ledgers, measurement-phase invocation evidence, and immutable raw
  campaign evidence. It does not accept,
  import, inspect, or execute any primary-analysis source or artifact.
- `compare.py` runs only after reproduction. It compares the sealed independent
  artifacts with newly supplied primary JSON, bandwidth CSV, and measured-result
  TeX files.

Neither program connects to Kubernetes, SSH, S3, or any other network service.
Both reject symbolic-link inputs, malformed or duplicate-key JSON, incomplete
admission state, missing records, reordered schedules, changed input identity,
and an existing output directory.

## Reproduction contract

`reproduce.py` dispatches only from the exact run-sheet row count and then
independently reconstructs the registered design. For r10 it requires the exact
12-row schedule under the registered `practical` experiment label, six paired
cycles, A depth unset, Wasm+eDMA depth eight,
typed scalar and paired-operation identity, per-record traffic and elapsed time,
overlap-weighted 100 ms bandwidth bins for exactly two paths, path means padded
through the next bin edge, two exact sign-flip probabilities, both complete-path
reductions, and the joint admission decision. The 30-row r09 calculation and
its three-path bindings remain available without reinterpretation. Integer and
rational arithmetic is retained until JSON or display formatting requires a
decimal representation.

Before any calculation, the reproducer independently parses every all-phase
ledger. It requires unique registered labels, an explicitly closed status,
exact `<number> s` and `yes`/`no` values, RFC3339 UTC `Z` timestamps, and
chronological UTC and monotonic intervals within and across rounds. The values
derived from each ledger are compared exactly with that round's UTC, monotonic,
charged-time, experiment-runtime, handoff, and deferral fields in
`CAPTURE-ADMISSION.json`.

Every accepted run atomically creates a new directory containing exactly:

- `INPUT-MANIFEST.json`
- `SECOND-ANALYST.json`
- `SECOND-ANALYST-BANDWIDTH.csv`
- `SECOND-ANALYST-BINDINGS.json`

The bindings file is an expectation contract, not manuscript TeX. It cannot be
included in the paper.

Run reproduction only after the immutable campaign has closed:

```sh
python3 contrib/indis26-lakehouse-q6/independent-reproducer/reproduce.py \
  --run-sheet paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02/RUN-SHEET.csv \
  --schema paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02/RAW-RECORD-SCHEMA.csv \
  --contract paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02/RAW-RECORD-CONTRACT.md \
  --registration paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02/PRE-REGISTRATION.md \
  --binding-schema paper-indis-2026/reports/practical-lakehouse-result-binding-schema.md \
  --evidence-root paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02/evidence/final \
  --ledger-root paper-indis-2026/experiments/indis26-lakehouse-q6-edma-02 \
  --output-dir /path/to/new/second-analyst-output
```

## Comparison contract

`compare.py` verifies independent-artifact integrity, recursively compares the
complete analysis projection, selects the exact two- or three-path bandwidth
CSV contract from the admitted design, and parses TeX commands with
balanced-brace handling. The r10 registry contains only its 15 publication
macros; any legacy serial, batch, or core macro is rejected. It checks numeric
and coordinate values, registered sentence and table-row counts, rejects
statistical-test language in the abstract result, and rejects defensive or
limitation language in result prose.

An admitted or rejected comparison atomically creates a new directory with:

- `SECOND-ANALYST-COMPARISON.json`
- `SECOND-ANALYST-REPORT.md`

No comparison-generated TeX exists. Any discrepancy sets `admitted` to `false`
and returns a nonzero status.

```sh
python3 contrib/indis26-lakehouse-q6/independent-reproducer/compare.py \
  --independent-dir /path/to/second-analyst-output \
  --primary-analysis /path/to/fresh-primary/ANALYSIS.json \
  --primary-bandwidth /path/to/fresh-primary/BANDWIDTH.csv \
  --primary-bindings /path/to/fresh-primary/experiment-results.tex \
  --output-dir /path/to/new/second-analyst-comparison
```

## Synthetic verification

The tests create only temporary synthetic records and artifacts. They do not
read a campaign, a primary result, or a cluster configuration.

```sh
python3 -m unittest discover \
  -s contrib/indis26-lakehouse-q6/independent-reproducer \
  -p 'test_*.py' -v
```

The real-campaign reproduction and fresh-primary comparison remain fail-closed
until their immutable inputs are explicitly supplied in a later result round.
