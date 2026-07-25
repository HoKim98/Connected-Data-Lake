# Registered capture analysis

This executable consumes the immutable pre-analysis
`CAPTURE-ADMISSION.json` object with schema
`indis26.capture-admission.v1`. It independently reconstructs the 30 raw
records, warm-ups, flow captures, invocation-round evidence, and frozen
controls before computing any statistic. Missing, extra, reordered,
inadmissible, or inconsistent evidence causes a nonzero exit without output.

Capture admission contains only pre-analysis evidence. Its `capture_rounds`
may have phase `materialization`, `deployment`, `opening`, `freeze`,
`measurement`, or `final-capture-closure`. The measurement-phase round IDs
must exactly equal the round IDs referenced by raw records. Listed ledgers are
opened and validated, while later analysis, reproduction, result-binding, and
PDF-review ledgers are outside this input. Predeclared `statistical_gates` are
rejected; this executable computes those gates for the first time.

The immutable `indis26.evidence-config.v1` object is the oracle. Route,
opening-gate, resource-isolation, and environment evidence paths are confined
beneath `evidence-root`. The single root is `evidence/final` and directly
contains `FROZEN-CONFIG.json`, `CAPTURE-ADMISSION.json`, and the `raw/`,
`warmup/`, `flow/`, and `rounds/` directories.

The executable atomically writes three new files:

- `indis26.analysis.v1` JSON containing the reconstructed statistical gates,
  unrounded summaries, paired contrasts, reductions, and bandwidth traces;
- a LaTeX binding file consumed by `paper-indis-2026/main.tex`;
- CSV containing the zero-padded, overlap-duration-weighted 100 ms practical
  bandwidth traces.

Example invocation:

```console
cargo run --locked -p indis26-lakehouse-q6-analysis -- \
  --run-sheet ../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01/RUN-SHEET.csv \
  --evidence-root ../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01/evidence/final \
  --ledger-root ../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01 \
  --capture-admission ../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01/evidence/final/CAPTURE-ADMISSION.json \
  --frozen-config ../../paper-indis-2026/experiments/indis26-lakehouse-q6-edma-01/evidence/final/FROZEN-CONFIG.json \
  --analysis-json /new/output/analysis.json \
  --bindings-tex /new/output/experiment-results.tex \
  --bandwidth-csv /new/output/bandwidth.csv
```

Output paths must be distinct, have existing parent directories, and not
already exist. Each file is flushed under a `.partial` name before rename.
