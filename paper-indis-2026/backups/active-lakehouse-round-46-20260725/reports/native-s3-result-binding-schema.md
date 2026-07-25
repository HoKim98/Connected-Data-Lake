# Native-S3 Result Binding Schema

> **Retired.** Historical evidence only. This schema cannot populate the active
> manuscript.

This schema may be instantiated only after the pre-registered performance round closes successfully. It does not contain placeholder measurements and must never be used to render an apparent result before all recorded cells exist.

## Required measurement matrix

The matrix contains exactly thirty recorded cells: five separately recorded repetitions multiplied by three object sizes and two execution forms. The repetitions are arranged in five scheduling cycles that distribute order but do not define statistical blocks or pairs. Each row contains the exact twenty-two fields frozen in `RAW-RECORD-SCHEMA.csv`, with tokens fixed by `RAW-RECORD-CONTRACT.md`. Client-observed S3 GET payload bandwidth in gigabits per second is derived only from the recorded distributed payload and GET analysis duration. Every completed cell remains in the analysis. A failed cell is handled only by the pre-registered failure rule and is never silently replaced.

For each object size, the analysis requires five native-Rust and five WebAssembly bandwidth observations. The analysis reports both means and 95% confidence intervals, native-Rust relative to WebAssembly, a two-sided Welch statistic with degrees of freedom and probability, Cohen's standardized effect, and a two-sided Mann--Whitney probability and direction.

## Frozen raw records

The round record contains the round identifier, pre-registration revision, UTC and monotonic start and end, total charged seconds, source-freeze state, condition order, environment invariants, and cleanup state. Each cell contains exactly the global index; scheduling-cycle identifier retained under the frozen field name `block` and within-cycle position; size label and exact payload size; execution form; prime status; configured duration and concurrency; GET analysis duration; completed GET count; distributed payload bytes; request-error count; S3 and object-length validation status; benchmark exit and terminal-record status; serving-condition restart count; volume-error count; primary and additional failure codes; and cell status.

The indexed Warp analysis CSV and terminal record separately preserve segment timing, the single-client-host identity, and benchmark diagnostics. Those records are validation evidence and do not add manuscript outcomes.

Exactly thirty cells with the literal lower-case status `success` are required. One failed cell, duplicate or missing order position, order mismatch, or condition, size, or scheduling-cycle imbalance rejects the entire result. No row is discarded, imputed, winsorized, or replaced.

The analyzer emits `accepted` only when all three registered conditions hold at that size:

1. The native-Rust mean is higher than the WebAssembly mean.
2. The two-sided Welch probability is strictly below `0.05/3`; `0.0167` is display-only.
3. The two-sided Mann--Whitney probability is below `0.05` with the native-Rust rank higher.

Every other outcome is `not-accepted`. The manuscript displays these as `Accepted` and `Not accepted`, respectively. `Not accepted` is not evidence of no difference or no improvement. No aggregate claim may convert a size-specific `not-accepted` outcome into an improvement.

## Required result bindings

The result file defines `MeasuredResultBindings` as the plot-admission marker
and exactly these sixteen manuscript bindings from the validated matrix:

| Binding | Evidence-bound content |
|---|---|
| `AbstractResultSentence` | One measured-result sentence of at most 35 words centered on the 16-mebibyte core condition and bounded to the measured sizes; the populated abstract must remain between 250 and 300 words after exact recounting. |
| `PlotYMax` | A readable upper bound above all means and confidence intervals. |
| `WebAssemblyPlotCoordinates` | Three means with explicit two-sided confidence-interval errors in 4-kibibyte, 1-mebibyte, and 16-mebibyte order. |
| `NativePlotCoordinates` | Three means with explicit two-sided confidence-interval errors in the same order. |
| `AnnotationYFourK` | Nonoverlapping annotation height for 4 kibibytes. |
| `RelativeFourK` | Native-Rust relative difference at 4 kibibytes. |
| `AnnotationYOneM` | Nonoverlapping annotation height for 1 mebibyte. |
| `RelativeOneM` | Native-Rust relative difference at 1 mebibyte. |
| `AnnotationYSixteenM` | Nonoverlapping annotation height for 16 mebibytes. |
| `RelativeSixteenM` | Native-Rust relative difference at 16 mebibytes. |
| `FigureResultCaption` | The payload-bandwidth denominator, point, confidence-interval, percentage-annotation, and decision-marker definitions needed to read the measured figure independently. |
| `NetworkResultParagraph` | Five-to-seven-sentence report of the three bandwidth comparisons and registered decisions. |
| `BandwidthResultRows` | Three complete table rows containing every pre-registered statistic and decision. |
| `StorageResultSentence` | One sentence stating only that placement remained fixed during the measured comparison. |
| `DiscussionResultParagraph` | Five-to-seven-sentence interpretation centered on the 16-mebibyte core decision, with 4 kibibytes and 1 mebibyte used only as smaller-size context. |
| `ConclusionResultSentence` | One sentence reporting the 16-mebibyte core decision and only evidence-bound size-specific improvements. |

## Binding gate

Before the result file is admitted, an independent checker must reproduce the thirty-cell count, scheduling-cycle and condition balance, statistics, plot coordinates, table values, every relative difference, and every decision directly from the frozen measurement matrix. `MeasuredResultBindings` must be absent from every nonmeasurement file and present in the admitted measured-result file. All sixteen bindings must agree with the same evidence. Missing or contradictory evidence stops result integration.

The populated figure and result table use full object-size words, full bandwidth units, and full statistical names. No avoidable abbreviation or unexplained coin may appear in an axis, header, row, annotation, or caption. The figure and table titles remain the existing short titles; definitions belong in the remaining caption text.

`PlotYMax` is five times the ceiling of 1.10 times the largest unrounded confidence-interval upper limit divided by five. For a size, its annotation height is the smaller of 0.94 times `PlotYMax` and the larger condition-wise upper limit plus 0.04 times `PlotYMax`. The three relative bindings contain signed differences. The word `improvement` and any improvement marker appear only for accepted sizes. Plot coordinates use six decimal places, while prose and tables use the registered display precision. Every sentence binding distinguishes observation from acceptance, remains confined to GET at the three measured sizes, and never states that the full Section IX-D S3 comparison is complete.
