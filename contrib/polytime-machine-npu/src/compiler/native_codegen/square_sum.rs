//! Select ordered BF16 square sums from record dataflow.

use polytime::RuntimeImage;

use super::ReductionCallable;

/// Select `sum(bf16(x[i]) * bf16(x[i]))` records with an FP32 accumulator.
pub fn find_square_sum_functions(
    image: &RuntimeImage,
) -> Vec<ReductionCallable> {
    super::reduction::select(image, true)
}
