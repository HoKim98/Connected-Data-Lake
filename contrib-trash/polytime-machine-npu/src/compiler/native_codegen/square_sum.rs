//! Select ordered BF16 square sums from record dataflow.

use polytime_core::ir::Image;

use super::ReductionCallable;

/// Select `sum(bf16(x[i]) * bf16(x[i]))` records with an FP32 accumulator.
pub(crate) fn find_square_sum_functions(
    image: &Image,
) -> Vec<ReductionCallable> {
    super::reduction::select(image, true)
}
