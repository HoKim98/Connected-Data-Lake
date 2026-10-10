//! Select ordered FP32 sums and maxima from record dataflow.

use polytime_core::ir::Image;

use super::{Kernel, float_offset, kernels};
use crate::compiler::native_reduce::{ReduceArguments, ReduceOperation};

#[derive(Copy, Clone, Debug)]
pub(crate) struct ReductionCallable {
    pub(crate) record: u32,
    pub(crate) operation: ReduceOperation,
    pub(crate) arguments: ReduceArguments,
    pub(crate) square_bf16: bool,
}

/// Select `sum(x[i])` and `max(x[i])` records over FP32 arrays.
pub(crate) fn find_reduction_functions(
    image: &Image,
) -> Vec<ReductionCallable> {
    select(image, false)
}

pub(super) fn select(image: &Image, square: bool) -> Vec<ReductionCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Reduce {
                operation,
                square_bf16,
                input,
                length,
            } if square_bf16 == square => Some(ReductionCallable {
                record,
                operation,
                square_bf16,
                arguments: ReduceArguments {
                    input: input.into(),
                    length: length.into(),
                    output_float: float_offset(0),
                },
            }),
            _ => None,
        })
        .collect()
}
