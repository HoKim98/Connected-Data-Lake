//! Select FP32 array maps of one unary operation from record dataflow.

use polytime_core::ir::Image;

use super::{ArrayCallable, Kernel, kernels};
use crate::compiler::native_vector::VectorArguments;

/// Select `out[i] = exp(a[i])` and `out[i] = sqrt(a[i])` records.
pub(crate) fn find_array_functions(image: &Image) -> Vec<ArrayCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Unary {
                operation,
                input,
                output,
                length,
            } => Some(ArrayCallable {
                record,
                operation,
                arguments: VectorArguments {
                    input: input.into(),
                    output: output.into(),
                    length: length.into(),
                },
            }),
            _ => None,
        })
        .collect()
}
