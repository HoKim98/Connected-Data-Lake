//! Select sigmoid-product maps, SiLU among them, from record dataflow.

use polytime_core::ir::Image;

use super::{BinaryCallable, Kernel, kernels};
use crate::compiler::native_binary::{BinaryArguments, BinaryOperation};

/// Select `out[i] = b[i] / (1 + exp(-a[i]))` records, with `a == b` for SiLU.
pub(crate) fn find_silu_functions(image: &Image) -> Vec<BinaryCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Binary {
                operation: BinaryOperation::SigmoidMul,
                format,
                lhs,
                rhs,
                output,
                length,
            } => Some(BinaryCallable {
                record,
                operation: BinaryOperation::SigmoidMul,
                format,
                arguments: BinaryArguments {
                    lhs: lhs.into(),
                    rhs: rhs.into(),
                    output: output.into(),
                    length: length.into(),
                },
            }),
            _ => None,
        })
        .collect()
}
