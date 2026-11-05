//! Select elementwise array arithmetic from record dataflow.

use polytime_core::ir::Image;

use super::{BinaryCallable, Kernel, kernels};
use crate::compiler::native_binary::{BinaryArguments, BinaryOperation};

/// Select `out[i] = a[i] op b[i]` records with FP32 or BF16 operands, FP32 or
/// BF16 round-to-nearest-even results and one length argument.
pub(crate) fn find_binary_functions(image: &Image) -> Vec<BinaryCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Binary {
                operation,
                format,
                lhs,
                rhs,
                output,
                length,
            } if operation != BinaryOperation::SigmoidMul => {
                Some(BinaryCallable {
                    record,
                    operation,
                    format,
                    arguments: BinaryArguments {
                        lhs: lhs.into(),
                        rhs: rhs.into(),
                        output: output.into(),
                        length: length.into(),
                    },
                })
            }
            _ => None,
        })
        .collect()
}
