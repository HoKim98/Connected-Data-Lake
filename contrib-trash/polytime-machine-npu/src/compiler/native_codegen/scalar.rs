//! Select array-by-scalar arithmetic from record dataflow.

use polytime_core::ir::Image;

use super::{Kernel, ScalarArrayCallable, float_offset, kernels};
use crate::compiler::native_binary::ScalarArguments;

/// Select `out[i] = a[i] op s` records whose scalar arrives in a floating
/// argument register.
pub(crate) fn find_scalar_array_functions(
    image: &Image,
) -> Vec<ScalarArrayCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Scalar {
                operation,
                format,
                input,
                output,
                length,
                scalar,
            } => Some(ScalarArrayCallable {
                record,
                operation,
                format,
                arguments: ScalarArguments {
                    input: input.into(),
                    output: output.into(),
                    length: length.into(),
                    scalar_float: float_offset(scalar),
                },
            }),
            _ => None,
        })
        .collect()
}
