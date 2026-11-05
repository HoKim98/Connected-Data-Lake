//! Select BF16 first-maximum searches from record dataflow.

use polytime_core::ir::Image;

use super::{Kernel, kernels};
use crate::compiler::native_argmax::ArgmaxArguments;

#[derive(Copy, Clone, Debug)]
pub(crate) struct ArgmaxCallable {
    pub(crate) record: u32,
    pub(crate) arguments: ArgmaxArguments,
}

/// Select records answering the earliest index of the strict BF16 maximum.
pub(crate) fn find_argmax_functions(image: &Image) -> Vec<ArgmaxCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Argmax { input, length } => Some(ArgmaxCallable {
                record,
                arguments: ArgmaxArguments {
                    input: input.into(),
                    length: length.into(),
                    output: 0,
                },
            }),
            _ => None,
        })
        .collect()
}
