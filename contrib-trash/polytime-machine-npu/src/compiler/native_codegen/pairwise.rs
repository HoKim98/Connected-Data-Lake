//! Select grouped two-by-two BF16 pair transforms from record dataflow.

use polytime_core::ir::Image;

use super::{Kernel, kernels};
use crate::compiler::native_pairwise::PairwiseArguments;

#[derive(Copy, Clone, Debug)]
pub(crate) struct PairwiseCallable {
    pub(crate) record: u32,
    pub(crate) arguments: PairwiseArguments,
}

/// Select records that apply one 2x2 coefficient matrix per pair to the split
/// halves of every group, rotary position embedding among them.
pub(crate) fn find_pairwise_functions(image: &Image) -> Vec<PairwiseCallable> {
    kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            Kernel::Pairwise {
                input,
                coefficients,
                output,
                pairs,
                groups,
            } => Some(PairwiseCallable {
                record,
                arguments: PairwiseArguments {
                    input: input.into(),
                    coefficients: coefficients.into(),
                    output: output.into(),
                    pairs: pairs.into(),
                    groups: groups.into(),
                },
            }),
            _ => None,
        })
        .collect()
}
