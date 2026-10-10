//! Select ordered scalar and contiguous FP32 comparisons through operand flow.

use polyasm_format::{
    executable::{Opcode, ScalarType},
    register::Register,
};
use polytime_core::ir::Image;
use polytime_machine_host::file::Region;

use crate::compiler::native_compare::{ArrayArguments, ScalarArguments};

#[derive(Copy, Clone, Debug)]
pub(crate) struct ScalarComparisonCallable {
    pub(crate) record: u32,
    pub(crate) arguments: ScalarArguments,
}

#[derive(Copy, Clone, Debug)]
pub(crate) struct ArrayComparisonCallable {
    pub(crate) record: u32,
    pub(crate) arguments: ArrayArguments,
}

fn float_offset(slot: u8) -> u32 {
    (Region::Floating.offset()
        + usize::from(slot) * (Region::Floating.bytes() / Register::WIDTH))
        as u32
}

/// Collect typed ordered comparisons whose result occupies the integer return
/// slot.
pub(crate) fn find_scalar_comparison_functions(
    image: &Image,
) -> Vec<ScalarComparisonCallable> {
    let program = image.program();
    program
        .records()
        .filter_map(|record| {
            let function = program.function_by_record(record)?;
            if function.params.len() != 2
                || function.returns.len() != 1
                || function
                    .params
                    .iter()
                    .any(|parameter| parameter.ty != ScalarType::F32)
                || function.returns[0].ty != ScalarType::I8
            {
                return None;
            }
            let mut floats = [None; Register::WIDTH];
            floats[0] = Some(0_u8);
            floats[1] = Some(1_u8);
            let mut booleans = [None; Register::WIDTH];
            let mut returned = None;
            let mut comparisons = 0;
            for index in 0..function.count {
                if returned.is_some() {
                    return None;
                }
                let step = program.at(function.first + index)?;
                let registers = step
                    .regs
                    .iter()
                    .flatten()
                    .map(|register| usize::from(register.number()))
                    .collect::<Vec<_>>();
                match (step.opcode, registers.as_slice()) {
                    (Opcode::Fmov, &[into, from]) => {
                        floats[into] = floats[from]
                    }
                    (Opcode::Flt32, &[into, lhs, rhs]) => {
                        booleans[into] = Some((floats[rhs]?, floats[lhs]?));
                        comparisons += 1;
                    }
                    (Opcode::Xmov | Opcode::Zext8, &[into, from]) => {
                        booleans[into] = booleans[from];
                    }
                    (
                        Opcode::PushFrame
                        | Opcode::PushFrameSave
                        | Opcode::PopFrame
                        | Opcode::PopFrameRestore,
                        &[],
                    ) => {}
                    (Opcode::Ret, &[]) => returned = Some(booleans[0]?),
                    _ => return None,
                }
            }
            if comparisons != 1 {
                return None;
            }
            let (lhs, rhs) = returned?;
            Some(ScalarComparisonCallable {
                record,
                arguments: ScalarArguments {
                    lhs_float: float_offset(lhs),
                    rhs_float: float_offset(rhs),
                    output: 0,
                },
            })
        })
        .collect()
}

/// Collect `out[i] = x[i] > t` records writing one bool byte per FP32 element.
pub(crate) fn find_array_comparison_functions(
    image: &Image,
) -> Vec<ArrayComparisonCallable> {
    super::kernels(image)
        .into_iter()
        .filter_map(|(record, kernel)| match kernel {
            super::Kernel::Compare {
                input,
                output,
                threshold,
                length,
            } => Some(ArrayComparisonCallable {
                record,
                arguments: ArrayArguments {
                    input: input.into(),
                    output: output.into(),
                    threshold_float: float_offset(threshold),
                    length: length.into(),
                },
            }),
            _ => None,
        })
        .collect()
}
