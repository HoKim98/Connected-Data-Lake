//! Native device code for each PolyASM call carrying an NPU request.

use polyasm_format::{
    executable::{AbiParam, ScalarType},
    ir::Site,
    operands::OpCode,
    register::Register,
};
use polytime_core::ir::Image;
use polytime_machine_host::{file::Region, raw::Aarch64Image};

use crate::compiler::native_vector::{
    UnaryArguments, UnaryOperation, VectorArguments,
};

mod kernel;
mod structure;
pub(crate) use kernel::{Kernel, kernels};
mod array;
pub(crate) use array::find_array_functions;
mod binary;
pub(crate) use binary::find_binary_functions;
mod silu;
pub(crate) use silu::find_silu_functions;
mod scalar;
pub(crate) use scalar::find_scalar_array_functions;
mod scalar_expression;
pub(crate) use scalar_expression::find_scalar_expression_functions;
mod pairwise;
pub(crate) use pairwise::find_pairwise_functions;
mod argmax;
pub(crate) use argmax::find_argmax_functions;
mod greater;
pub(crate) use greater::{
    find_array_comparison_functions, find_scalar_comparison_functions,
};
mod reduction;
pub(crate) use reduction::{ReductionCallable, find_reduction_functions};
mod square_sum;
pub(crate) use square_sum::find_square_sum_functions;
mod matmul;
pub(crate) use matmul::{MatmulCallable, find_matmul_functions};
mod composite;
pub(crate) use composite::{Composite, composite};

/// One whole marked callable, emitted as freestanding device instructions.
pub(crate) struct NativeCallable {
    pub(crate) root_record: u32,
    pub(crate) image: Aarch64Image,
}

/// A scalar floating callable selected from its instruction dataflow.
#[derive(Copy, Clone, Debug)]
pub(crate) struct UnaryCallable {
    pub(crate) record: u32,
    pub(crate) operation: UnaryOperation,
    pub(crate) arguments: UnaryArguments,
}

/// An in-place contiguous FP32 array operation selected from a source loop.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ArrayCallable {
    pub(crate) record: u32,
    pub(crate) operation: UnaryOperation,
    pub(crate) arguments: VectorArguments,
}

/// A contiguous array operation with captured input, output and count slots.
#[derive(Copy, Clone, Debug)]
pub(crate) struct BinaryCallable {
    pub(crate) record: u32,
    pub(crate) operation: crate::compiler::native_binary::BinaryOperation,
    pub(crate) arguments: crate::compiler::native_binary::BinaryArguments,
    pub(crate) format: crate::compiler::native_binary::BinaryFormat,
}

/// A contiguous array operation with one scalar from the floating register
/// file.
#[derive(Copy, Clone, Debug)]
pub(crate) struct ScalarArrayCallable {
    pub(crate) record: u32,
    pub(crate) arguments: crate::compiler::native_binary::ScalarArguments,
    pub(crate) operation: crate::compiler::native_binary::BinaryOperation,
    pub(crate) format: crate::compiler::native_binary::BinaryFormat,
}

/// Byte offset of one floating argument register in the guest register file.
pub(crate) fn float_offset(register: u8) -> u32 {
    (Region::Floating.offset()
        + usize::from(register) * (Region::Floating.bytes() / Register::WIDTH))
        as u32
}

#[derive(Copy, Clone, PartialEq, Eq)]
enum UnaryValue {
    Argument,
    Applied(UnaryOperation),
}

/// Select scalar unary leaves through their typed floating operations.
pub(crate) fn find_unary_functions(image: &Image) -> Vec<UnaryCallable> {
    let program = image.program();
    program
        .records()
        .filter_map(|record| {
            let function = program.function_by_record(record)?;
            let scalar = [AbiParam::normal(ScalarType::F32)];
            if function.params.as_slice() != scalar
                || function.returns.as_slice() != scalar
            {
                return None;
            }
            let mut values = [None; Register::WIDTH];
            values[0] = Some(UnaryValue::Argument);
            let mut returned = None;
            for index in 0..function.count {
                if returned.is_some() {
                    return None;
                }
                match polyasm_format::ir::Program::at(
                    program,
                    Site { record, index },
                )? {
                    OpCode::Fmov(row) => {
                        values[usize::from(row.into.register.number())] =
                            values[usize::from(row.from.register.number())];
                    }
                    OpCode::Fsqrt32(row) => {
                        if values[usize::from(row.from.register.number())]
                            != Some(UnaryValue::Argument)
                        {
                            return None;
                        }
                        values[usize::from(row.into.register.number())] =
                            Some(UnaryValue::Applied(UnaryOperation::Sqrt));
                    }
                    OpCode::Fexp32(row) => {
                        if values[usize::from(row.from.register.number())]
                            != Some(UnaryValue::Argument)
                        {
                            return None;
                        }
                        values[usize::from(row.into.register.number())] =
                            Some(UnaryValue::Applied(UnaryOperation::Exp));
                    }
                    OpCode::PushFrame(_)
                    | OpCode::PushFrameSave(_)
                    | OpCode::PopFrame(_)
                    | OpCode::PopFrameRestore(_) => {}
                    OpCode::Ret(_) => {
                        let Some(UnaryValue::Applied(operation)) = values[0]
                        else {
                            return None;
                        };
                        returned = Some(operation);
                    }
                    _ => return None,
                }
            }
            Some(UnaryCallable {
                record,
                operation: returned?,
                arguments: UnaryArguments {
                    input_float: Region::Floating.offset() as u32,
                    output_float: Region::Floating.offset() as u32,
                },
            })
        })
        .collect()
}
