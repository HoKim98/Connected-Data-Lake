//! Native device code for each PolyASM call carrying an NPU request.

use polyasm_format::{
    executable::{AbiParam, ScalarType},
    ir::Site,
    operands::OpCode,
    register::Register,
};
use polytime::RuntimeImage;
use polytime_machine_host::{
    file::Region,
    raw::{self, Aarch64Image, Aarch64Replacement},
};

use crate::compiler::{
    native_vector::{UnaryArguments, UnaryOperation, VectorArguments},
    source::SourcePlan,
};

mod kernel;
mod structure;
pub use kernel::{Kernel, kernels};
mod array;
pub use array::find_array_functions;
mod binary;
pub use binary::find_binary_functions;
mod silu;
pub use silu::find_silu_functions;
mod scalar;
pub use scalar::find_scalar_array_functions;
mod scalar_expression;
pub use scalar_expression::{
    ScalarExpressionCallable, find_scalar_expression_functions,
};
mod pairwise;
pub use pairwise::{PairwiseCallable, find_pairwise_functions};
mod argmax;
pub use argmax::{ArgmaxCallable, find_argmax_functions};
mod greater;
pub use greater::{
    ArrayComparisonCallable, ScalarComparisonCallable,
    find_array_comparison_functions, find_scalar_comparison_functions,
};
mod reduction;
pub use reduction::{ReductionCallable, find_reduction_functions};
mod square_sum;
pub use square_sum::find_square_sum_functions;
mod matmul;
pub use matmul::{MatmulCallable, find_matmul_functions};
mod composite;
pub use composite::{Composite, composite};

/// One whole marked callable, emitted as freestanding device instructions.
pub struct NativeCallable {
    pub root_record: u32,
    pub image: Aarch64Image,
}

/// A scalar floating callable selected from its instruction dataflow.
#[derive(Copy, Clone, Debug)]
pub struct UnaryCallable {
    pub record: u32,
    pub operation: UnaryOperation,
    pub arguments: UnaryArguments,
}

/// An in-place contiguous FP32 array operation selected from a source loop.
#[derive(Copy, Clone, Debug)]
pub struct ArrayCallable {
    pub record: u32,
    pub operation: UnaryOperation,
    pub arguments: VectorArguments,
}

/// A contiguous array operation with captured input, output and count slots.
#[derive(Copy, Clone, Debug)]
pub struct BinaryCallable {
    pub record: u32,
    pub operation: crate::compiler::native_binary::BinaryOperation,
    pub arguments: crate::compiler::native_binary::BinaryArguments,
    pub format: crate::compiler::native_binary::BinaryFormat,
}

/// A contiguous array operation with one scalar from the floating register
/// file.
#[derive(Copy, Clone, Debug)]
pub struct ScalarArrayCallable {
    pub record: u32,
    pub arguments: crate::compiler::native_binary::ScalarArguments,
    pub operation: crate::compiler::native_binary::BinaryOperation,
    pub format: crate::compiler::native_binary::BinaryFormat,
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
pub fn find_unary_functions(image: &RuntimeImage) -> Vec<UnaryCallable> {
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

/// Lowers source-derived NPU roots through Polytime's AArch64 emitter. The
/// device caller supplies the register file, linear-memory allocation and
/// stack, and the stage set linker assigns the final text address via
/// relocation.
pub(crate) fn compile_marked(
    image: &RuntimeImage,
    polyasm_bytes: &[u8],
) -> Result<Vec<NativeCallable>, String> {
    compile_marked_with_replacements(image, polyasm_bytes, &[])
}

/// Routes incoming calls to target-generated implementations selected from
/// the source instruction stream.
pub(crate) fn compile_marked_with_replacements(
    image: &RuntimeImage,
    polyasm_bytes: &[u8],
    replacements: &[Aarch64Replacement<'_>],
) -> Result<Vec<NativeCallable>, String> {
    let source = SourcePlan::discover(image)?;
    source
        .roots()
        .iter()
        .map(|root| {
            let native = raw::aarch64_with_replacements(
                polyasm_bytes,
                root.root_record,
                replacements,
                raw::Aarch64GuestStack::Caller,
            )
            .map_err(|error| {
                format!(
                    "device callable {} emission: {error:?}",
                    root.root_record
                )
            })?;
            Ok(NativeCallable {
                root_record: root.root_record,
                image: native,
            })
        })
        .collect()
}
