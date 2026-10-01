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

use crate::{native_vector::{UnaryArguments, UnaryOperation, VectorArguments}, source::SourcePlan};

mod structure;
mod kernel;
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
pub use scalar_expression::{find_scalar_expression_functions, ScalarExpressionCallable};
mod pairwise;
pub use pairwise::{find_pairwise_functions, PairwiseCallable};
mod argmax;
pub use argmax::{find_argmax_functions, ArgmaxCallable};
mod greater;
pub use greater::{find_scalar_comparison_functions, find_array_comparison_functions,
    ScalarComparisonCallable, ArrayComparisonCallable};
mod reduction;
pub use reduction::{find_reduction_functions, ReductionCallable};
mod square_sum;
pub use square_sum::find_square_sum_functions;
mod matmul;
pub use matmul::{find_matmul_functions, MatmulCallable};

/// One whole marked callable, emitted as freestanding device instructions.
pub struct NativeCallable {
    pub root_record: u32,
    pub image: Aarch64Image,
}

/// A scalar floating callable selected from its instruction dataflow.
#[derive(Clone, Copy, Debug)]
pub struct UnaryCallable {
    pub record: u32,
    pub operation: UnaryOperation,
    pub arguments: UnaryArguments,
}

/// An in-place contiguous FP32 array operation selected from a source loop.
#[derive(Clone, Copy, Debug)]
pub struct ArrayCallable {
    pub record: u32,
    pub operation: UnaryOperation,
    pub arguments: VectorArguments,
}

/// A contiguous array operation with captured input, output and count slots.
#[derive(Clone, Copy, Debug)]
pub struct BinaryCallable {
    pub record: u32,
    pub operation: crate::native_binary::BinaryOperation,
    pub arguments: crate::native_binary::BinaryArguments,
    pub format: crate::native_binary::BinaryFormat,
}

/// A contiguous array operation with one scalar from the floating register file.
#[derive(Clone, Copy, Debug)]
pub struct ScalarArrayCallable {
    pub record: u32,
    pub arguments: crate::native_binary::ScalarArguments,
    pub operation: crate::native_binary::BinaryOperation,
    pub format: crate::native_binary::BinaryFormat,
}

/// Byte offset of one floating argument register in the guest register file.
pub(crate) fn float_offset(register: u8) -> u32 {
    (Region::Floating.offset()
        + usize::from(register) * (Region::Floating.bytes() / Register::WIDTH)) as u32
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UnaryValue { Argument, Applied(UnaryOperation) }

/// Select scalar unary leaves through their typed floating operations.
pub fn find_unary_functions(image: &RuntimeImage) -> Vec<UnaryCallable> {
    let program = image.program();
    program.records().filter_map(|record| {
        let function = program.function_by_record(record)?;
        let scalar = [AbiParam::normal(ScalarType::F32)];
        if function.params.as_slice() != scalar || function.returns.as_slice() != scalar {
            return None;
        }
        let mut values = [None; Register::WIDTH];
        values[0] = Some(UnaryValue::Argument);
        let mut returned = None;
        for index in 0..function.count {
            if returned.is_some() { return None; }
            match polyasm_format::ir::Program::at(program, Site { record, index })? {
                OpCode::Fmov(row) => {
                    values[usize::from(row.into.register.number())] =
                        values[usize::from(row.from.register.number())];
                }
                OpCode::Fsqrt32(row) => {
                    if values[usize::from(row.from.register.number())]
                        != Some(UnaryValue::Argument) { return None; }
                    values[usize::from(row.into.register.number())] =
                        Some(UnaryValue::Applied(UnaryOperation::Sqrt));
                }
                OpCode::Fexp32(row) => {
                    if values[usize::from(row.from.register.number())]
                        != Some(UnaryValue::Argument) { return None; }
                    values[usize::from(row.into.register.number())] =
                        Some(UnaryValue::Applied(UnaryOperation::Exp));
                }
                OpCode::PushFrame(_) | OpCode::PushFrameSave(_)
                | OpCode::PopFrame(_) | OpCode::PopFrameRestore(_) => {},
                OpCode::Ret(_) => {
                    let Some(UnaryValue::Applied(operation)) = values[0] else {
                        return None;
                    };
                    returned = Some(operation);
                }
                _ => return None,
            }
        }
        Some(UnaryCallable {
            record, operation: returned?,
            arguments: UnaryArguments {
                input_float: Region::Floating.offset() as u32,
                output_float: Region::Floating.offset() as u32,
            },
        })
    }).collect()
}

/// Lowers source-derived NPU roots through Polytime's AArch64 emitter. The
/// device caller supplies the register file, linear-memory allocation and
/// stack, and the FXB linker assigns the final text address via relocation.
pub fn compile_marked(image: &RuntimeImage, polyasm_bytes: &[u8])
    -> Result<Vec<NativeCallable>, String>
{
    compile_marked_with_replacements(image, polyasm_bytes, &[])
}

/// Routes incoming calls to target-generated implementations selected from
/// the source instruction stream.
pub fn compile_marked_with_replacements(
    image: &RuntimeImage,
    polyasm_bytes: &[u8],
    replacements: &[Aarch64Replacement<'_>],
) -> Result<Vec<NativeCallable>, String> {
    let source = SourcePlan::discover(image)?;
    source.roots().iter().map(|root| {
        let native = raw::aarch64_with_replacements(polyasm_bytes, root.root_record, replacements,
            raw::Aarch64GuestStack::Caller)
            .map_err(|error| format!("device callable {} emission: {error:?}", root.root_record))?;
        Ok(NativeCallable { root_record: root.root_record, image: native })
    }).collect()
}

/// Whether a linked symbol names `item`: plain, v0 `<length><item>` or
/// legacy `<length><item>17h<16 hex>E`.
pub(crate) fn names(symbol: &str, item: &str) -> bool {
    if symbol == item { return true; }
    let mut body = symbol;
    if let Some(stripped) = body.strip_suffix('E') {
        if stripped.len() > 19 {
            let (head, tail) = stripped.split_at(stripped.len() - 19);
            if tail.starts_with("17h") && tail[3..].bytes().all(|byte| byte.is_ascii_hexdigit()) {
                body = head;
            }
        }
    }
    body.strip_suffix(item)
        .and_then(|prefix| prefix.strip_suffix(item.len().to_string().as_str()))
        .is_some_and(|rest| !rest.ends_with(|c: char| c.is_ascii_digit()))
}
