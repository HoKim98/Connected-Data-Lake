//! Intrinsics whose supported scalar form never enters another record.

use inkwell::{
    types::BasicTypeEnum,
    values::{AsValueRef, BasicValueEnum, InstructionOpcode, InstructionValue},
};

use super::BasicOperand;

/// The exact word-sized min/max forms selected as a compare and a select.
///
/// Their LLVM spelling is a call, but they have no callee that can overwrite
/// the argument window. Wider, narrower and vector forms keep the ordinary
/// conservative call classification. Checking the callee's kind also avoids
/// treating an indirect call through a similarly named argument as a leaf.
pub(super) fn scalar_min_max(instruction: InstructionValue<'_>) -> bool {
    if instruction.get_opcode() != InstructionOpcode::Call
        || instruction.get_num_operands() != 3
    {
        return false;
    }
    let Ok(BasicTypeEnum::IntType(result)) =
        BasicTypeEnum::try_from(instruction.get_type())
    else {
        return false;
    };
    let suffix = match result.get_bit_width() {
        32 => "i32",
        64 => "i64",
        _ => return false,
    };
    for index in 0..2 {
        let Some(BasicValueEnum::IntValue(value)) = instruction
            .basic_operand(index)
            .and_then(|operand| operand.value())
        else {
            return false;
        };
        if value.get_type() != result {
            return false;
        }
    }
    let Some(BasicValueEnum::PointerValue(callee)) = instruction
        .basic_operand(2)
        .and_then(|operand| operand.value())
    else {
        return false;
    };
    // SAFETY: `callee` is a live value in the instruction's module. This
    // query checks its kind without dereferencing a runtime guest pointer.
    if unsafe { llvm_sys::core::LLVMIsAFunction(callee.as_value_ref()) }
        .is_null()
    {
        return false;
    }
    let name = callee.get_name().to_string_lossy();
    let Some((stem, width)) = name
        .strip_prefix("llvm.")
        .and_then(|name| name.split_once('.'))
    else {
        return false;
    };
    matches!(stem, "umin" | "umax" | "smin" | "smax") && width == suffix
}
