//! Constant address folding recognizes LLVM users wrapped by result type.

use super::*;

pub(super) fn instruction(
    value: ::inkwell::values::AnyValueEnum<'_>,
) -> Option<InstructionValue<'_>> {
    use ::inkwell::values::BasicValue as _;

    match value {
        ::inkwell::values::AnyValueEnum::InstructionValue(value) => Some(value),
        value => BasicValueEnum::try_from(value)
            .ok()
            .and_then(|value| value.as_instruction_value()),
    }
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// A constant inbounds GEP carries one signed displacement and stays clear
    /// of wrapping its pointer-index width. Keeping that width equal to the
    /// address width makes the memory row's checked wide addition equivalent.
    ///
    /// Moving GEPs remain on their previous path. In particular, folding a
    /// positive parent offset through a negative moving child wraps the
    /// child's partial base in some cases, even when both original GEPs are
    /// inbounds.
    pub(super) fn constant_address(&self, gep: InstructionValue<'ctx>) -> bool {
        if gep.get_opcode() != InstructionOpcode::GetElementPtr
            // SAFETY: this is a live GEP instruction in the current module.
            || unsafe { ::llvm_sys::core::LLVMIsInBounds(gep.as_value_ref()) } == 0
            || !self.addressing(gep).is_some_and(|address| address.base.is_some())
        {
            return false;
        }
        let Some(pointer) =
            gep.basic_operand(0).and_then(|operand| operand.value())
        else {
            return false;
        };
        let Some(bits) = self.measure(pointer.get_type()) else {
            return false;
        };
        matches!(bits, 32 | 64)
            && pointer_index_bits(self.environment.layout, pointer)
                == Some(bits)
    }
}
