//! Integer access addresses retain the width of their LLVM pointer type.

use inkwell::{types::BasicTypeEnum, values::InstructionValue};
use polytime_core::Result;
use wasm_direct_core::error::bail;

use super::{BasicOperand, Lowering};

pub(super) enum Width {
    ThirtyTwo,
    SixtyFour,
}

pub(super) struct Operand<'ctx> {
    pub instruction: InstructionValue<'ctx>,
    pub index: u32,
}

impl Lowering<'_, '_> {
    /// Compiler-owned frame addresses use the module's ordinary pointer.
    pub(super) fn frame_address_width(&self) -> Result<Width> {
        match self.environment.layout.get_pointer_byte_size(None) {
            4 => Ok(Width::ThirtyTwo),
            8 => Ok(Width::SixtyFour),
            bytes => {
                bail!(Unsupported, "no {bytes}-byte PolyASM frame address")
            }
        }
    }

    /// A memory instruction names its address space on its pointer operand.
    pub(super) fn pointer_address_width(
        &self,
        operand: Operand<'_>,
    ) -> Result<Width> {
        let Some(value) = operand
            .instruction
            .basic_operand(operand.index)
            .and_then(|operand| operand.value())
        else {
            bail!(InvalidData, "a memory instruction names no pointer");
        };
        let BasicTypeEnum::PointerType(pointer) = value.get_type() else {
            bail!(InvalidData, "a memory instruction addresses a non-pointer");
        };
        match self
            .environment
            .layout
            .get_pointer_byte_size(Some(pointer.get_address_space()))
        {
            4 => Ok(Width::ThirtyTwo),
            8 => Ok(Width::SixtyFour),
            bytes => {
                bail!(Unsupported, "no {bytes}-byte PolyASM memory address")
            }
        }
    }
}
