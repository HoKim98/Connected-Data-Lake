//! Integer access addresses retain the width of their LLVM pointer type.

use inkwell::{types::BasicTypeEnum, values::InstructionValue};
use polyasm_format::{
    bank::IntegerFile,
    operands::{self, OpCode},
    register::Banked,
};
use polytime_core::Result;
use wasm_direct_core::error::bail;

use super::{BasicOperand, Lowering};

pub(super) enum Width {
    ThirtyTwo,
    SixtyFour,
}

/// One integer store through a displaced address: the value, the base and
/// the displacement every displaced store row names.
pub(super) struct Piece {
    pub(crate) value: Banked<IntegerFile>,
    pub(crate) base: Banked<IntegerFile>,
    pub(crate) displacement: i32,
}

impl Width {
    /// Answers the store row that writes `bytes` bytes of `piece` through an
    /// address of this width; every byte count below two writes one byte.
    pub(super) const fn store(
        &self,
        bytes: u32,
        piece: Piece,
    ) -> OpCode<'static> {
        let Piece {
            value,
            base,
            displacement,
        } = piece;
        match (self, bytes) {
            (Self::ThirtyTwo, 8) => {
                OpCode::XStore64LeO32(operands::XStore64LeO32 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::SixtyFour, 8) => {
                OpCode::XStore64LeO64(operands::XStore64LeO64 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::ThirtyTwo, 4) => {
                OpCode::XStore32LeO32(operands::XStore32LeO32 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::SixtyFour, 4) => {
                OpCode::XStore32LeO64(operands::XStore32LeO64 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::ThirtyTwo, 2) => {
                OpCode::XStore16LeO32(operands::XStore16LeO32 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::SixtyFour, 2) => {
                OpCode::XStore16LeO64(operands::XStore16LeO64 {
                    value,
                    base,
                    displacement,
                })
            }
            (Self::ThirtyTwo, _) => OpCode::XStore8O32(operands::XStore8O32 {
                value,
                base,
                displacement,
            }),
            (Self::SixtyFour, _) => OpCode::XStore8O64(operands::XStore8O64 {
                value,
                base,
                displacement,
            }),
        }
    }
}

pub(super) struct Operand<'ctx> {
    pub(crate) instruction: InstructionValue<'ctx>,
    pub(crate) index: u32,
}

impl Lowering<'_, '_> {
    /// Compiler-owned frame addresses use the module's ordinary pointer.
    pub(super) fn frame_address_width(&self) -> Result<Width> {
        match self.environment.layout.get_pointer_byte_size(None) {
            4 => Ok(Width::ThirtyTwo),
            8 => Ok(Width::SixtyFour),
            bytes => {
                bail!(Unsupported, "zero {bytes}-byte PolyASM frame address")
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
            bail!(InvalidData, "a memory instruction names zero pointer");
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
                bail!(Unsupported, "zero {bytes}-byte PolyASM memory address")
            }
        }
    }
}
