//! Constant short fills use exact scalar stores without a runtime loop.

use super::*;
use crate::consts::MAX_INLINE_BYTES;

/// Answers the constant one operand holds, zero-extended to 64 bits.
fn constant_operand(
    instruction: InstructionValue<'_>,
    index: u32,
) -> Option<u64> {
    let BasicValueEnum::IntValue(integer) = instruction
        .basic_operand(index)
        .and_then(|operand| operand.value())?
    else {
        return None;
    };
    if !integer.is_const()
        || integer.is_undef()
        || integer.is_poison()
        || integer.get_type().get_bit_width() > 64
    {
        return None;
    }
    integer.get_zero_extended_constant()
}

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    /// Read the known fill once and store exactly the requested bytes.
    ///
    /// Volatile intrinsics retain their original memory row. Library calls
    /// have three operands and return the original destination; LLVM's
    /// intrinsic adds a fourth, constant-false volatility operand.
    pub(super) fn small_memory_set(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        match instruction.get_num_operands().checked_sub(1) {
            Some(3) => {}
            Some(4) if constant_operand(instruction, 3) == Some(0) => {}
            _ => return Ok(false),
        }
        let Some(count) = constant_operand(instruction, 2)
            .filter(|count| *count <= MAX_INLINE_BYTES)
        else {
            return Ok(false);
        };
        let Some(byte) = constant_operand(instruction, 1)
            .and_then(|byte| u8::try_from(byte).ok())
        else {
            return Ok(false);
        };
        let Ok(width) = self.pointer_address_width(address::Operand {
            instruction,
            index: 0,
        }) else {
            return Ok(false);
        };
        let mut temporary = Vec::new();
        let destination = self.operand(instruction, 0, &mut temporary)?;
        let guarded = self.holding(&[destination]);
        if count != 0 {
            let pattern = u64::from_le_bytes([byte; 8]).cast_signed();
            let value = if let Some(register) = self.constants.get(&pattern) {
                *register
            } else {
                let register = self.take()?;
                temporary.push(register);
                let into = Banked {
                    register,
                    file: IntegerFile,
                };
                if let Ok(immediate) = i32::try_from(pattern) {
                    Emitter::emit(
                        &mut self.body,
                        &OpCode::Xconst32(operands::Xconst32 {
                            into,
                            immediate,
                        }),
                    )?;
                } else {
                    Emitter::emit(
                        &mut self.body,
                        &OpCode::Xconst64(operands::Xconst64 {
                            into,
                            immediate: pattern,
                        }),
                    )?;
                }
                register
            };
            let value = Banked {
                register: value,
                file: IntegerFile,
            };
            let base = Banked {
                register: destination,
                file: IntegerFile,
            };
            let mut displacement = 0_i32;
            let mut remaining = count;
            while remaining != 0 {
                let bytes: u8 = if remaining >= 8 {
                    8
                } else if remaining >= 4 {
                    4
                } else if remaining >= 2 {
                    2
                } else {
                    1
                };
                macro_rules! store {
                    ($row:ident) => {
                        Emitter::emit(
                            &mut self.body,
                            &OpCode::$row(operands::$row {
                                value,
                                base,
                                displacement,
                            }),
                        )
                    };
                }
                match (&width, bytes) {
                    (address::Width::ThirtyTwo, 8) => store!(XStore64LeO32),
                    (address::Width::SixtyFour, 8) => store!(XStore64LeO64),
                    (address::Width::ThirtyTwo, 4) => store!(XStore32LeO32),
                    (address::Width::SixtyFour, 4) => store!(XStore32LeO64),
                    (address::Width::ThirtyTwo, 2) => store!(XStore16LeO32),
                    (address::Width::SixtyFour, 2) => store!(XStore16LeO64),
                    (address::Width::ThirtyTwo, _) => store!(XStore8O32),
                    (address::Width::SixtyFour, _) => store!(XStore8O64),
                }?;
                displacement += i32::from(bytes);
                remaining -= u64::from(bytes);
            }
        }
        self.unhold(guarded);
        if instruction.get_type().is_void_type() {
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(true);
        }
        let guarded = self.holding(&[destination]);
        let answered = self.define(instruction, order)?;
        self.unhold(guarded);
        self.shift(answered, destination, false)?;
        self.discard(temporary);
        Ok(true)
    }
}
