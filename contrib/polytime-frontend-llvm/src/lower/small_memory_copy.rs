//! Short, disjoint state transfers retain scalar loads and stores.

use super::*;
use crate::consts::MAX_INLINE_BYTES;

impl<'a, 'ctx> Lowering<'a, 'ctx> {
    pub(super) fn small_memory_copy(
        &mut self,
        instruction: InstructionValue<'ctx>,
        order: usize,
    ) -> Result<bool> {
        let constant = |index| {
            let BasicValueEnum::IntValue(value) =
                instruction.basic_operand(index)?.value()?
            else { return None; };
            if !value.is_const() || value.is_undef() || value.is_poison()
                || value.get_type().get_bit_width() > 64
            { return None; }
            value.get_zero_extended_constant()
        };
        match instruction.get_num_operands().checked_sub(1) {
            Some(3) => {}
            Some(4) if constant(3) == Some(0) => {}
            _ => return Ok(false),
        }
        let Some(count) = constant(2).filter(|count| *count <= MAX_INLINE_BYTES)
        else { return Ok(false); };
        let Ok(destination_width) = self.pointer_address_width(address::Operand {
            instruction, index: 0,
        }) else { return Ok(false); };
        let Ok(source_width) = self.pointer_address_width(address::Operand {
            instruction, index: 1,
        }) else { return Ok(false); };
        let mut temporary = Vec::new();
        let destination = self.operand(instruction, 0, &mut temporary)?;
        let held_destination = self.holding(&[destination]);
        let source = self.operand(instruction, 1, &mut temporary)?;
        let held_source = self.holding(&[source]);
        if count != 0 {
            let register = self.take()?;
            temporary.push(register);
            let value = Banked { register, file: IntegerFile };
            let base = Banked { register: source, file: IntegerFile };
            let mut displacement = 0_i32;
            let mut remaining = count;
            while remaining != 0 {
                let bytes = if remaining >= 8 { 8 }
                    else if remaining >= 4 { 4 }
                    else if remaining >= 2 { 2 } else { 1 };
                macro_rules! row {
                    ($name:ident) => {
                        OpCode::$name(operands::$name { value, base, displacement })
                    };
                }
                let load = match (&source_width, bytes) {
                    (address::Width::ThirtyTwo, 8) => row!(XLoad64LeO32),
                    (address::Width::SixtyFour, 8) => row!(XLoad64LeO64),
                    (address::Width::ThirtyTwo, 4) => row!(XLoad32LeO32),
                    (address::Width::SixtyFour, 4) => row!(XLoad32LeO64),
                    (address::Width::ThirtyTwo, 2) => row!(XLoad16LeU32O32),
                    (address::Width::SixtyFour, 2) => row!(XLoad16LeU32O64),
                    (address::Width::ThirtyTwo, _) => row!(XLoad8U32O32),
                    (address::Width::SixtyFour, _) => row!(XLoad8U32O64),
                };
                Emitter::emit(&mut self.body, &load)?;
                Emitter::emit(&mut self.body, &destination_width.store(bytes, address::Piece {
                    value,
                    base: Banked { register: destination, file: IntegerFile },
                    displacement,
                }))?;
                displacement += bytes as i32;
                remaining -= u64::from(bytes);
            }
        }
        self.unhold(held_source);
        self.unhold(held_destination);
        if instruction.get_type().is_void_type() {
            self.discard(temporary);
            self.expire(instruction, order);
            return Ok(true);
        }
        let held_destination = self.holding(&[destination]);
        let answered = self.define(instruction, order)?;
        self.unhold(held_destination);
        self.shift(answered, destination, false)?;
        self.discard(temporary);
        Ok(true)
    }
}
