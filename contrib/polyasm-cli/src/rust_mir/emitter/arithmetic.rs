use polyasm::{Instruction, Opcode, Register, ValueType};

use crate::{
    error::Result,
    rust_mir::{
        emitter::{FunctionEmitter, invalid},
        model::{BinaryOperation, Constant, Operand, Place},
    },
};

impl FunctionEmitter<'_> {
    pub(super) fn emit_binary(
        &mut self,
        destination: Place,
        operation: BinaryOperation,
        lhs: Operand,
        rhs: Operand,
    ) -> Result<()> {
        let ty = self.matching_operand_type(lhs, rhs)?;
        let destination_ty = if operation.is_comparison() {
            ValueType::U32
        } else {
            ty
        };
        let destination = self.place_register(destination)?;
        self.require_register_type(destination, destination_ty)?;
        let lhs = self.operand_register(lhs)?;
        let rhs = self.operand_register(rhs)?;
        self.code.push(Instruction::binary(
            operation.opcode(),
            ty,
            destination,
            lhs,
            rhs,
        ));
        Ok(())
    }

    pub(super) fn emit_checked_binary(
        &mut self,
        destination: Place,
        operation: BinaryOperation,
        lhs: Operand,
        rhs: Operand,
    ) -> Result<()> {
        let ty = self.matching_operand_type(lhs, rhs)?;
        let fields = self.place_fields(destination)?.to_vec();
        if fields.len() != 2 {
            return invalid(
                "checked MIR operation requires a two-field result",
            );
        }
        self.require_register_type(fields[0], ty)?;
        self.require_register_type(fields[1], ValueType::U32)?;
        if let (Operand::Constant(lhs), Operand::Constant(rhs)) = (lhs, rhs) {
            let (value, overflow) = checked_constant(operation, lhs, rhs)?;
            self.emit_move(fields[0], Operand::Constant(value))?;
            self.emit_move(
                fields[1],
                Operand::Constant(Constant {
                    bits: u64::from(overflow),
                    ty: ValueType::U32,
                }),
            )?;
            return Ok(());
        }
        if !matches!(operation, BinaryOperation::Add | BinaryOperation::Sub) {
            return invalid("dynamic checked MIR operation is unsupported");
        }
        let lhs_register = self.operand_register(lhs)?;
        let rhs_register = self.operand_register(rhs)?;
        self.code.push(Instruction::binary(
            operation.opcode(),
            ty,
            fields[0],
            lhs_register,
            rhs_register,
        ));
        if ty.is_signed() {
            self.emit_signed_overflow(
                operation,
                ty,
                fields[0],
                fields[1],
                lhs_register,
                rhs_register,
            )
        } else {
            let (comparison, comparison_lhs, comparison_rhs) = match operation {
                BinaryOperation::Add => {
                    (Opcode::CompareLt, fields[0], lhs_register)
                }
                BinaryOperation::Sub => {
                    (Opcode::CompareLt, lhs_register, rhs_register)
                }
                _ => unreachable!(),
            };
            self.code.push(Instruction::binary(
                comparison,
                ty,
                fields[1],
                comparison_lhs,
                comparison_rhs,
            ));
            Ok(())
        }
    }

    fn emit_signed_overflow(
        &mut self,
        operation: BinaryOperation,
        ty: ValueType,
        result: Register,
        overflow: Register,
        lhs: Register,
        rhs: Register,
    ) -> Result<()> {
        let zero = self.allocate(ty)?;
        self.code.push(Instruction::constant(ty, zero, 0));
        let rhs_positive = self.allocate(ValueType::U32)?;
        let rhs_negative = self.allocate(ValueType::U32)?;
        self.code.push(Instruction::binary(
            Opcode::CompareGt,
            ty,
            rhs_positive,
            rhs,
            zero,
        ));
        self.code.push(Instruction::binary(
            Opcode::CompareLt,
            ty,
            rhs_negative,
            rhs,
            zero,
        ));
        let positive_overflow = self.allocate(ValueType::U32)?;
        let negative_overflow = self.allocate(ValueType::U32)?;
        let (positive_compare, negative_compare) = match operation {
            BinaryOperation::Add => (Opcode::CompareLt, Opcode::CompareGt),
            BinaryOperation::Sub => (Opcode::CompareGt, Opcode::CompareLt),
            _ => return invalid("invalid signed checked MIR operation"),
        };
        let comparison = self.allocate(ValueType::U32)?;
        self.code.push(Instruction::binary(
            positive_compare,
            ty,
            comparison,
            result,
            lhs,
        ));
        self.code.push(Instruction::binary(
            Opcode::And,
            ValueType::U32,
            positive_overflow,
            rhs_positive,
            comparison,
        ));
        self.code.push(Instruction::binary(
            negative_compare,
            ty,
            comparison,
            result,
            lhs,
        ));
        self.code.push(Instruction::binary(
            Opcode::And,
            ValueType::U32,
            negative_overflow,
            rhs_negative,
            comparison,
        ));
        self.code.push(Instruction::binary(
            Opcode::Or,
            ValueType::U32,
            overflow,
            positive_overflow,
            negative_overflow,
        ));
        Ok(())
    }
}

pub(super) fn checked_constant(
    operation: BinaryOperation,
    lhs: Constant,
    rhs: Constant,
) -> Result<(Constant, bool)> {
    if lhs.ty != rhs.ty {
        return invalid("checked MIR constants have different types");
    }
    macro_rules! checked {
        ($native:ty) => {{
            let lhs = lhs.bits as $native;
            let rhs = rhs.bits as $native;
            let (value, overflow) = match operation {
                BinaryOperation::Add => lhs.overflowing_add(rhs),
                BinaryOperation::Mul => lhs.overflowing_mul(rhs),
                BinaryOperation::Sub => lhs.overflowing_sub(rhs),
                _ => return invalid("invalid checked MIR operation"),
            };
            (value as u64, overflow)
        }};
    }
    let (bits, overflow) = match lhs.ty {
        ValueType::I32 => checked!(i32),
        ValueType::I64 => checked!(i64),
        ValueType::U32 => checked!(u32),
        ValueType::U64 => checked!(u64),
        ValueType::F32 | ValueType::F64 => {
            return invalid("floating-point MIR operation cannot be checked");
        }
    };
    Ok((Constant { bits, ty: lhs.ty }, overflow))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_constant_preserves_value_and_overflow() {
        let (value, overflow) = checked_constant(
            BinaryOperation::Mul,
            Constant {
                bits: 6,
                ty: ValueType::U32,
            },
            Constant {
                bits: 7,
                ty: ValueType::U32,
            },
        )
        .unwrap();
        assert_eq!(value.bits, 42);
        assert!(!overflow);
    }
}
