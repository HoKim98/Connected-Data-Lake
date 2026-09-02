extern crate alloc;

use alloc::vec::Vec;

use polytime_compiler::graph::{
    BinaryOperator as GraphBinaryOperator, CompareOperator,
    UnaryOperator as GraphUnaryOperator, ValueType,
};

use crate::{
    Result,
    verilog::{
        elaborate::support::{
            identifier, indexed_register, invalid, number, register,
            register_width, require_register_width,
        },
        model::{EmittedInstruction, EmittedOperand},
        syntax::{BinaryOperator, Expression, Item, Module, Radix},
    },
};

pub(super) fn assignments(
    module: &Module,
    registers: &[ValueType],
) -> Result<Vec<EmittedInstruction>> {
    let mut output = Vec::new();
    for item in &module.items {
        let Item::Assignment(assignment) = item else {
            continue;
        };
        let Some(name) = identifier(&assignment.target) else {
            return Err(invalid());
        };
        let Some(dst) = indexed_register(name) else {
            continue;
        };
        if assignment.nonblocking {
            return Err(invalid());
        }
        let ty = *registers.get(dst as usize).ok_or_else(invalid)?;
        output.push(elaborate_expression(
            dst,
            ty,
            &assignment.value,
            registers,
        )?);
    }
    if module.items.iter().any(|item| {
        matches!(
            item,
            Item::Assignment(assignment)
                if identifier(&assignment.target)
                    .is_some_and(|name| name.starts_with('r')
                        && indexed_register(name).is_none())
        )
    }) {
        return Err(invalid());
    }
    Ok(output)
}

fn elaborate_expression(
    dst: u16,
    ty: ValueType,
    expression: &Expression,
    registers: &[ValueType],
) -> Result<EmittedInstruction> {
    match expression {
        Expression::Number(number)
            if matches!(number.radix, Radix::Hexadecimal) =>
        {
            let width = immediate_width(number)?;
            if width != ty.width() {
                return Err(invalid());
            }
            Ok(EmittedInstruction::Const {
                dst,
                value: number.value,
            })
        }
        Expression::Identifier(_) => {
            let src = register(expression)?;
            require_register_width(src, ty.width(), registers)?;
            Ok(EmittedInstruction::Move { dst, src })
        }
        Expression::Unary {
            expression,
            operator,
        } => {
            let src = register(expression)?;
            require_register_width(src, ty.width(), registers)?;
            Ok(EmittedInstruction::Unary {
                dst,
                operator: match operator {
                    super::super::syntax::UnaryOperator::BitNot => {
                        GraphUnaryOperator::Not
                    }
                    super::super::syntax::UnaryOperator::Negate => {
                        GraphUnaryOperator::Neg
                    }
                    super::super::syntax::UnaryOperator::LogicalNot => {
                        return Err(invalid());
                    }
                },
                src,
                ty,
            })
        }
        Expression::Select {
            condition,
            when_false,
            when_true,
        } => {
            let condition = register(condition)?;
            let when_false = register(when_false)?;
            let when_true = register(when_true)?;
            register_width(condition, registers)?;
            require_register_width(when_false, ty.width(), registers)?;
            require_register_width(when_true, ty.width(), registers)?;
            Ok(EmittedInstruction::Select {
                condition,
                dst,
                ty,
                when_false,
                when_true,
            })
        }
        Expression::Binary { .. } => {
            elaborate_binary(dst, ty, expression, registers)
        }
        _ => Err(invalid()),
    }
}

fn elaborate_binary(
    dst: u16,
    ty: ValueType,
    expression: &Expression,
    registers: &[ValueType],
) -> Result<EmittedInstruction> {
    let Expression::Binary { lhs, operator, rhs } = expression else {
        return Err(invalid());
    };
    if matches!(
        operator,
        BinaryOperator::Equal
            | BinaryOperator::NotEqual
            | BinaryOperator::Less
            | BinaryOperator::LessEqual
            | BinaryOperator::Greater
            | BinaryOperator::GreaterEqual
    ) {
        let (lhs, lhs_signed) = operand_signed(lhs)?;
        let (rhs, rhs_signed) = operand_signed(rhs)?;
        if lhs_signed != rhs_signed
            || ty.width() != 32
            || operand_width(lhs, registers)? != operand_width(rhs, registers)?
        {
            return Err(invalid());
        }
        let operator = compare_operator(*operator, lhs_signed)?;
        return Ok(EmittedInstruction::Compare {
            dst,
            lhs,
            operator,
            rhs,
            ty: integer_type(operand_width(lhs, registers)?, lhs_signed)?,
        });
    }

    let (lhs, lhs_signed) = operand_signed(lhs)?;
    let (rhs, rhs_signed) = if matches!(
        operator,
        BinaryOperator::ShiftLeft
            | BinaryOperator::ShiftRight
            | BinaryOperator::ShiftRightSigned
    ) {
        masked_shift_operand(rhs, ty.width())?
    } else {
        operand_signed(rhs)?
    };
    let signed = lhs_signed || rhs_signed;
    let graph_operator = binary_operator(*operator, lhs_signed, rhs_signed)?;
    if operand_width(lhs, registers)? != ty.width()
        || operand_width(rhs, registers)? != ty.width()
    {
        return Err(invalid());
    }
    Ok(EmittedInstruction::Binary {
        dst,
        lhs,
        operator: graph_operator,
        rhs,
        ty: integer_type(ty.width(), signed)?,
    })
}

fn masked_shift_operand(
    expression: &Expression,
    width: u8,
) -> Result<(EmittedOperand, bool)> {
    let Expression::Binary {
        lhs,
        operator: BinaryOperator::BitAnd,
        rhs,
    } = expression
    else {
        return Err(invalid());
    };
    let number = number(rhs)?;
    if number.radix != Radix::Decimal
        || number.width != Some(u16::from(width))
        || number.value != u64::from(width - 1)
    {
        return Err(invalid());
    }
    operand_signed(lhs)
}

fn binary_operator(
    operator: BinaryOperator,
    lhs_signed: bool,
    rhs_signed: bool,
) -> Result<GraphBinaryOperator> {
    let signed_pair = lhs_signed && rhs_signed;
    Ok(match operator {
        BinaryOperator::Add if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::Add
        }
        BinaryOperator::Subtract if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::Sub
        }
        BinaryOperator::Multiply if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::Mul
        }
        BinaryOperator::Divide if signed_pair => GraphBinaryOperator::DivSigned,
        BinaryOperator::Divide if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::DivUnsigned
        }
        BinaryOperator::Remainder if signed_pair => {
            GraphBinaryOperator::RemSigned
        }
        BinaryOperator::Remainder if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::RemUnsigned
        }
        BinaryOperator::BitAnd if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::And
        }
        BinaryOperator::BitOr if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::Or
        }
        BinaryOperator::BitXor if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::Xor
        }
        BinaryOperator::ShiftLeft if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::ShiftLeft
        }
        BinaryOperator::ShiftRight if !lhs_signed && !rhs_signed => {
            GraphBinaryOperator::ShiftRightUnsigned
        }
        BinaryOperator::ShiftRightSigned if lhs_signed && !rhs_signed => {
            GraphBinaryOperator::ShiftRightSigned
        }
        _ => return Err(invalid()),
    })
}

fn compare_operator(
    operator: BinaryOperator,
    signed: bool,
) -> Result<CompareOperator> {
    Ok(match (operator, signed) {
        (BinaryOperator::Equal, _) => CompareOperator::Equal,
        (BinaryOperator::NotEqual, _) => CompareOperator::NotEqual,
        (BinaryOperator::Less, false) => CompareOperator::LessUnsigned,
        (BinaryOperator::Less, true) => CompareOperator::LessSigned,
        (BinaryOperator::LessEqual, false) => {
            CompareOperator::LessOrEqualUnsigned
        }
        (BinaryOperator::LessEqual, true) => CompareOperator::LessOrEqualSigned,
        (BinaryOperator::Greater, false) => CompareOperator::GreaterUnsigned,
        (BinaryOperator::Greater, true) => CompareOperator::GreaterSigned,
        (BinaryOperator::GreaterEqual, false) => {
            CompareOperator::GreaterOrEqualUnsigned
        }
        (BinaryOperator::GreaterEqual, true) => {
            CompareOperator::GreaterOrEqualSigned
        }
        _ => return Err(invalid()),
    })
}

fn operand_signed(expression: &Expression) -> Result<(EmittedOperand, bool)> {
    match expression {
        Expression::Signed(expression) => Ok((operand(expression)?, true)),
        _ => Ok((operand(expression)?, false)),
    }
}

fn operand(expression: &Expression) -> Result<EmittedOperand> {
    if let Some(register) =
        indexed_register(identifier(expression).unwrap_or(""))
    {
        return Ok(EmittedOperand::Register(register));
    }
    let number = number(expression)?;
    Ok(EmittedOperand::Immediate {
        bits: number.value,
        width: immediate_width(number)?,
    })
}

fn immediate_width(number: &super::super::syntax::Number) -> Result<u8> {
    match number.width {
        Some(32) => Ok(32),
        Some(64) => Ok(64),
        _ => Err(invalid()),
    }
}

fn integer_type(width: u8, signed: bool) -> Result<ValueType> {
    match (width, signed) {
        (32, false) => Ok(ValueType::U32),
        (32, true) => Ok(ValueType::I32),
        (64, false) => Ok(ValueType::U64),
        (64, true) => Ok(ValueType::I64),
        _ => Err(invalid()),
    }
}

fn operand_width(
    operand: EmittedOperand,
    registers: &[ValueType],
) -> Result<u8> {
    match operand {
        EmittedOperand::Immediate { width, .. } => Ok(width),
        EmittedOperand::Register(register) => {
            register_width(register, registers)
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{boxed::Box, string::String, vec};

    use super::*;
    use crate::verilog::syntax::{Assignment, Number};

    #[test]
    fn binary_assignment_lowers_without_contract_or_atomic_state() {
        let module = Module {
            items: vec![Item::Assignment(Assignment {
                nonblocking: false,
                target: Expression::Identifier(String::from("r1")),
                value: Expression::Binary {
                    lhs: Box::new(Expression::Identifier(String::from("r0"))),
                    operator: BinaryOperator::Add,
                    rhs: Box::new(Expression::Number(Number {
                        radix: Radix::Hexadecimal,
                        value: 5,
                        width: Some(32),
                    })),
                },
            })],
            name: String::from("instruction"),
            parameters: vec![],
            ports: vec![],
        };

        assert_eq!(
            assignments(&module, &[ValueType::U32, ValueType::U32]).unwrap(),
            [EmittedInstruction::Binary {
                dst: 1,
                lhs: EmittedOperand::Register(0),
                operator: GraphBinaryOperator::Add,
                rhs: EmittedOperand::Immediate { bits: 5, width: 32 },
                ty: ValueType::U32,
            }]
        );
    }
}
