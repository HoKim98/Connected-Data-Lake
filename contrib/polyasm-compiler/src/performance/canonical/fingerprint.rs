use super::validate_canonical_instruction;
use crate::{
    error::Result,
    graph::{
        BinaryOperator, CompareOperator, Function, Immediate, Instruction,
        Operand, Register, UnaryOperator, ValueType,
    },
};

/// Produces the deterministic typed canonical state for one instruction.
///
/// The state includes position, type, operator, register identities, operand
/// forms, and immediate bits. Mutating any of those fields changes the state.
pub fn canonical_state_word(
    function: &Function,
    instruction: &Instruction,
    instruction_index: u64,
) -> Result<u64> {
    validate_canonical_instruction(function, instruction)?;
    Ok(canonical_state_word_validated(
        function,
        instruction,
        instruction_index,
    ))
}

pub(super) fn canonical_state_word_validated(
    function: &Function,
    instruction: &Instruction,
    instruction_index: u64,
) -> u64 {
    let mut state = mix(0xcbf2_9ce4_8422_2325, instruction_index);
    match instruction {
        Instruction::Nop => mix(state, 0),
        Instruction::Const { dst, value } => {
            state = mix(state, 1);
            state = mix_register(state, function, *dst);
            mix_immediate(state, *value)
        }
        Instruction::Move { dst, src } => {
            state = mix(state, 2);
            state = mix_register(state, function, *dst);
            mix_register(state, function, *src)
        }
        Instruction::Unary {
            operator,
            ty,
            dst,
            src,
        } => {
            state = mix(state, 3);
            state = mix(state, unary_code(*operator));
            state = mix(state, type_code(*ty));
            state = mix_register(state, function, *dst);
            mix_register(state, function, *src)
        }
        Instruction::Binary {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            state = mix(state, 4);
            state = mix(state, binary_code(*operator));
            state = mix(state, type_code(*ty));
            state = mix_register(state, function, *dst);
            state = mix_operand(state, function, *lhs);
            mix_operand(state, function, *rhs)
        }
        Instruction::Compare {
            operator,
            ty,
            dst,
            lhs,
            rhs,
        } => {
            state = mix(state, 5);
            state = mix(state, compare_code(*operator));
            state = mix(state, type_code(*ty));
            state = mix_register(state, function, *dst);
            state = mix_operand(state, function, *lhs);
            mix_operand(state, function, *rhs)
        }
        Instruction::Select {
            ty,
            dst,
            condition,
            when_true,
            when_false,
        } => {
            state = mix(state, 6);
            state = mix(state, type_code(*ty));
            state = mix_register(state, function, *dst);
            state = mix_register(state, function, *condition);
            state = mix_register(state, function, *when_true);
            mix_register(state, function, *when_false)
        }
        _ => unreachable!(),
    }
}

#[inline]
const fn mix(state: u64, value: u64) -> u64 {
    (state ^ value)
        .wrapping_mul(0x0000_0100_0000_01b3)
        .rotate_left(13)
}

fn mix_immediate(state: u64, immediate: Immediate) -> u64 {
    let (ty, value) = match immediate {
        Immediate::I32(value) => (ValueType::I32, value as u32 as u64),
        Immediate::I64(value) => (ValueType::I64, value as u64),
        Immediate::U32(value) => (ValueType::U32, value as u64),
        Immediate::U64(value) => (ValueType::U64, value),
        Immediate::F32(value) => (ValueType::F32, value as u64),
        Immediate::F64(value) => (ValueType::F64, value),
    };
    mix(mix(state, type_code(ty)), value)
}

fn mix_operand(state: u64, function: &Function, operand: Operand) -> u64 {
    match operand {
        Operand::Register(register) => {
            mix_register(mix(state, 0), function, register)
        }
        Operand::Immediate(immediate) => {
            mix_immediate(mix(state, 1), immediate)
        }
    }
}

fn mix_register(state: u64, function: &Function, register: Register) -> u64 {
    mix(
        mix(state, register as u64),
        type_code(function.registers[register as usize]),
    )
}

const fn binary_code(operator: BinaryOperator) -> u64 {
    match operator {
        BinaryOperator::Add => 0,
        BinaryOperator::Sub => 1,
        BinaryOperator::Mul => 2,
        BinaryOperator::DivSigned => 3,
        BinaryOperator::DivUnsigned => 4,
        BinaryOperator::RemSigned => 5,
        BinaryOperator::RemUnsigned => 6,
        BinaryOperator::And => 7,
        BinaryOperator::Or => 8,
        BinaryOperator::Xor => 9,
        BinaryOperator::ShiftLeft => 10,
        BinaryOperator::ShiftRightSigned => 11,
        BinaryOperator::ShiftRightUnsigned => 12,
    }
}

const fn compare_code(operator: CompareOperator) -> u64 {
    match operator {
        CompareOperator::Equal => 0,
        CompareOperator::NotEqual => 1,
        CompareOperator::LessSigned => 2,
        CompareOperator::LessUnsigned => 3,
        CompareOperator::LessOrEqualSigned => 4,
        CompareOperator::LessOrEqualUnsigned => 5,
        CompareOperator::GreaterSigned => 6,
        CompareOperator::GreaterUnsigned => 7,
        CompareOperator::GreaterOrEqualSigned => 8,
        CompareOperator::GreaterOrEqualUnsigned => 9,
    }
}

const fn type_code(ty: ValueType) -> u64 {
    match ty {
        ValueType::I32 => 0,
        ValueType::I64 => 1,
        ValueType::U32 => 2,
        ValueType::U64 => 3,
        ValueType::F32 => 4,
        ValueType::F64 => 5,
    }
}

const fn unary_code(operator: UnaryOperator) -> u64 {
    match operator {
        UnaryOperator::Not => 0,
        UnaryOperator::Neg => 1,
    }
}
